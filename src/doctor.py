"""Doctor for Windows: health check for WARP tunnel, background tasks, and lane shim."""

from __future__ import annotations

import ctypes
import json
import shutil
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

import edge_pool
import versioning
from ouc_common import (
    BIN_DIR,
    DEST_DIR,
    GUARD_STATE_FILE,
    LANE_DIR,
    SCRIPTS_DIR,
    RELAY_PORT,
    SERVICE_PROXY_PORT,
    TASK_GUARD,
    TASK_KEEPER,
    find_opencode_cli,
    find_warp_cli,
    get_egress_ip,
    get_warp_local_v6,
    is_cloudflare_v6,
    model_relay_wired,
    normalize_v6_64,
    run_hidden,
    warp_status,
)
from ouc_firewall import is_killswitch_installed

INSTALLED_INFO_FILE = DEST_DIR / versioning.INSTALLED_INFO_FILE
SCRIPTS_BUILD_INFO_FILE = SCRIPTS_DIR / versioning.BUILD_INFO_FILE
SCRIPTS_VERSION_FILE = SCRIPTS_DIR / versioning.VERSION_FILE
UPDATE_STATE_FILE = DEST_DIR / "updates" / "state.json"


def _ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def _warn(msg: str) -> None:
    print(f"  [!]  {msg}")


_FAILURE_COUNT = 0


def _bad(msg: str) -> None:
    global _FAILURE_COUNT
    _FAILURE_COUNT += 1
    print(f"  [X]  {msg}")


def _is_mutex_held(name: str) -> bool:
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    SYNCHRONIZE = 0x00100000
    handle = kernel32.OpenMutexW(SYNCHRONIZE, False, f"Local\\{name}")
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return True
    return False


def _task_exists(task_name: str) -> bool:
    try:
        res = run_hidden(["schtasks", "/Query", "/TN", task_name], timeout=6.0)
        return res.returncode == 0
    except Exception:
        return False


def _report_edge_pool(lane_dir: Path | str | None = None) -> None:
    """Print validated edge cache health, failed seeds, and the current edge."""
    base = Path(lane_dir) if lane_dir is not None else LANE_DIR
    try:
        summary = edge_pool.summary(lane_dir=base)
    except Exception as exc:
        _warn(f"edge health cache unreadable: {exc}")
        return
    gate = summary.get("gate") or {}
    if not gate.get("ok"):
        reason = str(gate.get("reason") or "unknown")
        if reason == "warp_scope_isolated":
            print("       edge validation skipped: isolated WARP scope uses its SOCKS proxy")
        elif reason.startswith("egress_"):
            print(
                f"       edge validation skipped: {reason[len('egress_'):]} egress "
                "does not use Cloudflare edges"
            )
        elif reason == "warp_unhealthy":
            _warn("edge validation paused: WARP tunnel is not healthy")
        else:
            _warn(f"edge validation paused: {reason}")
    total = int(summary.get("total") or 0)
    if not total:
        if gate.get("ok"):
            _warn(
                "edge health cache missing - run Refresh in the dashboard or wait "
                "for keeper validation"
            )
        return
    healthy = int(summary.get("healthy_count") or 0)
    checked_at = summary.get("checked_at")
    age = summary.get("age_seconds")
    if checked_at is None or age is None:
        when = "never"
    elif int(age) >= 120:
        when = f"{int(age) // 60}m ago"
    else:
        when = f"{int(age)}s ago"
    freshness = "fresh" if summary.get("fresh") else "stale"
    msg = f"edge pool: {healthy}/{total} healthy · checked {when} ({freshness})"
    if gate.get("ok") and summary.get("fresh") and healthy > 0:
        _ok(msg)
    else:
        _warn(msg)
    unhealthy_detail = summary.get("unhealthy_detail") or []
    if unhealthy_detail:
        shown = unhealthy_detail[:4]
        parts = [
            f"{item.get('addr')} ({item.get('error') or 'probe failed'})"
            for item in shown
        ]
        extra = (
            f" (+{len(unhealthy_detail) - len(shown)} more)"
            if len(unhealthy_detail) > len(shown)
            else ""
        )
        seed_failures = summary.get("seed_failures") or []
        seed_note = (
            f" · {len(seed_failures)} bootstrap seed failure"
            f"{'s' if len(seed_failures) != 1 else ''}"
            if seed_failures
            else ""
        )
        _warn(f"failed edges: {'; '.join(parts)}{extra}{seed_note}")
    runtime_failed = summary.get("runtime_failed") or []
    if runtime_failed:
        _warn(f"runtime-unhealthy edges: {', '.join(runtime_failed[:4])}")
    last_edge = ""
    try:
        last_edge_file = base / "last_edge.txt"
        if last_edge_file.is_file():
            last_edge = last_edge_file.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    if not last_edge:
        print("       current edge: auto (no pinned edge yet)")
        return
    healthy_list = summary.get("healthy") or []
    unhealthy_list = summary.get("unhealthy") or []
    if last_edge in healthy_list:
        _ok(f"current edge: {last_edge} (healthy)")
    elif last_edge in unhealthy_list:
        _warn(f"current edge: {last_edge} (failed validation - re-roll recommended)")
    elif last_edge in runtime_failed:
        _warn(f"current edge: {last_edge} (runtime failures - re-roll recommended)")
    else:
        _warn(f"current edge: {last_edge} (not in validated pool)")


def _report_version() -> None:
    """Check running app, deployed scripts, installed.json, exe, and updater state."""
    try:
        build = versioning.current_build_info()
    except Exception as exc:
        _warn(f"app version could not be read: {exc}")
        return

    kind = ", dev build" if build.build_kind == "dev" else ""
    _ok(
        f"app version: {build.version} ({build.channel}, "
        f"state schema {build.state_schema}{kind})"
    )

    scripts_version = None
    scripts_schema: int | None = None
    scripts_build_file = Path(SCRIPTS_BUILD_INFO_FILE)
    scripts_version_file = Path(SCRIPTS_VERSION_FILE)
    if scripts_build_file.is_file():
        try:
            scripts_build = versioning.BuildInfo.from_dict(
                json.loads(scripts_build_file.read_text(encoding="utf-8"))
            )
            scripts_version = scripts_build.version
            scripts_schema = scripts_build.state_schema
        except Exception as exc:
            _bad(f"deployed scripts build_info.json is unreadable: {exc}")
    elif scripts_version_file.is_file():
        try:
            scripts_version = versioning.parse_version(
                scripts_version_file.read_text(encoding="utf-8").strip()
            )
        except Exception as exc:
            _bad(f"deployed scripts VERSION is unreadable: {exc}")

    if scripts_version is not None:
        if scripts_version != build.version:
            _bad(
                f"deployed scripts are version {scripts_version}, "
                f"running app is {build.version} - run Install / repair"
            )
        elif scripts_schema is not None and scripts_schema != build.state_schema:
            _bad(
                f"deployed scripts use state schema {scripts_schema}, "
                f"running app uses {build.state_schema} - run Install / repair"
            )
        else:
            _ok(f"deployed scripts: version {scripts_version} (matches app)")
    elif not scripts_build_file.is_file() and not scripts_version_file.is_file():
        print("       deployed scripts: no version stamp found")

    installed = None
    installed_path = Path(INSTALLED_INFO_FILE)
    installed_error = ""
    if installed_path.is_file():
        try:
            installed = versioning.read_installed_info(installed_path)
        except Exception as exc:
            installed_error = str(exc)
            _bad(f"installed.json is unreadable: {exc}")

    if installed is not None:
        if installed.version != build.version:
            _bad(
                f"installed.json version {installed.version} != running app "
                f"{build.version} - run Install / repair"
            )
        elif installed.state_schema != build.state_schema:
            _bad(
                f"installed.json state schema {installed.state_schema} != running "
                f"app state schema {build.state_schema} - run Install / repair"
            )
        elif scripts_version is not None and scripts_version != installed.version:
            _bad(
                f"deployed scripts version {scripts_version} != installed.json "
                f"{installed.version} - run Install / repair"
            )
        else:
            _ok(
                f"installed.json: version {installed.version} "
                f"({installed.channel}, state schema {installed.state_schema})"
            )

        canonical_exe = Path(DEST_DIR) / "Switchback.exe"
        recorded_exe = Path(installed.executable) if installed.executable else None
        exe_target = canonical_exe if canonical_exe.is_file() else (
            recorded_exe if recorded_exe is not None and recorded_exe.is_file() else None
        )
        if exe_target is None:
            expected = recorded_exe or canonical_exe
            _bad(f"installed executable is missing: {expected} - run Install / repair")
        elif installed.executable_sha256:
            try:
                actual_hash = versioning.file_sha256(exe_target)
            except OSError as exc:
                _bad(f"installed executable is unreadable: {exc}")
            else:
                if actual_hash.lower() == installed.executable_sha256.lower():
                    _ok(f"installed executable matches installed.json: {exe_target}")
                else:
                    _bad(
                        f"installed executable does not match installed.json "
                        f"({exe_target}) - run Install / repair"
                    )
        else:
            _warn("installed.json has no executable hash; re-run Install / repair to refresh it")
    elif not installed_error and not installed_path.exists():
        if scripts_version is not None:
            _bad("installed.json is missing while scripts are deployed - run Install / repair")
        else:
            _warn("installed.json missing - run Install / repair to record this install")

    update_file = Path(UPDATE_STATE_FILE)
    if update_file.is_file():
        try:
            update_state = json.loads(update_file.read_text(encoding="utf-8"))
            if not isinstance(update_state, dict):
                raise ValueError("not a JSON object")
            status = str(update_state.get("status") or "unknown")
            target = str(
                update_state.get("target_version")
                or update_state.get("version")
                or "?"
            )
            detail = str(update_state.get("last_error") or update_state.get("message") or "")
            message = f"last update: {status} (target {target})"
            if detail:
                message += f" - {detail}"
            if status in ("failed", "rolled_back", "applying", "pending_health"):
                _warn(message)
            else:
                _ok(message)
        except Exception as exc:
            _warn(f"update state is unreadable: {exc}")
    else:
        print("       last update: none recorded")


def main() -> int:
    global _FAILURE_COUNT
    _FAILURE_COUNT = 0
    # Force UTF-8 output safely on Windows consoles
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    print("")
    print("  =============================")
    print("  Switchback - doctor")
    print("  =============================")
    print("")

    # 0. Version / install consistency
    _report_version()

    # 1. Keeper status
    if _is_mutex_held("OpencodeUnlimitedKeeper"):
        _ok("warp-keeper process: running")
    elif _task_exists(TASK_KEEPER):
        _bad(f"warp-keeper down (task installed) - run: schtasks /Run /TN {TASK_KEEPER}")
    else:
        _bad("warp-keeper not running & scheduled task missing - re-run install.ps1")

    # 2. Egress Mode Check (WARP, Tor, or Custom Proxy)
    mode = "warp"
    default_scope = "tun" if sys.platform == "win32" else "isolated"
    warp_scope = default_scope
    try:
        from proxy_chain import get_egress_config
        cfg = get_egress_config()
        mode = cfg.get("mode", "warp")
        warp_scope = cfg.get("warp_scope", default_scope)
    except Exception:
        pass

    print(f"  [i]  active egress mode: {mode.upper()} (scope: {warp_scope})")

    if mode == "tor":
        try:
            from tor_manager import get_active_tor_target, is_portable_tor_running, test_socks5_alive
            tor_target = get_active_tor_target()
            if tor_target:
                alive = test_socks5_alive(tor_target[1], host=tor_target[0])
                if alive:
                    _ok(f"Tor SOCKS5 listening on {tor_target[0]}:{tor_target[1]}")
                else:
                    _warn(f"Tor process detected on {tor_target[0]}:{tor_target[1]}, but SOCKS5 probe failed")
            elif is_portable_tor_running():
                _warn("Tor is starting up - establishing circuit...")
            else:
                _bad("Tor daemon not running - click 'Start Portable Tor' in app")
        except Exception as exc:
            _bad(f"Tor check error: {exc}")

    elif mode == "custom":
        try:
            from proxy_chain import get_current_proxy_spec, relay_state

            spec = get_current_proxy_spec()
            phost, pport = spec["host"], int(spec["port"])
            _ok(f"custom proxy pool active: {phost}:{pport}")
            if spec.get("type") == "relay":
                state = relay_state(spec, timeout=8.0)
                if state.get("ok"):
                    resets = int(state.get("resets_at") or 0)
                    when = ""
                    if resets:
                        when = datetime.fromtimestamp(
                            resets, timezone.utc
                        ).strftime("%Y-%m-%d %H:%M UTC")
                    lane = str(state.get("lane") or "prefix")
                    _ok(
                        f"relay lane {lane} · block {state.get('block') or 'unassigned'} · "
                        f"requests today {state.get('requests', 0)} · resets {when or '?'}"
                    )
                    if state.get("instance"):
                        _ok(
                            f"relay exit {state['instance']} via "
                            f"{state.get('endpoint', '?')} (warp registration)"
                        )
                    elif state.get("source"):
                        _ok(f"relay source address {state['source']}")
                    stats = state.get("stats") or {}
                    if stats:
                        parts = [f"lane {stats.get('lane', '?')}"]
                        if stats.get("prefix_blocks"):
                            parts.append(
                                f"prefix {stats['prefix_blocks']} blocks, "
                                f"{stats.get('prefix_free', '?')} free"
                            )
                        if stats.get("warpgate_instances") is not None:
                            reachable = stats.get("warpgate_reachable")
                            parts.append(
                                f"warpgate {stats['warpgate_instances']} instances"
                                + ("" if reachable else " (unreachable)")
                            )
                        parts.append(f"burnt {stats.get('burnt_blocks', '?')}")
                        _ok("relay capacity: " + " · ".join(parts))
                        if stats.get("warpgate_reachable") is False:
                            _warn(
                                "relay cannot reach its WarpGate host - rotation will "
                                "fall back to the prefix lane only"
                            )
                        if stats.get("free_blocks") == 0:
                            _warn("relay has no spare blocks - add a prefix or WarpGate instances")
                else:
                    _bad(f"relay control API: {state.get('error', 'unreachable')}")
        except Exception as exc:
            _bad(f"custom proxy configuration error: {exc}")

    else:
        # WARP Mode Check
        warp_bin = find_warp_cli()
        if not warp_bin:
            _warn("warp-cli.exe not found - install Cloudflare WARP, or switch to Tor / Custom Proxy mode")
        else:
            connected, warp_m, raw = warp_status(warp_bin)
            if connected:
                mode_tag = f" (mode: {warp_m})" if warp_m else ""
                _ok(f"warp tunnel: connected{mode_tag}")
            else:
                _bad(f"warp not connected ({raw or 'unknown'}) - run opencode-unlimited-hop, or reconnect WARP from the dashboard")

        if warp_scope == "isolated":
            try:
                from tor_manager import test_socks5_alive
                if test_socks5_alive(40000, host="127.0.0.1"):
                    _ok("WARP isolated SOCKS5 proxy: active on 127.0.0.1:40000 (app-only mode)")
                else:
                    _warn("WARP isolated port 40000 not responding - reconnect WARP or switch the scope to Full TUN")
            except Exception:
                pass
        else:
            local_v6 = get_warp_local_v6()
            if local_v6:
                _ok(f"WARP adapter IPv6: {local_v6}")
            else:
                _warn("CloudflareWARP adapter IPv6 missing - switch to App-Only (Isolated) mode or check WARP TUN adapter")

    # 3. Edge pool health cache
    _report_edge_pool(LANE_DIR)

    # 4. External egress check
    egress = get_egress_ip(timeout=8.0)
    if egress:
        if ":" in egress:
            prefix = normalize_v6_64(egress)
            if is_cloudflare_v6(egress):
                _ok(f"egress is cloudflare (warp): {prefix}/64")
            else:
                _ok(f"egress IPv6 verified: {egress}")
        else:
            if mode in ("tor", "custom"):
                # A Tor exit or proxy node is an IPv4 address by design, and a
                # new circuit does move it. Only a WARP /64 is expected to be v6.
                _ok(f"egress is IPv4 ({egress}) - normal for a {mode} exit")
            else:
                # An IPv4 egress cannot be cleared by a /64 rotation: the address
                # the bucket follows never changes. Name it instead of passing.
                _warn(
                    f"egress is IPv4 ({egress}) - rotating a /64 cannot move this "
                    "address; check WARP mode and any IPv4 pin on the inference route"
                )
    else:
        _warn("no external egress check response (offline, tunnel still connecting, or proxy unavailable)")

    # 5. Guard status
    if _is_mutex_held("OpencodeUnlimitedGuard"):
        _ok("zen-guard process: running")
    elif _task_exists(TASK_GUARD):
        _bad(f"zen-guard down (task installed) - run: schtasks /Run /TN {TASK_GUARD}")
    else:
        _bad("zen-guard not running & scheduled task missing - re-run install.ps1")

    if GUARD_STATE_FILE.is_file():
        try:
            data = json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8"))
            hops = data.get("hops", 0)
            bl_count = len([x for x in data.get("blacklist", []) if x])
            print(f"       rotations so far: {hops} · blacklisted /64s: {bl_count}")
        except Exception as exc:
            print(f"       guard state unreadable: {exc}")

    # 6. Firewall kill-switch (optional admin rule)
    if is_killswitch_installed():
        _ok("firewall kill-switch (OUC_LEAKGUARD_CLI): installed")
    else:
        _warn("firewall kill-switch not installed (proxy still fails closed via WARP IPv6 bind; run install.bat as Admin to add firewall rule)")

    # 7. Real opencode binary + PATH shim check
    real_oc = find_opencode_cli()
    if real_oc:
        _ok(f"real opencode CLI: {real_oc}")
    else:
        _bad("real opencode CLI not found")

    # 8. Model traffic: the relay is the only path that rotates
    proxy_up = False
    try:
        with socket.create_connection(("127.0.0.1", SERVICE_PROXY_PORT), timeout=1.5):
            proxy_up = True
    except OSError:
        pass
    relay_up = False
    try:
        with socket.create_connection(("127.0.0.1", RELAY_PORT), timeout=1.5):
            relay_up = True
    except OSError:
        pass
    relay_wired = model_relay_wired()
    if relay_up and relay_wired:
        _ok(f"model traffic -> relay 127.0.0.1:{RELAY_PORT} -> selected egress")
    elif relay_up:
        _warn(
            f"model relay listening on 127.0.0.1:{RELAY_PORT}, but no provider "
            "points at it - re-run install.bat"
        )
    else:
        _warn(
            f"model relay not listening on 127.0.0.1:{RELAY_PORT} - restart "
            "OpencodeUnlimited-Keeper"
        )
    if proxy_up:
        _ok(f"CONNECT proxy listening on 127.0.0.1:{SERVICE_PROXY_PORT}")
    else:
        _warn(
            f"CONNECT proxy not listening on 127.0.0.1:{SERVICE_PROXY_PORT} - "
            "restart OpencodeUnlimited-Keeper"
        )

    which_oc = shutil.which("opencode")
    expected_shim = str(BIN_DIR / "opencode.cmd").lower()
    if which_oc and which_oc.lower() == expected_shim:
        _ok(f"opencode on PATH -> lane ({which_oc})")
    elif which_oc:
        _warn(f"opencode on PATH resolves to {which_oc} instead of {BIN_DIR / 'opencode.cmd'} - open a new terminal or move {BIN_DIR} earlier in PATH")
    else:
        _warn(f"opencode not on PATH - add {BIN_DIR} to User PATH")

    print("")
    if _FAILURE_COUNT:
        noun = "check" if _FAILURE_COUNT == 1 else "checks"
        print(
            f"  {_FAILURE_COUNT} {noun} failed - fix the items marked [X] above."
        )
        print("")
        return 1
    print("  all [OK] = ready. run `opencode` from a fresh terminal.")
    print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
