"""Zen Lane for Windows: launches opencode through an ephemeral WARP IPv6-pinned proxy."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

from ouc_common import (
    LANE_DIR,
    clean_child_env,
    ensure_warp_mode,
    ensure_warp_protocol,
    find_opencode_cli,
    find_opencode_desktop,
    find_warp_cli,
    get_warp_local_v6,
    repair_warp_registration,
    run_warp,
    warp_registration_healthy,
)
from zen_proxy import start_proxy_server

_NO_STANDALONE_CMDS = {
    "service",
    "upgrade",
    "update",
    "uninstall",
    "debug",
}
_INFO_FLAGS = {"--help", "-h", "--version", "-v", "--completions"}


def _needs_tunnel(args: list[str]) -> bool:
    if any(a in _INFO_FLAGS or a.startswith("--completions=") for a in args):
        return False
    for a in args:
        if not a.startswith("-"):
            return a not in _NO_STANDALONE_CMDS
    return True


def _should_add_standalone(args: list[str]) -> bool:
    if any(
        a in ("--standalone", "--server") or a.startswith("--server=")
        for a in args
    ):
        return False
    return _needs_tunnel(args)


def _probe_endpoint(host: str, port: int, socks5: bool = False) -> bool:
    """Cheap but real reachability probe for a local/remote proxy listener."""
    try:
        with socket.create_connection((host, port), timeout=0.8) as sock:
            if socks5:
                try:
                    sock.settimeout(0.8)
                    sock.sendall(b"\x05\x01\x00")
                    resp = sock.recv(2)
                    # 0x00 = no auth accepted, 0xFF = auth methods offered
                    # (the listener is alive; the proxy itself checks creds).
                    if len(resp) == 2 and resp[0] == 5 and resp[1] in (0x00, 0xFF):
                        return True
                    return False
                except OSError:
                    return False
            return True
    except OSError:
        return False


def _upstream_ready(mode: str) -> bool:
    if mode == "tor":
        try:
            from tor_manager import get_active_tor_target

            target = get_active_tor_target()
        except Exception:
            target = None
        if target:
            return _probe_endpoint(str(target[0]), int(target[1]), socks5=True)
        return any(
            _probe_endpoint("127.0.0.1", port, socks5=True)
            for port in (9050, 9150)
        )
    if mode == "custom":
        try:
            from proxy_chain import get_current_proxy_spec

            spec = get_current_proxy_spec()
            host = str(spec.get("host") or "127.0.0.1")
            port = int(spec.get("port") or 10808)
            proxy_type = str(spec.get("type") or "socks5").lower()
        except Exception:
            return False
        return _probe_endpoint(host, port, socks5=proxy_type == "socks5")
    return False


def _ensure_tunnel_up() -> bool:
    """Ensure the selected upstream lane is reachable, repairing WARP once."""
    mode = "warp"
    scope = "tun" if sys.platform == "win32" else "isolated"
    try:
        from proxy_chain import get_egress_config

        cfg = get_egress_config()
        mode = cfg.get("mode", "warp")
        scope = cfg.get("warp_scope", scope)
    except Exception:
        pass

    is_strict = os.environ.get("OUC_STRICT_PROXY") == "1" or (
        LANE_DIR / "strict_proxy.flag"
    ).is_file()

    if mode in ("tor", "custom"):
        if _upstream_ready(mode):
            return True
        # Non-strict mode lets zen-proxy fall back to a direct connection; a
        # strict lane must fail closed instead of silently bypassing Tor/proxy.
        return not is_strict

    def _ready() -> bool:
        if scope == "isolated":
            try:
                with socket.create_connection(("127.0.0.1", 40000), timeout=0.6):
                    return True
            except OSError:
                pass
        return bool(get_warp_local_v6())

    if _ready():
        return True

    warp = find_warp_cli()
    if not warp:
        return True  # zen-proxy provides dual-stack fallback

    if not is_strict:
        return True  # zen-proxy keeps requests working via fallback

    # Strict mode would return a 503 if the tunnel is down, so attempt the
    # same non-destructive repair the keeper uses before giving up.
    if not warp_registration_healthy(warp):
        repair_warp_registration(warp, 2)
    try:
        ensure_warp_protocol("wireguard", warp_bin=warp)
    except Exception:
        pass
    ensure_warp_mode(warp, scope)
    run_warp(["connect"], warp_bin=warp)
    for _ in range(10):
        time.sleep(1.0)
        if _ready():
            return True
    return False


def main() -> int:
    args = sys.argv[1:]

    desktop_mode = False
    if args and args[0] == "--ouc-desktop":
        desktop_mode = True
        args = args[1:]

    if desktop_mode:
        target = find_opencode_desktop()
        if not target:
            print("OpenCode.exe desktop app not found.", file=sys.stderr)
            return 1
    else:
        target = find_opencode_cli()
        if not target:
            print(
                "opencode CLI binary not found - set OUC_REAL_BIN or reinstall OpenCode.",
                file=sys.stderr,
            )
            return 1

    if not _needs_tunnel(args) and not desktop_mode:
        cmd = [target, *args]
        if target.lower().endswith((".cmd", ".bat")):
            cmd = [os.environ.get("COMSPEC", "cmd.exe"), "/c", *cmd]
        return subprocess.run(cmd, env=clean_child_env()).returncode

    if not _ensure_tunnel_up():
        print(
            "[zen-lane] Network tunnel is not accessible (fail-closed strict mode is active).\n"
            "Disable Strict Mode or run: opencode-unlimited-doctor",
            file=sys.stderr,
        )
        return 1

    srv, port, _edge = start_proxy_server(0)
    proxy_url = f"http://127.0.0.1:{port}"
    env = clean_child_env(
        {
            "HTTPS_PROXY": proxy_url,
            "HTTP_PROXY": proxy_url,
            "https_proxy": proxy_url,
            "http_proxy": proxy_url,
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
        }
    )

    launch_args = list(args)
    if desktop_mode:
        launch_args = [f"--proxy-server={proxy_url}", *launch_args]
    elif _should_add_standalone(launch_args):
        launch_args = ["--standalone", *launch_args]

    cmd = [target, *launch_args]
    if target.lower().endswith((".cmd", ".bat")):
        cmd = [os.environ.get("COMSPEC", "cmd.exe"), "/c", *cmd]

    try:
        proc = subprocess.run(cmd, env=env)
        return proc.returncode
    except KeyboardInterrupt:
        return 130
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
