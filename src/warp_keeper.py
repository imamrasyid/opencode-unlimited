"""Windows WARP keeper: keeps the selected WARP mode connected and repairs dropped tunnels."""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

from ouc_common import (
    KEEPER_LOG_FILE,
    RELAY_PORT,
    SERVICE_PROXY_PORT,
    acquire_mutex,
    append_log,
    ensure_dirs,
    ensure_warp_mode,
    ensure_warp_protocol,
    find_warp_cli,
    is_admin,
    is_keeper_paused,
    repair_warp_registration,
    run_warp,
    warp_mode,
    warp_mode_info,
    warp_status,
)
from ouc_firewall import install_killswitch, is_killswitch_installed
from zen_proxy import start_proxy_server
from zen_relay import start_relay_server

TICK_SECONDS = 45
REPAIR_COOLDOWN_SECONDS = 120.0
PROXY_WATCH_SECONDS = 3.0
# A tunnel that cannot connect on one tick may still be mid-reconnect on the
# next, so the hand-over needs a second bad tick before it acts.
WARP_DOWN_TICKS = 2
# How often the keeper tries to hand an automatic Tor detour back to WARP.
AUTO_TOR_PROBE_SECONDS = 240.0
# A mode change that did not stick must not be retried on every tick: each try
# can reconnect the tunnel. Wait this long before touching the mode again.
MODE_DRIFT_RETRY_SECONDS = 300.0
DESKTOP_BRAND_SYNC_SECONDS = 900.0
HEARTBEAT_FILE = KEEPER_LOG_FILE.parent / "heartbeat.txt"
_PROXY_LOCK = threading.Lock()
_last_repair = 0.0
_mode_retry_at = 0.0
_warp_down_ticks = 0
_auto_tor_probe_at = 0.0
_warp_aside_logged = 0.0


def _hand_over_to_tor(mode: str) -> bool:
    """Run the lane on Tor when WARP will not connect.

    Requests already fall back to Tor in that state, and rotation follows the
    configured mode, so staying on WARP would rotate a tunnel that is not
    carrying the traffic. A strict proxy is a deliberate choice and is left
    alone.
    """
    if mode not in ("warp", "clean"):
        return False
    try:
        from proxy_chain import move_to_tor_if_ready
    except Exception:
        return False
    if not move_to_tor_if_ready("keeper"):
        return False
    append_log(
        KEEPER_LOG_FILE,
        "WARP will not connect and Tor is up - the lane switched to Tor; pick WARP "
        "in the dashboard once it recovers",
    )
    return True


def _heartbeat() -> None:
    """Cheap liveness signal the app checks; a running but hung keeper stops writing this."""
    try:
        HEARTBEAT_FILE.write_text(str(int(time.time())), encoding="utf-8")
    except Exception:
        pass


def _active_scope() -> str:
    default_scope = "tun" if sys.platform == "win32" else "isolated"
    try:
        from proxy_chain import get_egress_config

        return str(get_egress_config().get("warp_scope", default_scope))
    except Exception:
        return default_scope


def _scope_for_operation_mode(mode: str) -> str:
    if mode == "proxy":
        return "isolated"
    if mode == "warp":
        return "tun"
    return ""


def _reconcile_scope_with_locked_mode(warp_bin: str, scope: str) -> str:
    """Align the saved scope with a WARP client that owns operation_mode.

    The Cloudflare WARP desktop app can pin operation_mode (the GUI's Warp /
    TUN mode). In that state ``warp-cli mode proxy`` reports success, drops the
    tunnel to reconnect, and is immediately overwritten. Chasing that drift on
    every tick is a reconnect loop, so accept the mode the client owns and
    persist the matching scope once.
    """
    try:
        current_mode, source = warp_mode_info(warp_bin=warp_bin)
    except Exception:
        return scope
    if source != "consumer_overrides":
        return scope
    actual_scope = _scope_for_operation_mode(current_mode)
    if not actual_scope or actual_scope == scope:
        return scope
    try:
        from proxy_chain import get_egress_config, set_egress_config

        cfg = get_egress_config()
        target_mode = str(cfg.get("mode", "warp"))
        if target_mode not in ("warp", "clean"):
            return scope
        set_egress_config(
            target_mode,
            custom_proxy=str(cfg.get("custom_proxy", "127.0.0.1:10808")),
            custom_type=str(cfg.get("custom_type", "socks5")),
            warp_scope=actual_scope,
        )
    except Exception:
        return scope
    append_log(
        KEEPER_LOG_FILE,
        f"WARP client owns operation mode ({current_mode} via consumer_overrides) - "
        f"scope aligned {scope} -> {actual_scope}",
    )
    return actual_scope


def _wait_connected(warp_bin: str, attempts: int = 10) -> bool:
    for _ in range(attempts):
        time.sleep(1.0)
        connected, _, _ = warp_status(warp_bin=warp_bin, force=True)
        if connected:
            return True
    return False


def _connect(warp_bin: str, scope: str) -> bool:
    ensure_warp_mode(warp_bin, scope)
    ensure_warp_protocol("wireguard", warp_bin=warp_bin)
    run_warp(["connect"], warp_bin=warp_bin, timeout=12.0)
    return _wait_connected(warp_bin)


def _registration_missing(raw: str) -> bool:
    low = (raw or "").lower()
    return any(
        marker in low
        for marker in ("registration missing", "not registered", "no registration")
    )


def ensure_connected(warp_bin: str | None = None) -> bool:
    """Keep the WARP tunnel connected without resetting a healthy session."""
    global _last_repair, _mode_retry_at

    if not warp_bin:
        warp_bin = find_warp_cli()
    if not warp_bin:
        return False

    scope = _reconcile_scope_with_locked_mode(warp_bin, _active_scope())
    desired_mode = "proxy" if scope == "isolated" else "warp"
    connected, _mode, raw = warp_status(warp_bin=warp_bin, force=True)
    if connected:
        current_mode = warp_mode(warp_bin=warp_bin)
        if not current_mode or current_mode == desired_mode:
            return True
        # The selected scope changed while the tunnel stayed up. Apply the
        # mode before returning so the isolated proxy port is actually bound.
        now = time.monotonic()
        if now < _mode_retry_at:
            return True
        append_log(
            KEEPER_LOG_FILE,
            f"operation mode drift ({current_mode} -> {desired_mode}) - applying selected scope",
        )
        if not ensure_warp_mode(warp_bin, scope):
            # The mode request did not take effect. Leave the connected tunnel
            # alone instead of falling through and reconnecting it every tick.
            _mode_retry_at = now + MODE_DRIFT_RETRY_SECONDS
            append_log(
                KEEPER_LOG_FILE,
                f"operation mode drift could not be applied - leaving the connected "
                f"tunnel alone and retrying in {int(MODE_DRIFT_RETRY_SECONDS)}s",
            )
            return True
        if _wait_connected(warp_bin, 8):
            _mode_retry_at = 0.0
            return True
        _, _, raw = warp_status(warp_bin=warp_bin, force=True)

    low = (raw or "").lower()
    if "connecting" in low or "reconnecting" in low:
        if _wait_connected(warp_bin, 8):
            return True
        _, _, raw = warp_status(warp_bin=warp_bin, force=True)

    if _registration_missing(raw):
        append_log(KEEPER_LOG_FILE, "registration missing - creating a new one")
        if not repair_warp_registration(warp_bin, 3):
            return False
        raw = ""

    if _connect(warp_bin, scope):
        return True

    if time.monotonic() - _last_repair < REPAIR_COOLDOWN_SECONDS:
        return False
    _last_repair = time.monotonic()

    append_log(KEEPER_LOG_FILE, "tunnel disconnected - renewing keys and reconnecting")
    run_warp(["tunnel", "rotate-keys"], warp_bin=warp_bin, timeout=15.0)
    if _connect(warp_bin, scope):
        return True

    _, _, raw = warp_status(warp_bin=warp_bin, force=True)
    if _registration_missing(raw):
        if repair_warp_registration(warp_bin, 3) and _connect(warp_bin, scope):
            return True
    return False


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return True
    except OSError:
        return False


def _start_service_proxy(quiet: bool = False) -> object | None:
    with _PROXY_LOCK:
        if _port_open(SERVICE_PROXY_PORT):
            return None
        try:
            srv, bound_port, edge = start_proxy_server(SERVICE_PROXY_PORT)
            if not quiet:
                append_log(
                    KEEPER_LOG_FILE,
                    f"service proxy listening on 127.0.0.1:{bound_port} (edge={edge})",
                )
            return srv
        except Exception as exc:
            if not quiet:
                append_log(
                    KEEPER_LOG_FILE,
                    f"service proxy bind failed on port {SERVICE_PROXY_PORT}: {exc}",
                )
            return None


def _start_relay(quiet: bool = False) -> object | None:
    """Serve the loopback OpenAI-compatible endpoint the client is pointed at.

    Without it the client dials the inference host itself and no rotation has
    anything to rotate, so the relay is part of the lane rather than a bonus.
    """
    with _PROXY_LOCK:
        if _port_open(RELAY_PORT):
            return None
        try:
            srv, bound_port = start_relay_server(RELAY_PORT)
            if not quiet:
                append_log(
                    KEEPER_LOG_FILE,
                    f"model relay listening on 127.0.0.1:{bound_port}",
                )
            return srv
        except Exception as exc:
            if not quiet:
                append_log(
                    KEEPER_LOG_FILE,
                    f"model relay bind failed on port {RELAY_PORT}: {exc}",
                )
            return None


def _desktop_brand_pending(desktop_brand) -> bool:
    """Cheap change detector: pending intent or an archive that no longer matches state."""
    try:
        if desktop_brand.INTENT_FILE.is_file() or desktop_brand._restore_intent_path().is_file():
            return True
    except Exception:
        pass
    try:
        if not desktop_brand.STATE_FILE.is_file():
            return False
        data = json.loads(desktop_brand.STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return False
        asar = data.get("asar")
        expected_size = int(data.get("archive_bytes", 0) or 0)
        expected_mtime = int(data.get("archive_mtime_ns", 0) or 0)
        if asar and expected_size and expected_mtime:
            st = Path(str(asar)).stat()
            return st.st_size != expected_size or st.st_mtime_ns != expected_mtime
    except Exception:
        pass
    return False


def _desktop_brand_once(state: dict, now: float | None = None) -> dict:
    """Keep the desktop copy patch in place after an app update.

    Resolving the install and checking the archive is too much work for every
    45 s tick, so it runs on startup, then every ``DESKTOP_BRAND_SYNC_SECONDS``,
    or immediately when an apply/restore intent is waiting or the stored archive
    stamp no longer matches the file on disk. The result is logged when it
    changes rather than every tick, so the keeper log still reads like a history
    instead of a pulse.
    """
    current = time.monotonic() if now is None else now
    try:
        import desktop_brand
    except Exception as exc:
        result = f"error: {exc}"
    else:
        last = state.get("desktop_brand_at")
        due = last is None or current - float(last) >= DESKTOP_BRAND_SYNC_SECONDS
        if not due and not _desktop_brand_pending(desktop_brand):
            return state
        try:
            result = desktop_brand.sync_copy()
        except Exception as exc:
            result = f"error: {exc}"
        state["desktop_brand_at"] = current
    if result != state.get("desktop_brand"):
        state["desktop_brand"] = result
        if result not in ("ok", "off"):
            append_log(KEEPER_LOG_FILE, f"desktop copy: {result}")
    return state


def _service_watchdog() -> None:
    """Keep the loopback proxy and the model relay served.

    Both are part of the lane the client is pointed at, so a bind that fails is
    retried from here instead of waiting for the next restart to notice.
    """
    servers = []  # keep references so the servers are not garbage collected
    bind_failing = False
    relay_failing = False
    while True:
        try:
            if not _port_open(SERVICE_PROXY_PORT):
                srv = _start_service_proxy(quiet=True)
                if srv is not None:
                    servers.append(srv)
                    bind_failing = False
                elif not bind_failing:
                    append_log(
                        KEEPER_LOG_FILE,
                        f"service proxy is not listening on port {SERVICE_PROXY_PORT}; retrying every "
                        f"{int(PROXY_WATCH_SECONDS)}s",
                    )
                    bind_failing = True
            if not _port_open(RELAY_PORT):
                srv = _start_relay(quiet=True)
                if srv is not None:
                    servers.append(srv)
                    relay_failing = False
                elif not relay_failing:
                    append_log(
                        KEEPER_LOG_FILE,
                        f"model relay is not listening on port {RELAY_PORT}; retrying every "
                        f"{int(PROXY_WATCH_SECONDS)}s",
                    )
                    relay_failing = True
        except Exception:
            pass
        time.sleep(PROXY_WATCH_SECONDS)


def _egress_mode() -> str:
    try:
        from proxy_chain import get_egress_config

        return str(get_egress_config().get("mode", "warp"))
    except Exception:
        return "warp"


def _return_to_warp_if_recovered(mode: str, warp_bin: str | None, scope: str) -> str:
    """Undo the lane's own Tor detour once WARP answers again.

    Only a detour this keeper made is undone. A route the user picked, and the
    guard's move when WARP's addresses stopped earning anything, stay where
    they are: those were decisions, not a tunnel that happened to be down.
    """
    global _auto_tor_probe_at

    if mode != "tor" or not warp_bin:
        return mode
    try:
        from proxy_chain import auto_tor_active, auto_tor_source, clear_auto_tor
    except Exception:
        return mode
    if not auto_tor_active() or auto_tor_source() != "keeper":
        return mode
    now = time.monotonic()
    if now < _auto_tor_probe_at:
        return mode
    _auto_tor_probe_at = now + AUTO_TOR_PROBE_SECONDS
    if not ensure_connected(warp_bin):
        return mode
    try:
        from proxy_chain import get_egress_config, set_egress_config

        cfg = get_egress_config()
        set_egress_config(
            "warp",
            custom_proxy=str(cfg.get("custom_proxy", "127.0.0.1:10808")),
            custom_type=str(cfg.get("custom_type", "socks5")),
            warp_scope=str(cfg.get("warp_scope", scope)),
        )
    except Exception:
        return mode
    clear_auto_tor()
    append_log(KEEPER_LOG_FILE, "WARP answers again - the lane went back to the route you picked")
    return "warp"


def _keep_warp_out_of_the_way(mode: str, scope: str, warp_bin: str | None) -> None:
    """Park WARP in proxy mode so it cannot capture a Tor or custom route."""
    global _warp_aside_logged

    try:
        from proxy_chain import apply_warp_for_egress

        status = apply_warp_for_egress(mode, scope, warp_bin=warp_bin)
    except Exception:
        return
    if status == "connect-failed" and time.monotonic() - _warp_aside_logged > 600:
        _warp_aside_logged = time.monotonic()
        append_log(
            KEEPER_LOG_FILE,
            "WARP would not move to proxy mode; a system tunnel left up would swallow this route",
        )


def main() -> int:
    global _warp_down_ticks
    ensure_dirs()
    mutex = acquire_mutex("OpencodeUnlimitedKeeper")
    if mutex is None:
        return 0

    warp_bin = find_warp_cli()
    append_log(KEEPER_LOG_FILE, f"keeper up (tick={TICK_SECONDS}s, warp={'found' if warp_bin else 'none'})")
    _heartbeat()

    # Start the desktop/service proxy on 41987 so every egress mode is routable.
    proxy_srv = _start_service_proxy()
    reported_external = proxy_srv is None and _port_open(SERVICE_PROXY_PORT)
    # The relay is what the client's provider entry points at. It carries the
    # model calls, so rotating the egress above it actually changes the address
    # the inference host sees.
    relay_srv = _start_relay()
    threading.Thread(target=_service_watchdog, daemon=True).start()
    brand_state: dict = {}

    # On startup, allow network interface initialization if booting and warp is installed
    if warp_bin:
        for _ in range(6):
            rc, _ = run_warp(["status"], warp_bin=warp_bin, timeout=8.0)
            if rc == 0:
                break
            time.sleep(8)

    while True:
        try:
            _heartbeat()
            brand_state = _desktop_brand_once(brand_state)
            if proxy_srv is None and not _port_open(SERVICE_PROXY_PORT):
                proxy_srv = _start_service_proxy()
            elif proxy_srv is None and not reported_external:
                append_log(KEEPER_LOG_FILE, "service proxy is already listening")
                reported_external = True

            if warp_bin is None:
                warp_bin = find_warp_cli()

            mode = _egress_mode()
            scope = _active_scope()

            if mode in ("warp", "clean"):
                if warp_bin and not is_keeper_paused():
                    if ensure_connected(warp_bin):
                        _warp_down_ticks = 0
                    else:
                        _warp_down_ticks += 1
                        if _warp_down_ticks >= WARP_DOWN_TICKS and _hand_over_to_tor(mode):
                            _warp_down_ticks = 0
                    if is_admin() and (
                        os.environ.get("OUC_FIREWALL_KILLSWITCH") == "1"
                        or is_killswitch_installed()
                    ):
                        if not is_killswitch_installed():
                            install_killswitch()
            else:
                # Tor and custom routes cannot work under a live WARP TUN
                # tunnel: it captures their own outbound connections.
                mode = _return_to_warp_if_recovered(mode, warp_bin, scope)
                if mode not in ("warp", "clean"):
                    _keep_warp_out_of_the_way(mode, scope, warp_bin)

            if mode == "tor":
                # Restart the managed Tor daemon only when its process is gone,
                # or when a live process has not opened its SOCKS port after a
                # generous bootstrap window. Restarting on every tick would kill
                # a slow first bootstrap before it completes.
                try:
                    from tor_manager import (
                        TOR_PID_FILE,
                        get_active_tor_target,
                        is_portable_tor_running,
                        start_portable_tor,
                        stop_portable_tor,
                    )
                    if not get_active_tor_target():
                        if not is_portable_tor_running():
                            start_portable_tor()
                        else:
                            try:
                                age = time.time() - TOR_PID_FILE.stat().st_mtime
                            except OSError:
                                age = 0.0
                            if age > 240.0:
                                append_log(
                                    KEEPER_LOG_FILE,
                                    "Tor SOCKS port did not open within 240s - restarting Tor",
                                )
                                stop_portable_tor()
                                start_portable_tor()
                except Exception:
                    pass
        except Exception as exc:
            append_log(KEEPER_LOG_FILE, f"keeper error: {exc}")
        time.sleep(TICK_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
