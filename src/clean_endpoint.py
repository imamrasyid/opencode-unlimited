"""Clean Cloudflare WARP endpoint switcher for restricted countries."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import time
from ouc_common import find_warp_cli, get_egress_ip, run_warp, warp_status

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_ENDPOINT_FORBIDDEN = (
    "://",
    "/",
    "\\",
    "@",
    "?",
    "#",
    ";",
    ",",
    "'",
    '"',
    "`",
    "$",
    "|",
    "&",
    "(",
    ")",
    "<",
    ">",
    "%",
)

KNOWN_CLEAN_ENDPOINTS = (
    # Standard Cloudflare WireGuard (Port 2408)
    "162.159.192.1:2408",
    "162.159.192.2:2408",
    "162.159.193.1:2408",
    "162.159.193.5:2408",
    "162.159.195.1:2408",
    "188.114.96.1:2408",
    "188.114.97.1:2408",
    "188.114.98.1:2408",
    "188.114.99.1:2408",
    # Alternative Port 500 (IPsec IKE - universally unblocked by ISPs)
    "162.159.192.1:500",
    "162.159.193.1:500",
    "188.114.96.1:500",
    "188.114.97.1:500",
    # Alternative Port 4500 (IPsec NAT-T - bypasses UDP 2408 filtering)
    "162.159.192.1:4500",
    "162.159.193.1:4500",
    "188.114.96.1:4500",
    "188.114.97.1:4500",
    # Alternative Port 1701 (L2TP / Anycast bypass)
    "162.159.192.1:1701",
    "162.159.193.1:1701",
    # High-port Cloudflare WireGuard endpoints
    "162.159.192.1:854",
    "162.159.193.1:854",
    "162.159.192.1:880",
    "162.159.193.1:880",
)


def normalize_endpoint(endpoint: str) -> tuple[bool, str]:
    """Validate a WARP endpoint as ``host:port`` and return its normal form.

    Only an IPv4 address, a bracketed IPv6 address, or a DNS hostname with an
    explicit TCP/UDP port is accepted. Schemes, paths, credentials, whitespace
    and shell metacharacters are rejected before anything reaches warp-cli.
    """
    if not isinstance(endpoint, str):
        return False, ""
    value = endpoint.strip()
    if not value or len(value) > 260:
        return False, ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value):
        return False, ""
    if any(token in value for token in _ENDPOINT_FORBIDDEN):
        return False, ""

    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return False, ""
        host = value[1:end]
        rest = value[end + 1 :]
        if not rest.startswith(":"):
            return False, ""
        port_text = rest[1:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False, ""
        normalized_host = f"[{host}]"
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep or not host or not port_text or ":" in host:
            return False, ""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            # All-numeric dotted hosts (999.999.999.999) are malformed IPv4
            # literals, never valid DNS names.
            if re.fullmatch(r"[0-9.]+", host):
                return False, ""
            if not _HOSTNAME_RE.match(host):
                return False, ""
        else:
            if address.version != 4:
                return False, ""
        normalized_host = host

    if not re.fullmatch(r"[0-9]{1,5}", port_text):
        return False, ""
    port = int(port_text)
    if not 1 <= port <= 65535:
        return False, ""
    return True, f"{normalized_host}:{port}"


def test_endpoint_latency(endpoint: str, timeout: float = 1.5) -> float | None:
    """Measure round-trip latency to a Cloudflare WireGuard endpoint in milliseconds."""
    valid, normalized = normalize_endpoint(endpoint)
    if not valid:
        return None
    host, _, _ = normalized.rpartition(":")
    host = host.strip("[]")
    is_win = platform.system().lower() == "windows"
    timeout_ms = max(500, int(timeout * 1000))
    cmd = (
        ["ping", "-n", "1", "-w", str(timeout_ms), host]
        if is_win
        else ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    )
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 0.5)
        if proc.returncode == 0:
            m = re.search(r"time[=<](\d+(?:\.\d+)?)\s*ms", proc.stdout, re.IGNORECASE)
            if m:
                return round(float(m.group(1)), 1)
            return 1.0
    except Exception:
        pass

    # Fallback to TCP ping if ICMP is dropped by local policy
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, 80), timeout=timeout):
            return round((time.perf_counter() - t0) * 1000.0, 1)
    except Exception:
        return None


def set_custom_endpoint(endpoint: str) -> tuple[bool, str]:
    """Force Cloudflare WARP client to connect via a specific endpoint IP:PORT."""
    valid, endpoint = normalize_endpoint(endpoint)
    if not valid:
        return False, (
            "Invalid WARP endpoint: expected IP-or-host:port "
            "(for example 162.159.192.1:2408)."
        )
    warp_bin = find_warp_cli()
    if not warp_bin:
        return False, "Cloudflare warp-cli.exe not found."

    # Ensure WireGuard protocol is active to avoid MASQUE HTTP/3 MITM errors (CF_HAPPY_EYEBALLS_MITM_FAILURE).
    # Only set protocol if not already WireGuard, to prevent unnecessary tunnel teardown.
    try:
        from ouc_common import ensure_warp_protocol
        ensure_warp_protocol("wireguard", warp_bin=warp_bin)
    except Exception:
        pass

    rc, msg = run_warp(["tunnel", "endpoint", "set", endpoint], warp_bin=warp_bin)
    if rc == 0:
        run_warp(["tunnel", "rotate-keys"], warp_bin=warp_bin)
        run_warp(["connect"], warp_bin=warp_bin)
        raw = msg
        for _ in range(10):
            time.sleep(0.8)
            conn, _, raw = warp_status(warp_bin, force=True)
            raw_low = (raw or "").lower()
            # "unstable" only means elevated latency; traffic still flows.
            if conn and "unable" not in raw_low and "mitm" not in raw_low:
                return True, f"Cloudflare WARP endpoint connected to {endpoint} (WireGuard)."
        detail = (raw or "").strip()
        return False, (
            f"Endpoint {endpoint} was set but WARP did not connect"
            + (f": {detail}" if detail else ".")
        )
    return False, f"Failed to set endpoint: {msg}"


def reset_custom_endpoint() -> tuple[bool, str]:
    """Reset Cloudflare WARP endpoint to official default with WireGuard protocol."""
    warp_bin = find_warp_cli()
    if not warp_bin:
        return False, "Cloudflare warp-cli.exe not found."

    rc, msg = run_warp(["tunnel", "endpoint", "reset"], warp_bin=warp_bin)
    if rc != 0:
        return False, f"Failed to reset the WARP endpoint: {msg}"
    try:
        from ouc_common import ensure_warp_protocol
        ensure_warp_protocol("wireguard", warp_bin=warp_bin)
    except Exception:
        pass
    run_warp(["tunnel", "rotate-keys"], warp_bin=warp_bin)
    run_warp(["connect"], warp_bin=warp_bin)
    raw = ""
    for _ in range(10):
        time.sleep(0.8)
        conn, _, raw = warp_status(warp_bin, force=True)
        if conn:
            return True, "Cloudflare WARP endpoint reset to the default (WireGuard protocol)."
    detail = (raw or "").strip()
    return False, (
        "Endpoint reset, but WARP did not reconnect"
        + (f": {detail}" if detail else ".")
    )


def _warp_route_healthy(timeout: float = 4.0) -> tuple[bool, str]:
    """Verify WARP is connected and that the active tunnel actually carries traffic."""
    mode = "warp"
    scope = "tun" if platform.system().lower() == "windows" else "isolated"
    try:
        from proxy_chain import get_egress_config

        cfg = get_egress_config()
        mode = str(cfg.get("mode", mode))
        scope = str(cfg.get("warp_scope", scope))
    except Exception:
        pass

    warp_bin = find_warp_cli()
    if warp_bin:
        connected, _, raw = warp_status(warp_bin, force=True)
        low = (raw or "").lower()
        if not connected or "unable" in low or "mitm" in low:
            return False, f"WARP is not connected ({raw or 'unknown'})"

    if mode not in ("warp", "clean"):
        # The WARP tunnel is parked while Tor or a custom proxy carries traffic.
        return True, ""

    if scope == "isolated":
        try:
            from tor_manager import test_socks5_alive

            if not test_socks5_alive(40000, host="127.0.0.1"):
                return False, "isolated WARP SOCKS proxy 127.0.0.1:40000 is not responding"
        except Exception as exc:
            return False, f"isolated WARP probe failed: {exc}"
        return True, ""

    egress = get_egress_ip(timeout=timeout)
    if not egress:
        return False, "no egress response through the WARP tunnel"
    return True, egress


def auto_heal_warp_endpoint(timeout: float = 1.0) -> tuple[bool, str]:
    """Benchmark clean endpoints, connect, and verify the tunnel carries traffic."""
    from concurrent.futures import ThreadPoolExecutor

    try:
        from proxy_chain import get_egress_config

        active_mode = str(get_egress_config().get("mode", "warp"))
    except Exception:
        active_mode = "warp"
    if active_mode not in ("warp", "clean"):
        return False, "Auto-heal is only available while WARP is the active egress."

    results: list[tuple[float, str]] = []
    with ThreadPoolExecutor(max_workers=10) as executor:
        future_map = {
            executor.submit(test_endpoint_latency, ep, timeout): ep
            for ep in KNOWN_CLEAN_ENDPOINTS
        }
        for fut in future_map:
            ep = future_map[fut]
            try:
                lat = fut.result()
                if lat is not None:
                    results.append((lat, ep))
            except Exception:
                pass

    if not results:
        return False, "No responsive clean endpoints found."

    results.sort(key=lambda x: x[0])
    failures: list[str] = []
    # Try the fastest few candidates; an ICMP reply only proves the edge is
    # reachable, not that WireGuard handshakes and egress actually work.
    for lat, endpoint in results[:3]:
        ok, msg = set_custom_endpoint(endpoint)
        if not ok:
            failures.append(f"{endpoint}: {msg}")
            continue
        healthy, detail = _warp_route_healthy()
        if healthy:
            suffix = f", egress {detail}" if detail else ""
            return True, f"Auto-healed connection using {endpoint} ({lat}ms{suffix})"
        failures.append(f"{endpoint}: {detail}")
    return False, (
        "No clean endpoint passed WARP verification"
        + (f": {'; '.join(failures[-3:])}" if failures else ".")
    )
