"""Validated Cloudflare edge pool with a small persistent health cache.

The seed addresses are only bootstrap candidates: an edge is trusted after a
real TCP connect, a TLS handshake with the ``opencode.ai`` SNI, and a
``/cdn-cgi/trace`` response from that exact address. Results live in
``lane/edge_pool.json`` so the proxy, dashboard, and doctor all read the same
truth. Validation is gated on a healthy WARP TUN route; isolated scope and
Tor/custom egress never validate or mark edges bad.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import ouc_common
from ouc_common import (
    _FALLBACK_OPENCODE_AAAA,
    fetch_opencode_aaaa_pool,
    get_warp_local_v6,
)

CACHE_FILENAME = "edge_pool.json"
HEALTH_TTL_SECONDS = 300.0
RUNTIME_COOLDOWN_SECONDS = 120.0
VALIDATE_TIMEOUT = 5.0
MAX_VALIDATE_WORKERS = 8
TRACE_HOST = "opencode.ai"
TRACE_PORT = 443
TRACE_PATH = "/cdn-cgi/trace"

_STATUS_RE = re.compile(r"^HTTP/\d+(?:\.\d+)?\s+2\d\d\b")
_CACHE_LOCK = threading.Lock()
_VALIDATE_LOCK = threading.Lock()
_REFRESH_LOCK = threading.Lock()
_REFRESH_ACTIVE: set[str] = set()
_CACHE_FILE_LOCK_TIMEOUT = 10.0


def _lane_dir(lane_dir: Path | str | None) -> Path:
    return Path(lane_dir) if lane_dir is not None else ouc_common.LANE_DIR


def cache_path(lane_dir: Path | str | None = None) -> Path:
    return _lane_dir(lane_dir) / CACHE_FILENAME


def _normalize_addr(value: object) -> str:
    raw = str(value or "").strip().split("%", 1)[0]
    if not raw:
        return ""
    try:
        return str(ipaddress.IPv6Address(raw))
    except ValueError:
        return ""


def _new_runtime() -> dict:
    return {
        "failures": 0,
        "successes": 0,
        "stream_resets": 0,
        "failed_at": 0.0,
        "ok_at": 0.0,
        "last_reset_at": 0.0,
        "last_error": "",
    }


def _normalize_runtime(value: object) -> dict:
    runtime = _new_runtime()
    if not isinstance(value, dict):
        return runtime
    for key in ("failures", "successes", "stream_resets"):
        try:
            runtime[key] = max(0, int(value.get(key) or 0))
        except (TypeError, ValueError):
            pass
    for key in ("failed_at", "ok_at", "last_reset_at"):
        try:
            runtime[key] = max(0.0, float(value.get(key) or 0))
        except (TypeError, ValueError):
            pass
    runtime["last_error"] = str(value.get("last_error") or "")[:160]
    return runtime


def _runtime_available(entry: dict, now: float) -> bool:
    runtime = entry.get("runtime")
    if not isinstance(runtime, dict):
        return True
    try:
        failed_at = float(runtime.get("failed_at") or 0)
        ok_at = float(runtime.get("ok_at") or 0)
    except (TypeError, ValueError):
        return True
    return not (failed_at > ok_at and now - failed_at < RUNTIME_COOLDOWN_SECONDS)


def _latency_key(entry: object, addr: str) -> tuple[float, str]:
    if isinstance(entry, dict):
        for key in ("tls_ms", "tcp_ms"):
            value = entry.get(key)
            if value is not None:
                try:
                    return (float(value), addr)
                except (TypeError, ValueError):
                    pass
    return (float("inf"), addr)


# ----------------------------------------------------------------- discovery


def discover_candidates(include_seed: bool = True) -> dict[str, list[str]]:
    """Return candidate addresses mapped to where they came from.

    Live DNS/DoH answers are tagged ``discovery``. The fixed seed list is only
    added as an untrusted ``seed`` bootstrap set; nothing is trusted until it
    passes the trace probe.
    """
    origins: dict[str, list[str]] = {}
    try:
        discovered = fetch_opencode_aaaa_pool()
    except Exception:
        discovered = []
    for raw in discovered or []:
        addr = _normalize_addr(raw)
        if not addr:
            continue
        tags = origins.setdefault(addr, [])
        if "discovery" not in tags:
            tags.append("discovery")
    if include_seed:
        for raw in _FALLBACK_OPENCODE_AAAA:
            addr = _normalize_addr(raw)
            if not addr:
                continue
            tags = origins.setdefault(addr, [])
            if "seed" not in tags:
                tags.append("seed")
    return origins


# ---------------------------------------------------------------- validation


def _parse_trace_response(raw: bytes) -> tuple[str, str, str]:
    text = raw.decode("utf-8", errors="replace")
    head, sep, body = text.partition("\r\n\r\n")
    if not sep and "\n\n" in text:
        head, _, body = text.partition("\n\n")
    status = ""
    for line in head.splitlines():
        if line.startswith("HTTP/"):
            status = line.strip()
            break
    trace: dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        trace[key.strip()] = value.strip()
    return status, trace.get("colo", ""), trace.get("ip", "")


def validate_edge(
    addr: str,
    *,
    host: str = TRACE_HOST,
    port: int = TRACE_PORT,
    timeout: float = VALIDATE_TIMEOUT,
) -> dict:
    """Probe one IPv6 address with TCP, TLS SNI, and ``/cdn-cgi/trace``."""
    started = time.monotonic()
    deadline = started + max(0.2, float(timeout))
    result: dict = {
        "addr": _normalize_addr(addr) or str(addr).strip(),
        "ok": False,
        "status": "",
        "colo": "",
        "egress": "",
        "tcp_ms": None,
        "tls_ms": None,
        "error": "",
        "checked_at": int(time.time()),
    }
    if not result["addr"]:
        result["error"] = "invalid IPv6 address"
        return result
    sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(max(0.2, deadline - time.monotonic()))
        sock.connect((result["addr"], port))
        result["tcp_ms"] = int((time.monotonic() - started) * 1000)

        context = ssl.create_default_context()
        remaining = max(0.2, deadline - time.monotonic())
        sock.settimeout(remaining)
        tls_sock = context.wrap_socket(sock, server_hostname=host)
        sock = None
        result["tls_ms"] = int((time.monotonic() - started) * 1000)

        request = (
            f"GET {TRACE_PATH} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: opencode-unlimited-edge-check\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        remaining = max(0.2, deadline - time.monotonic())
        tls_sock.settimeout(remaining)
        tls_sock.sendall(request)

        chunks: list[bytes] = []
        total = 0
        while total < 65536:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if chunks:
                    break
                raise TimeoutError("trace response timed out")
            tls_sock.settimeout(max(0.05, remaining))
            try:
                data = tls_sock.recv(4096)
            except socket.timeout:
                if chunks:
                    break
                raise
            if not data:
                break
            chunks.append(data)
            total += len(data)
            joined = b"".join(chunks)
            if b"\r\n\r\n" in joined and b"colo=" in joined and b"ip=" in joined:
                break
        raw = b"".join(chunks)
        status, colo, egress = _parse_trace_response(raw)
        result["status"] = status
        result["colo"] = colo
        result["egress"] = egress
        if not _STATUS_RE.match(status):
            result["error"] = f"unexpected HTTP trace status: {status or 'none'}"
            return result
        result["ok"] = True
        result["error"] = ""
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"[:240]
        return result
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# --------------------------------------------------------------------- cache


def load_cache(lane_dir: Path | str | None = None) -> dict:
    try:
        data = json.loads(cache_path(lane_dir).read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    if not isinstance(data.get("edges"), dict):
        data["edges"] = {}
    return data


def _save_cache(data: dict, lane_dir: Path | str | None = None) -> None:
    # Unique temp file per write: proxy and dashboard are separate processes and
    # may persist the same cache concurrently. A fixed ``.tmp`` name lets one
    # process truncate the other's half-written JSON before either replaces it.
    ouc_common.atomic_write_text(
        cache_path(lane_dir), json.dumps(data, indent=2, sort_keys=True)
    )


@contextlib.contextmanager
def _cache_file_lock(lane_dir: Path | str | None = None):
    """Serialize read-modify-write cycles across proxy and dashboard processes."""
    lock_path = cache_path(lane_dir).with_name(CACHE_FILENAME + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    locked = False
    try:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\0")
                fh.flush()
            deadline = time.monotonic() + _CACHE_FILE_LOCK_TIMEOUT
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timed out waiting for edge cache lock")
                    time.sleep(0.02)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            locked = True
        yield
    finally:
        try:
            if locked:
                if sys.platform == "win32":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


def gate_label(gate: dict | None) -> str:
    gate = gate if isinstance(gate, dict) else {}
    if gate.get("ok"):
        return "WARP healthy"
    reason = str(gate.get("reason") or "")
    if reason == "warp_scope_isolated":
        return "isolated WARP scope uses SOCKS and does not pin edges"
    if reason == "warp_unhealthy":
        return "WARP tunnel is not healthy"
    if reason.startswith("egress_"):
        return f"{reason[len('egress_'):]} egress does not use Cloudflare edges"
    return reason or "validation paused"


def health_gate() -> dict:
    """Return whether edge validation is safe to run right now."""
    try:
        from proxy_chain import get_egress_config

        cfg = get_egress_config()
    except Exception:
        cfg = {"mode": "warp", "warp_scope": "tun" if sys.platform == "win32" else "isolated"}
    mode = str(cfg.get("mode", "warp"))
    default_scope = "tun" if sys.platform == "win32" else "isolated"
    scope = str(cfg.get("warp_scope", default_scope))
    gate = {"ok": False, "reason": "", "mode": mode, "scope": scope, "local_v6": ""}
    if mode not in ("warp", "clean"):
        gate["reason"] = f"egress_{mode}"
        return gate
    if scope == "isolated":
        gate["reason"] = "warp_scope_isolated"
        return gate
    try:
        local_v6 = get_warp_local_v6()
    except Exception:
        local_v6 = None
    if not local_v6:
        gate["reason"] = "warp_unhealthy"
        return gate
    gate.update({"ok": True, "reason": "ok", "local_v6": str(local_v6)})
    return gate


def _healthy_and_validated(cache: dict, now: float) -> tuple[list[str], list[str]]:
    edges = cache.get("edges") if isinstance(cache.get("edges"), dict) else {}
    healthy: list[str] = []
    validated: list[str] = []
    for addr, entry in edges.items():
        if not isinstance(entry, dict) or entry.get("ok") is not True:
            continue
        validated.append(addr)
        if _runtime_available(entry, now):
            healthy.append(addr)
    healthy.sort(key=lambda addr: _latency_key(edges.get(addr), addr))
    validated.sort(key=lambda addr: _latency_key(edges.get(addr), addr))
    return healthy, validated


def summarize_cache(
    cache: dict | None,
    *,
    lane_dir: Path | str | None = None,
    now: float | None = None,
    ttl: float = HEALTH_TTL_SECONDS,
    gate: dict | None = None,
) -> dict:
    cache = cache if isinstance(cache, dict) else {}
    edges = cache.get("edges") if isinstance(cache.get("edges"), dict) else {}
    now_ts = float(time.time() if now is None else now)
    gate_info = gate if isinstance(gate, dict) else health_gate()
    try:
        checked_at = int(cache.get("checked_at") or 0)
    except (TypeError, ValueError):
        checked_at = 0
    age = max(0, int(now_ts - checked_at)) if checked_at else None
    fresh = bool(checked_at and edges and age is not None and age < ttl)

    healthy, validated = _healthy_and_validated(cache, now_ts)
    runtime_failed = [addr for addr in validated if addr not in healthy]
    unhealthy: list[str] = []
    unhealthy_detail: list[dict] = []
    for addr in sorted(edges):
        entry = edges.get(addr)
        if not isinstance(entry, dict) or entry.get("ok") is True:
            continue
        unhealthy.append(addr)
        unhealthy_detail.append(
            {
                "addr": addr,
                "error": str(entry.get("error") or "probe failed"),
                "origins": list(entry.get("origins") or []),
                "checked_at": entry.get("checked_at"),
                "tcp_ms": entry.get("tcp_ms"),
                "tls_ms": entry.get("tls_ms"),
            }
        )
    seed_failures = [
        item["addr"]
        for item in unhealthy_detail
        if "seed" in (item.get("origins") or [])
    ]
    return {
        "healthy": healthy,
        "validated": validated,
        "unhealthy": unhealthy,
        "unhealthy_detail": unhealthy_detail,
        "runtime_failed": runtime_failed,
        "seed_failures": seed_failures,
        "healthy_count": len(healthy),
        "validated_count": len(validated),
        "unhealthy_count": len(unhealthy),
        "total": len(validated) + len(unhealthy),
        "checked_at": checked_at or None,
        "age_seconds": age,
        "fresh": fresh,
        "stale": bool(edges) and not fresh,
        "has_cache": bool(edges),
        "ttl_seconds": int(ttl),
        "updated_at": cache.get("updated_at"),
        "gate": gate_info,
        "gate_ok": bool(gate_info.get("ok")),
        "gate_reason": str(gate_info.get("reason") or ""),
        "gate_label": gate_label(gate_info),
    }


def summary(
    lane_dir: Path | str | None = None,
    *,
    now: float | None = None,
    gate: dict | None = None,
) -> dict:
    cache = load_cache(lane_dir)
    return summarize_cache(cache, lane_dir=lane_dir, now=now, gate=gate)


def validated_pool(
    lane_dir: Path | str | None = None, *, now: float | None = None
) -> list[str]:
    """Validated healthy edges from cache, falling back to stale-validated ones."""
    cache = load_cache(lane_dir)
    healthy, validated = _healthy_and_validated(
        cache, float(time.time() if now is None else now)
    )
    return healthy or validated


def bootstrap_pool(
    lane_dir: Path | str | None = None, *, now: float | None = None
) -> list[str]:
    """Synchronous startup pool: validated cache, else untrusted seed bootstrap."""
    pool = validated_pool(lane_dir, now=now)
    if pool:
        return pool
    seeds: list[str] = []
    for raw in _FALLBACK_OPENCODE_AAAA:
        addr = _normalize_addr(raw)
        if addr and addr not in seeds:
            seeds.append(addr)
    return sorted(seeds)


# ------------------------------------------------------------------- refresh


def refresh_pool(
    lane_dir: Path | str | None = None,
    *,
    force: bool = False,
    timeout: float = VALIDATE_TIMEOUT,
    workers: int = MAX_VALIDATE_WORKERS,
    gate: dict | None = None,
    include_seed: bool = True,
    discover_fn=None,
    validate_fn=None,
    now: float | None = None,
) -> dict:
    """Discover candidates, validate them in parallel, and persist the cache."""
    # One validation at a time per process, so two refresh callers cannot probe
    # the same pool and overwrite each other's newer result.
    with _VALIDATE_LOCK:
        return _refresh_pool_locked(
            lane_dir,
            force=force,
            timeout=timeout,
            workers=workers,
            gate=gate,
            include_seed=include_seed,
            discover_fn=discover_fn,
            validate_fn=validate_fn,
            now=now,
        )


def _refresh_pool_locked(
    lane_dir: Path | str | None = None,
    *,
    force: bool = False,
    timeout: float = VALIDATE_TIMEOUT,
    workers: int = MAX_VALIDATE_WORKERS,
    gate: dict | None = None,
    include_seed: bool = True,
    discover_fn=None,
    validate_fn=None,
    now: float | None = None,
) -> dict:
    now_ts = float(time.time() if now is None else now)
    gate_info = gate if isinstance(gate, dict) else health_gate()
    existing_cache = load_cache(lane_dir)
    existing = summarize_cache(existing_cache, lane_dir=lane_dir, now=now_ts, gate=gate_info)

    if not gate_info.get("ok"):
        existing.update(
            {
                "refreshed": False,
                "skipped": str(gate_info.get("reason") or "gated"),
                "error": "",
            }
        )
        return existing

    if not force and existing["fresh"]:
        existing.update({"refreshed": False, "skipped": "fresh", "error": ""})
        return existing

    discover = discover_fn or discover_candidates
    try:
        origins_map = discover(include_seed=include_seed) or {}
    except Exception as exc:
        existing.update(
            {
                "refreshed": False,
                "skipped": "",
                "error": f"discovery failed: {type(exc).__name__}: {exc}",
            }
        )
        return existing

    origins_map = {
        addr: list(tags)
        for raw, tags in origins_map.items()
        if (addr := _normalize_addr(raw))
    }
    old_edges = existing_cache.get("edges") if isinstance(existing_cache.get("edges"), dict) else {}
    candidates = list(origins_map)
    known = set(candidates)
    for addr, entry in old_edges.items():
        if not isinstance(entry, dict) or entry.get("ok") is not True:
            continue
        normalized = _normalize_addr(addr)
        if normalized and normalized not in known:
            origins_map[normalized] = ["cache"]
            candidates.append(normalized)
            known.add(normalized)
    candidates = sorted(known)
    if not candidates:
        existing.update(
            {
                "refreshed": False,
                "skipped": "",
                "error": "no edge candidates discovered",
            }
        )
        return existing

    validator = validate_fn or validate_edge

    def _probe(addr: str) -> dict:
        try:
            raw = validator(addr, timeout=timeout)
        except Exception as exc:
            raw = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(raw, dict):
            raw = {"ok": False, "error": "validator returned no result"}
        return raw

    results: dict[str, dict] = {}
    try:
        with ThreadPoolExecutor(
            max_workers=max(1, min(int(workers or 1), len(candidates)))
        ) as pool:
            for addr, raw in zip(candidates, pool.map(_probe, candidates)):
                results[addr] = raw
    except Exception as exc:
        existing.update(
            {
                "refreshed": False,
                "skipped": "",
                "error": f"validation failed: {type(exc).__name__}: {exc}",
            }
        )
        return existing

    with _CACHE_LOCK:
        with _cache_file_lock(lane_dir):
            latest = load_cache(lane_dir)
            latest_edges = latest.get("edges") if isinstance(latest.get("edges"), dict) else {}
            latest_checked_at = int(latest.get("checked_at") or 0)
            snapshot_checked_at = int(existing_cache.get("checked_at") or 0)
            if (
                latest_checked_at > 0
                and latest_checked_at != snapshot_checked_at
                and latest_checked_at >= int(now_ts)
            ):
                # Another process finished a validation started at the same time
                # or later than ours while we were probing. Its evidence is newer;
                # do not replace it.
                result = summarize_cache(
                    latest, lane_dir=lane_dir, now=now_ts, gate=gate_info
                )
                result.update({"refreshed": False, "skipped": "superseded", "error": ""})
                return result
            if gate is None:
                # The route may have dropped or rotated while probes were in
                # flight. Re-check the health gate before committing so an
                # outage is never recorded as validated edge truth.
                try:
                    fresh_gate = health_gate()
                except Exception as exc:
                    fresh_gate = {
                        "ok": False,
                        "reason": f"health_gate_error: {type(exc).__name__}",
                    }
                if not isinstance(fresh_gate, dict) or not fresh_gate.get("ok"):
                    fresh_gate = fresh_gate if isinstance(fresh_gate, dict) else {}
                    result = summarize_cache(
                        latest, lane_dir=lane_dir, now=now_ts, gate=fresh_gate
                    )
                    result.update(
                        {
                            "refreshed": False,
                            "skipped": str(fresh_gate.get("reason") or "gated"),
                            "error": "",
                        }
                    )
                    return result
                gate_info = fresh_gate
            snapshot_edges = (
                existing_cache.get("edges")
                if isinstance(existing_cache.get("edges"), dict)
                else {}
            )
            new_edges: dict[str, dict] = {}
            for addr in candidates:
                raw = results.get(addr) or {"ok": False, "error": "probe did not run"}
                previous = latest_edges.get(addr) if isinstance(latest_edges.get(addr), dict) else {}
                origins = list(
                    dict.fromkeys(
                        [*(origins_map.get(addr) or []), *(previous.get("origins") or [])]
                    )
                )
                ok = bool(raw.get("ok"))
                tls_ms = raw.get("tls_ms")
                tcp_ms = raw.get("tcp_ms")
                new_edges[addr] = {
                    "addr": addr,
                    "ok": ok,
                    "status": str(raw.get("status") or "")[:120],
                    "colo": str(raw.get("colo") or "")[:16],
                    "egress": str(raw.get("egress") or "")[:64],
                    "tcp_ms": int(tcp_ms) if isinstance(tcp_ms, (int, float)) else None,
                    "tls_ms": int(tls_ms) if isinstance(tls_ms, (int, float)) else None,
                    "error": "" if ok else str(raw.get("error") or "probe failed")[:240],
                    "checked_at": int(now_ts),
                    "origins": origins,
                    "runtime": _normalize_runtime(previous.get("runtime")),
                }
            for addr, entry in latest_edges.items():
                if addr in new_edges or not isinstance(entry, dict):
                    continue
                if addr not in snapshot_edges:
                    # Runtime feedback recorded an edge that was not in the
                    # cache when validation started; keep that evidence.
                    new_edges[addr] = entry
            data = {
                "version": 1,
                "updated_at": int(now_ts),
                "checked_at": int(now_ts),
                "ttl_seconds": int(HEALTH_TTL_SECONDS),
                "gate": gate_info,
                "edges": new_edges,
            }
            try:
                _save_cache(data, lane_dir)
            except Exception as exc:
                result = summarize_cache(data, lane_dir=lane_dir, now=now_ts, gate=gate_info)
                result.update(
                    {
                        "refreshed": False,
                        "skipped": "",
                        "error": f"cache write failed: {type(exc).__name__}: {exc}",
                    }
                )
                return result

    result = summarize_cache(data, lane_dir=lane_dir, now=now_ts, gate=gate_info)
    result.update({"refreshed": True, "skipped": "", "error": ""})
    return result


def request_refresh(
    lane_dir: Path | str | None = None,
    *,
    callback=None,
    force: bool = True,
    timeout: float = VALIDATE_TIMEOUT,
) -> bool:
    """Run ``refresh_pool`` in one background thread per cache file."""
    key = str(cache_path(lane_dir).resolve())
    with _REFRESH_LOCK:
        if key in _REFRESH_ACTIVE:
            return False
        _REFRESH_ACTIVE.add(key)

    def _run() -> None:
        try:
            result: dict
            try:
                result = refresh_pool(lane_dir=lane_dir, force=force, timeout=timeout)
            except Exception as exc:
                result = summary(lane_dir=lane_dir)
                result.update(
                    {
                        "refreshed": False,
                        "skipped": "",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
            if callback is not None:
                try:
                    callback(result)
                except Exception:
                    pass
        finally:
            with _REFRESH_LOCK:
                _REFRESH_ACTIVE.discard(key)

    threading.Thread(target=_run, daemon=True).start()
    return True


# ----------------------------------------------------------- runtime feedback


def _update_runtime(
    edge: str,
    lane_dir: Path | str | None,
    *,
    now: float | None,
    mutate,
    create_ok: bool | None = None,
) -> bool:
    addr = _normalize_addr(edge)
    if not addr:
        return False
    now_ts = float(time.time() if now is None else now)
    path = cache_path(lane_dir)
    with _CACHE_LOCK:
        try:
            with _cache_file_lock(lane_dir):
                cache = load_cache(lane_dir)
                edges = cache.setdefault("edges", {})
                if not isinstance(edges, dict):
                    edges = {}
                    cache["edges"] = edges
                entry = edges.get(addr)
                if not isinstance(entry, dict):
                    if create_ok is None:
                        return False
                    entry = {
                        "addr": addr,
                        "ok": bool(create_ok),
                        "status": "",
                        "colo": "",
                        "egress": "",
                        "tcp_ms": None,
                        "tls_ms": None,
                        "error": "" if create_ok else "runtime dial failure",
                        "checked_at": 0,
                        "origins": ["runtime"],
                        "runtime": _new_runtime(),
                    }
                    edges[addr] = entry
                runtime = _normalize_runtime(entry.get("runtime"))
                entry["runtime"] = runtime
                mutate(entry, runtime, now_ts)
                cache.setdefault("version", 1)
                cache["updated_at"] = int(now_ts)
                try:
                    _save_cache(cache, lane_dir)
                except Exception:
                    return False
                return True
        except Exception:
            return False


def record_edge_ok(
    edge: str,
    lane_dir: Path | str | None = None,
    *,
    now: float | None = None,
) -> bool:
    def _mutate(entry: dict, runtime: dict, now_ts: float) -> None:
        runtime["successes"] = int(runtime.get("successes") or 0) + 1
        runtime["ok_at"] = now_ts

    return _update_runtime(edge, lane_dir, now=now, mutate=_mutate, create_ok=True)


def record_edge_failed(
    edge: str,
    lane_dir: Path | str | None = None,
    *,
    reason: str = "",
    gate: dict | None = None,
    now: float | None = None,
) -> bool:
    gate_info = gate if isinstance(gate, dict) else health_gate()
    if not gate_info.get("ok"):
        return False

    def _mutate(entry: dict, runtime: dict, now_ts: float) -> None:
        runtime["failures"] = int(runtime.get("failures") or 0) + 1
        runtime["failed_at"] = now_ts
        if reason:
            runtime["last_error"] = str(reason)[:160]

    return _update_runtime(edge, lane_dir, now=now, mutate=_mutate, create_ok=False)


def record_stream_reset(
    edge: str,
    lane_dir: Path | str | None = None,
    *,
    now: float | None = None,
) -> bool:
    def _mutate(entry: dict, runtime: dict, now_ts: float) -> None:
        runtime["stream_resets"] = int(runtime.get("stream_resets") or 0) + 1
        runtime["last_reset_at"] = now_ts

    return _update_runtime(edge, lane_dir, now=now, mutate=_mutate, create_ok=None)
