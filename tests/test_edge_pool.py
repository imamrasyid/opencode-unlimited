"""Phase 2: edge health validation, freshness cache, and WARP health gating."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import avatar_ui
import doctor
import edge_pool
import ouc_common
import zen_proxy

OK_GATE = {
    "ok": True,
    "reason": "ok",
    "mode": "warp",
    "scope": "tun",
    "local_v6": "2606:4700:110:8a1e::1",
}


def _edge_entry(
    *,
    ok: bool = True,
    origins: list[str] | None = None,
    error: str = "",
    tls_ms: int = 100,
    runtime: dict | None = None,
) -> dict:
    return {
        "addr": "",
        "ok": ok,
        "status": "HTTP/1.1 200 OK" if ok else "",
        "colo": "SIN" if ok else "",
        "egress": "2a09:bac5::1" if ok else "",
        "tcp_ms": 20,
        "tls_ms": tls_ms if ok else None,
        "error": "" if ok else error,
        "checked_at": 1000,
        "origins": list(origins or ["seed"]),
        "runtime": runtime or edge_pool._new_runtime(),
    }


def _write_cache(
    lane_dir: Path,
    edges: dict[str, dict],
    *,
    checked_at: int = 1000,
    gate: dict | None = None,
) -> None:
    path = edge_pool.cache_path(lane_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "version": 1,
        "updated_at": checked_at,
        "checked_at": checked_at,
        "ttl_seconds": 300,
        "gate": gate or OK_GATE,
        "edges": edges,
    }
    path.write_text(json.dumps(data), encoding="utf-8")


class EdgeDiscoveryTests(unittest.TestCase):
    def test_default_fetch_does_not_merge_seed_addresses(self) -> None:
        with mock.patch.object(ouc_common, "_doh_aaaa", return_value=set()), mock.patch.object(
            ouc_common.socket, "getaddrinfo", side_effect=socket.gaierror
        ):
            self.assertEqual(ouc_common.fetch_opencode_aaaa_pool(), [])
            with_seed = ouc_common.fetch_opencode_aaaa_pool(include_seed=True)

        self.assertIn(ouc_common._FALLBACK_OPENCODE_AAAA[0], with_seed)
        self.assertGreaterEqual(len(with_seed), len(ouc_common._FALLBACK_OPENCODE_AAAA))

    def test_discovery_tags_seed_candidates_as_untrusted_bootstrap(self) -> None:
        with mock.patch.object(
            edge_pool, "fetch_opencode_aaaa_pool", return_value=["2606:4700::1"]
        ), mock.patch.object(
            edge_pool,
            "_FALLBACK_OPENCODE_AAAA",
            ("2606:4700::1", "2606:4700::2"),
        ):
            found = edge_pool.discover_candidates(include_seed=True)
            discovered_only = edge_pool.discover_candidates(include_seed=False)

        self.assertEqual(
            found,
            {
                "2606:4700::1": ["discovery", "seed"],
                "2606:4700::2": ["seed"],
            },
        )
        self.assertEqual(discovered_only, {"2606:4700::1": ["discovery"]})

    def test_seed_is_not_healthy_until_it_passes_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            calls: list[tuple[str, float]] = []

            def fake_validate(addr: str, timeout: float = 0.0) -> dict:
                calls.append((addr, timeout))
                if addr == "2606:4700::1":
                    return {
                        "ok": True,
                        "status": "HTTP/1.1 200 OK",
                        "colo": "SIN",
                        "egress": "2a09:bac5::1",
                        "tcp_ms": 30,
                        "tls_ms": 90,
                        "error": "",
                    }
                return {
                    "ok": False,
                    "status": "",
                    "colo": "",
                    "egress": "",
                    "tcp_ms": 100,
                    "tls_ms": None,
                    "error": "TimeoutError: handshake timed out",
                }

            with mock.patch.object(
                edge_pool, "fetch_opencode_aaaa_pool", return_value=[]
            ), mock.patch.object(
                edge_pool,
                "_FALLBACK_OPENCODE_AAAA",
                ("2606:4700::1", "2606:4700::2"),
            ):
                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    gate=OK_GATE,
                    validate_fn=fake_validate,
                    timeout=4.5,
                    now=1000,
                )

            self.assertTrue(result["refreshed"])
            self.assertEqual(result["healthy"], ["2606:4700::1"])
            self.assertEqual(result["unhealthy"], ["2606:4700::2"])
            self.assertEqual(result["total"], 2)
            self.assertEqual(result["healthy_count"], 1)
            self.assertEqual(result["seed_failures"], ["2606:4700::2"])
            self.assertIn("handshake timed out", result["unhealthy_detail"][0]["error"])
            self.assertEqual(sorted(calls), [("2606:4700::1", 4.5), ("2606:4700::2", 4.5)])
            cache = edge_pool.load_cache(lane)
            self.assertTrue(cache["edges"]["2606:4700::1"]["ok"])
            self.assertIn("seed", cache["edges"]["2606:4700::1"]["origins"])
            self.assertFalse(cache["edges"]["2606:4700::2"]["ok"])
            self.assertIn("seed", cache["edges"]["2606:4700::2"]["origins"])

    def test_bootstrap_pool_prefers_validated_cache_over_seeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            with mock.patch.object(
                edge_pool, "_FALLBACK_OPENCODE_AAAA", ("2606:4700::9",)
            ):
                self.assertEqual(edge_pool.bootstrap_pool(lane), ["2606:4700::9"])
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})
            self.assertEqual(edge_pool.bootstrap_pool(lane), ["2606:4700::1"])


class EdgeValidationTests(unittest.TestCase):
    def test_validate_edge_checks_tcp_tls_sni_and_trace(self) -> None:
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"fl=abc\nh=opencode.ai\nip=2a09:bac5:1::2\ncolo=SIN\n"
        )

        class FakeTLS:
            def __init__(self, sock: "FakeSock") -> None:
                self.sock = sock
                self.sent = b""
                self.closed = False
                self.served = False

            def settimeout(self, value: float) -> None:
                self.sock.timeouts.append(value)

            def sendall(self, data: bytes) -> None:
                self.sent += data

            def recv(self, size: int) -> bytes:
                if self.served:
                    return b""
                self.served = True
                return payload

            def close(self) -> None:
                self.closed = True
                self.sock.closed = True

        class FakeSock:
            def __init__(self) -> None:
                self.timeouts: list[float] = []
                self.closed = False
                self.addr = None

            def settimeout(self, value: float) -> None:
                self.timeouts.append(value)

            def connect(self, addr) -> None:
                self.addr = addr

            def close(self) -> None:
                self.closed = True

        class FakeContext:
            def __init__(self) -> None:
                self.server_hostname = None
                self.tls: FakeTLS | None = None

            def wrap_socket(self, sock: FakeSock, server_hostname: str | None = None):
                self.server_hostname = server_hostname
                self.tls = FakeTLS(sock)
                return self.tls

        fake_sock = FakeSock()
        fake_ctx = FakeContext()
        with mock.patch.object(
            edge_pool.socket, "socket", return_value=fake_sock
        ), mock.patch.object(
            edge_pool.ssl, "create_default_context", return_value=fake_ctx
        ):
            result = edge_pool.validate_edge("2606:4700::1", timeout=2.0)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "HTTP/1.1 200 OK")
        self.assertEqual(result["colo"], "SIN")
        self.assertEqual(result["egress"], "2a09:bac5:1::2")
        self.assertIsInstance(result["tcp_ms"], int)
        self.assertIsInstance(result["tls_ms"], int)
        self.assertEqual(result["error"], "")
        self.assertEqual(fake_sock.addr, ("2606:4700::1", 443))
        self.assertEqual(fake_ctx.server_hostname, "opencode.ai")
        assert fake_ctx.tls is not None
        self.assertIn(b"GET /cdn-cgi/trace HTTP/1.1", fake_ctx.tls.sent)
        self.assertIn(b"Host: opencode.ai", fake_ctx.tls.sent)
        self.assertTrue(fake_ctx.tls.closed)

    def test_validate_edge_reports_tls_handshake_timeout(self) -> None:
        class FakeSock:
            def __init__(self) -> None:
                self.closed = False

            def settimeout(self, value: float) -> None:
                pass

            def connect(self, addr) -> None:
                pass

            def close(self) -> None:
                self.closed = True

        class FakeContext:
            def wrap_socket(self, sock, server_hostname=None):
                raise TimeoutError("handshake operation timed out")

        fake_sock = FakeSock()
        with mock.patch.object(
            edge_pool.socket, "socket", return_value=fake_sock
        ), mock.patch.object(
            edge_pool.ssl, "create_default_context", return_value=FakeContext()
        ):
            result = edge_pool.validate_edge("2606:4700::1", timeout=2.0)

        self.assertFalse(result["ok"])
        self.assertIsNotNone(result["tcp_ms"])
        self.assertIsNone(result["tls_ms"])
        self.assertIn("TimeoutError", result["error"])
        self.assertTrue(fake_sock.closed)

    def test_validate_edge_rejects_unexpected_http_status(self) -> None:
        class FakeTLS:
            def __init__(self) -> None:
                self.served = False

            def settimeout(self, value: float) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                pass

            def recv(self, size: int) -> bytes:
                if self.served:
                    return b""
                self.served = True
                return b"HTTP/1.1 503 Service Unavailable\r\n\r\n"

            def close(self) -> None:
                pass

        class FakeSock:
            def settimeout(self, value: float) -> None:
                pass

            def connect(self, addr) -> None:
                pass

            def close(self) -> None:
                pass

        class FakeContext:
            def wrap_socket(self, sock, server_hostname=None):
                return FakeTLS()

        with mock.patch.object(
            edge_pool.socket, "socket", return_value=FakeSock()
        ), mock.patch.object(
            edge_pool.ssl, "create_default_context", return_value=FakeContext()
        ):
            result = edge_pool.validate_edge("2606:4700::1", timeout=2.0)

        self.assertFalse(result["ok"])
        self.assertIn("unexpected HTTP trace status", result["error"])


class EdgePoolGateTests(unittest.TestCase):
    def _health_gate(self, *, mode: str, scope: str, local_v6: str | None) -> dict:
        cfg = {"mode": mode, "warp_scope": scope}
        with mock.patch(
            "proxy_chain.get_egress_config", return_value=cfg
        ), mock.patch.object(
            edge_pool, "get_warp_local_v6", return_value=local_v6
        ):
            return edge_pool.health_gate()

    def test_gate_allows_only_healthy_warp_tun(self) -> None:
        self.assertEqual(self._health_gate(mode="warp", scope="tun", local_v6="2606:4700:110::1")["ok"], True)
        self.assertEqual(self._health_gate(mode="clean", scope="tun", local_v6="2606:4700:110::1")["reason"], "ok")
        unhealthy = self._health_gate(mode="warp", scope="tun", local_v6=None)
        self.assertFalse(unhealthy["ok"])
        self.assertEqual(unhealthy["reason"], "warp_unhealthy")
        isolated = self._health_gate(mode="warp", scope="isolated", local_v6="2606:4700:110::1")
        self.assertFalse(isolated["ok"])
        self.assertEqual(isolated["reason"], "warp_scope_isolated")
        self.assertEqual(
            self._health_gate(mode="tor", scope="tun", local_v6="2606:4700:110::1")["reason"],
            "egress_tor",
        )
        self.assertEqual(
            self._health_gate(mode="custom", scope="tun", local_v6="2606:4700:110::1")["reason"],
            "egress_custom",
        )
        self.assertIn("isolated", edge_pool.gate_label(isolated))

    def test_isolated_scope_skips_validation_and_leaves_cache_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})
            path = edge_pool.cache_path(lane)
            before = path.read_bytes()
            with mock.patch.object(
                edge_pool, "get_warp_local_v6", return_value="2606:4700:110::1"
            ), mock.patch(
                "proxy_chain.get_egress_config",
                return_value={"mode": "warp", "warp_scope": "isolated"},
            ):
                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    validate_fn=mock.Mock(
                        side_effect=AssertionError("isolated scope must not validate")
                    ),
                )
            self.assertFalse(result["refreshed"])
            self.assertEqual(result["skipped"], "warp_scope_isolated")
            self.assertEqual(result["healthy"], ["2606:4700::1"])
            self.assertEqual(path.read_bytes(), before)

    def test_unhealthy_warp_skips_validation_and_does_not_mark_bad(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})
            path = edge_pool.cache_path(lane)
            before = path.read_bytes()
            with mock.patch.object(
                edge_pool, "get_warp_local_v6", return_value=None
            ), mock.patch(
                "proxy_chain.get_egress_config",
                return_value={"mode": "warp", "warp_scope": "tun"},
            ):
                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    validate_fn=mock.Mock(
                        side_effect=AssertionError("unhealthy WARP must not validate")
                    ),
                )
            self.assertFalse(result["refreshed"])
            self.assertEqual(result["skipped"], "warp_unhealthy")
            self.assertEqual(result["healthy"], ["2606:4700::1"])
            self.assertEqual(path.read_bytes(), before)

    def test_tor_and_custom_egress_skip_validation(self) -> None:
        for mode in ("tor", "custom"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                lane = Path(tmp)
                with mock.patch.object(
                    edge_pool, "get_warp_local_v6", return_value="2606:4700:110::1"
                ), mock.patch(
                    "proxy_chain.get_egress_config",
                    return_value={"mode": mode, "warp_scope": "tun"},
                ):
                    result = edge_pool.refresh_pool(
                        lane,
                        force=True,
                        validate_fn=mock.Mock(
                            side_effect=AssertionError("non-WARP egress must not validate")
                        ),
                    )
                self.assertFalse(result["refreshed"])
                self.assertEqual(result["skipped"], f"egress_{mode}")
                self.assertFalse(edge_pool.cache_path(lane).exists())


class EdgePoolCacheTests(unittest.TestCase):
    def test_refresh_caches_validated_edges_and_respects_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            with mock.patch.object(
                edge_pool, "fetch_opencode_aaaa_pool", return_value=[]
            ), mock.patch.object(
                edge_pool,
                "_FALLBACK_OPENCODE_AAAA",
                ("2606:4700::1", "2606:4700::2"),
            ):
                def fake_validate(addr: str, timeout: float = 0.0) -> dict:
                    if addr == "2606:4700::1":
                        return {
                            "ok": True,
                            "status": "HTTP/1.1 200 OK",
                            "colo": "SIN",
                            "egress": "2a09:bac5::1",
                            "tcp_ms": 30,
                            "tls_ms": 120,
                        }
                    return {"ok": False, "error": "TLS timeout", "tcp_ms": 90}

                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    gate=OK_GATE,
                    validate_fn=fake_validate,
                    now=1000,
                )
                self.assertTrue(result["refreshed"])
                self.assertTrue(result["fresh"])
                self.assertFalse(result["stale"])
                self.assertEqual(result["checked_at"], 1000)
                self.assertEqual(result["age_seconds"], 0)
                self.assertEqual(result["healthy"], ["2606:4700::1"])
                self.assertEqual(result["unhealthy"], ["2606:4700::2"])

                fresh_hit = edge_pool.refresh_pool(
                    lane,
                    force=False,
                    gate=OK_GATE,
                    validate_fn=mock.Mock(
                        side_effect=AssertionError("fresh cache must not revalidate")
                    ),
                    now=1001,
                )
                self.assertFalse(fresh_hit["refreshed"])
                self.assertEqual(fresh_hit["skipped"], "fresh")

                stale = edge_pool.summary(lane, now=1301, gate=OK_GATE)
                self.assertFalse(stale["fresh"])
                self.assertTrue(stale["stale"])
                self.assertEqual(stale["age_seconds"], 301)

                stale_refresh = edge_pool.refresh_pool(
                    lane,
                    force=False,
                    gate=OK_GATE,
                    validate_fn=lambda addr, timeout=0.0: {
                        "ok": True,
                        "status": "HTTP/1.1 200 OK",
                        "colo": "SIN",
                        "egress": "2a09:bac5::1",
                        "tcp_ms": 20,
                        "tls_ms": 100,
                    },
                    now=1302,
                )
                self.assertTrue(stale_refresh["refreshed"])
                self.assertEqual(stale_refresh["healthy_count"], 2)
                self.assertEqual(stale_refresh["checked_at"], 1302)

            cache = edge_pool.load_cache(lane)
            self.assertEqual(cache["checked_at"], 1302)
            self.assertEqual(cache["edges"]["2606:4700::1"]["status"], "HTTP/1.1 200 OK")

    def test_runtime_feedback_round_trip_and_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(
                lane,
                {
                    "2606:4700::1": _edge_entry(ok=True),
                    "2606:4700::2": _edge_entry(ok=True),
                },
            )
            self.assertTrue(
                edge_pool.record_edge_failed(
                    "2606:4700::1",
                    lane,
                    gate=OK_GATE,
                    now=2000,
                    reason="connect failed",
                )
            )
            cache = edge_pool.load_cache(lane)
            runtime = cache["edges"]["2606:4700::1"]["runtime"]
            self.assertEqual(runtime["failures"], 1)
            self.assertEqual(runtime["failed_at"], 2000)
            self.assertEqual(runtime["last_error"], "connect failed")

            cooling = edge_pool.summary(lane, now=2050, gate=OK_GATE)
            self.assertEqual(cooling["healthy"], ["2606:4700::2"])
            self.assertEqual(cooling["runtime_failed"], ["2606:4700::1"])
            self.assertEqual(cooling["validated_count"], 2)
            self.assertEqual(cooling["healthy_count"], 1)

            expired = edge_pool.summary(lane, now=2000 + 125, gate=OK_GATE)
            self.assertEqual(expired["healthy"], ["2606:4700::1", "2606:4700::2"])
            self.assertEqual(expired["runtime_failed"], [])

            self.assertTrue(edge_pool.record_edge_ok("2606:4700::1", lane, now=2300))
            cache = edge_pool.load_cache(lane)
            self.assertEqual(cache["edges"]["2606:4700::1"]["runtime"]["successes"], 1)
            self.assertEqual(cache["edges"]["2606:4700::1"]["runtime"]["ok_at"], 2300)

            self.assertTrue(
                edge_pool.record_edge_failed(
                    "2606:4700::1", lane, gate=OK_GATE, now=2310
                )
            )
            self.assertTrue(
                edge_pool.record_stream_reset("2606:4700::2", lane, now=2500)
            )
            self.assertFalse(
                edge_pool.record_stream_reset("2606:4700::9", lane, now=2500)
            )
            cache = edge_pool.load_cache(lane)
            self.assertEqual(cache["checked_at"], 1000)
            self.assertEqual(cache["edges"]["2606:4700::2"]["runtime"]["stream_resets"], 1)
            self.assertEqual(cache["edges"]["2606:4700::2"]["runtime"]["last_reset_at"], 2500)
            self.assertEqual(cache["edges"]["2606:4700::1"]["runtime"]["failures"], 2)
            self.assertEqual(cache["edges"]["2606:4700::1"]["runtime"]["last_error"], "connect failed")

            self.assertTrue(edge_pool.record_edge_ok("2606:4700::1", lane, now=2400))
            recovered = edge_pool.summary(lane, now=2410, gate=OK_GATE)
            self.assertIn("2606:4700::1", recovered["healthy"])
            self.assertEqual(recovered["runtime_failed"], [])

    def test_runtime_failure_is_gated_when_warp_unhealthy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})
            before = edge_pool.cache_path(lane).read_bytes()
            result = edge_pool.record_edge_failed(
                "2606:4700::1",
                lane,
                gate={"ok": False, "reason": "warp_unhealthy"},
                now=2000,
            )
            self.assertFalse(result)
            self.assertEqual(edge_pool.cache_path(lane).read_bytes(), before)

    def test_runtime_success_can_create_a_minimal_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            self.assertTrue(edge_pool.record_edge_ok("2606:4700::5", lane, now=2000))
            summary = edge_pool.summary(lane, now=2005, gate=OK_GATE)
            self.assertEqual(summary["healthy"], ["2606:4700::5"])
            self.assertEqual(summary["total"], 1)
            self.assertTrue(summary["stale"])
            self.assertIsNone(summary["checked_at"])

    def test_runtime_feedback_during_validation_is_merged_not_clobbered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(
                lane,
                {
                    "2606:4700::1": _edge_entry(ok=True),
                    "2606:4700::2": _edge_entry(ok=True),
                },
            )

            def fake_validate(addr: str, timeout: float = 0.0) -> dict:
                if addr == "2606:4700::1":
                    # Runtime feedback lands while the probes are still running:
                    # one update to a candidate and one brand-new runtime edge.
                    self.assertTrue(edge_pool.record_edge_ok(addr, lane, now=1250))
                    self.assertTrue(
                        edge_pool.record_edge_ok("2606:4700::5", lane, now=1251)
                    )
                return {"ok": True, "status": "HTTP/1.1 200 OK", "colo": "SIN"}

            with mock.patch.object(
                edge_pool, "fetch_opencode_aaaa_pool", return_value=[]
            ), mock.patch.object(
                edge_pool,
                "_FALLBACK_OPENCODE_AAAA",
                ("2606:4700::1", "2606:4700::2"),
            ):
                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    gate=OK_GATE,
                    validate_fn=fake_validate,
                    now=1300,
                )

            self.assertTrue(result["refreshed"])
            cache = edge_pool.load_cache(lane)
            self.assertEqual(
                cache["edges"]["2606:4700::1"]["runtime"]["successes"], 1
            )
            self.assertIn("2606:4700::5", cache["edges"])
            runtime_edge = cache["edges"]["2606:4700::5"]
            self.assertEqual(runtime_edge["runtime"]["successes"], 1)
            self.assertEqual(runtime_edge["origins"], ["runtime"])
            self.assertEqual(runtime_edge["checked_at"], 0)
            self.assertEqual(cache["checked_at"], 1300)

    def test_gate_closed_during_validation_leaves_cache_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})
            path = edge_pool.cache_path(lane)
            before = path.read_bytes()
            closed = {
                "ok": False,
                "reason": "warp_unhealthy",
                "mode": "warp",
                "scope": "tun",
                "local_v6": "",
            }
            with mock.patch.object(
                edge_pool, "health_gate", side_effect=[OK_GATE, closed]
            ) as gate, mock.patch.object(
                edge_pool, "fetch_opencode_aaaa_pool", return_value=[]
            ), mock.patch.object(
                edge_pool,
                "_FALLBACK_OPENCODE_AAAA",
                ("2606:4700::1",),
            ):
                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    validate_fn=lambda addr, timeout=0.0: {
                        "ok": False,
                        "error": "probe failed during outage",
                    },
                    now=1300,
                )

            self.assertEqual(gate.call_count, 2)
            self.assertFalse(result["refreshed"])
            self.assertEqual(result["skipped"], "warp_unhealthy")
            self.assertEqual(result["healthy"], ["2606:4700::1"])
            self.assertEqual(path.read_bytes(), before)

    def test_stale_validation_does_not_overwrite_a_newer_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})

            def fake_validate(addr: str, timeout: float = 0.0) -> dict:
                # Simulate another process finishing a validation after this
                # refresh started but before it commits.
                _write_cache(
                    lane,
                    {
                        "2606:4700::9": _edge_entry(
                            ok=True, origins=["discovery"]
                        )
                    },
                    checked_at=1300,
                )
                return {"ok": True, "status": "HTTP/1.1 200 OK", "colo": "SIN"}

            with mock.patch.object(
                edge_pool, "fetch_opencode_aaaa_pool", return_value=[]
            ), mock.patch.object(
                edge_pool,
                "_FALLBACK_OPENCODE_AAAA",
                ("2606:4700::1",),
            ):
                result = edge_pool.refresh_pool(
                    lane,
                    force=True,
                    gate=OK_GATE,
                    validate_fn=fake_validate,
                    now=1300,
                )

            self.assertFalse(result["refreshed"])
            self.assertEqual(result["skipped"], "superseded")
            cache = edge_pool.load_cache(lane)
            self.assertIn("2606:4700::9", cache["edges"])
            self.assertNotIn("2606:4700::1", cache["edges"])
            self.assertEqual(cache["checked_at"], 1300)


class EdgePoolIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._saved = (
            zen_proxy.LANE_DIR,
            zen_proxy.PROXY_STATUS_FILE,
            zen_proxy.FALLBACK_FLAG,
            zen_proxy.PROXY_LOG_FILE,
        )
        zen_proxy.LANE_DIR = self.dir
        zen_proxy.PROXY_STATUS_FILE = self.dir / "proxy_status.json"
        zen_proxy.FALLBACK_FLAG = self.dir / "fallback.flag"
        zen_proxy.PROXY_LOG_FILE = self.dir / "proxy.log"

    def tearDown(self) -> None:
        (
            zen_proxy.LANE_DIR,
            zen_proxy.PROXY_STATUS_FILE,
            zen_proxy.FALLBACK_FLAG,
            zen_proxy.PROXY_LOG_FILE,
        ) = self._saved
        self.tmp.cleanup()

    def test_build_warp_state_uses_validated_cache_not_network_fetch(self) -> None:
        _write_cache(self.dir, {"2606:4700::1": _edge_entry(ok=True)})
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy,
            "fetch_opencode_aaaa_pool",
            side_effect=AssertionError("startup must use validated cache"),
        ), mock.patch.object(
            zen_proxy, "ensure_dirs", lambda: None
        ), mock.patch.dict(os.environ, {"OUC_PIN_EDGE": ""}):
            state, edge = zen_proxy.build_warp_state()
        self.assertEqual(state._pool, ["2606:4700::1"])
        self.assertEqual(edge, "2606:4700::1")
        self.assertEqual(
            (self.dir / "last_edge.txt").read_text(encoding="utf-8").strip(),
            "2606:4700::1",
        )

    def test_build_warp_state_bootstraps_seed_without_discovery_when_cache_empty(self) -> None:
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy.edge_pool, "_FALLBACK_OPENCODE_AAAA", ("2606:4700::9",)
        ), mock.patch.object(
            zen_proxy,
            "fetch_opencode_aaaa_pool",
            side_effect=AssertionError("startup must not block on discovery"),
        ), mock.patch.object(
            zen_proxy, "ensure_dirs", lambda: None
        ), mock.patch.dict(os.environ, {"OUC_PIN_EDGE": ""}):
            state, edge = zen_proxy.build_warp_state()
        self.assertEqual(state._pool, ["2606:4700::9"])
        self.assertEqual(edge, "2606:4700::9")

    def test_reroll_picks_from_validated_pool_and_requests_refresh(self) -> None:
        _write_cache(
            self.dir,
            {
                "2606:4700::1": _edge_entry(ok=True),
                "2606:4700::2": _edge_entry(ok=True),
            },
        )
        (self.dir / "edge_reroll").write_text(str(time.time()), encoding="utf-8")
        state = zen_proxy._WarpState(["old-a", "old-b"], "old-a")
        with mock.patch.object(
            zen_proxy.edge_pool, "request_refresh", return_value=True
        ) as request:
            state.poll_controls()
        self.assertEqual(state._pool, ["2606:4700::1", "2606:4700::2"])
        self.assertIn(state.current_edge(), {"2606:4700::1", "2606:4700::2"})
        request.assert_called_once()
        self.assertEqual(request.call_args.args[0], self.dir)
        self.assertEqual(
            request.call_args.kwargs["callback"], state.apply_health_summary
        )

    def test_prefix_change_uses_validated_pool_and_requests_refresh(self) -> None:
        _write_cache(
            self.dir,
            {
                "2606:4700::1": _edge_entry(ok=True),
                "2606:4700::2": _edge_entry(ok=True),
            },
        )
        state = zen_proxy._WarpState(["old-a"], "old-a")
        with mock.patch.object(
            zen_proxy,
            "get_warp_local_v6",
            side_effect=["2606:4700:110:1::1", "2606:4700:110:2::1"],
        ), mock.patch.object(
            zen_proxy.edge_pool, "request_refresh", return_value=True
        ) as request, mock.patch.object(
            zen_proxy,
            "fetch_opencode_aaaa_pool",
            side_effect=AssertionError("prefix change must use validated pool"),
        ), mock.patch.dict(os.environ, {"OUC_PIN_EDGE": ""}):
            state.get(wait_if_rotating=False)
            state.invalidate()
            _, edge = state.get(wait_if_rotating=False)
        self.assertEqual(state._pool, ["2606:4700::1", "2606:4700::2"])
        self.assertIn(edge, {"2606:4700::1", "2606:4700::2"})
        request.assert_called_once()

    def test_runtime_feedback_methods_reach_edge_pool_with_lane_dir(self) -> None:
        state = zen_proxy._WarpState(["2606:4700::1", "2606:4700::2"], "2606:4700::1")
        with mock.patch.object(
            zen_proxy.edge_pool, "record_edge_failed"
        ) as failed, mock.patch.object(
            zen_proxy.edge_pool, "record_edge_ok"
        ) as ok, mock.patch.object(
            zen_proxy.edge_pool, "record_stream_reset"
        ) as reset:
            state.mark_edge_failed("2606:4700::1")
            state.mark_edge_ok("2606:4700::2")
            state.note_stream_reset("2606:4700::2")
            state.note_stream_reset("2606:4700::2")

        failed.assert_called_with("2606:4700::2", lane_dir=self.dir)
        self.assertEqual(failed.call_args_list[0], mock.call("2606:4700::1", lane_dir=self.dir))
        ok.assert_called_once_with("2606:4700::2", lane_dir=self.dir)
        self.assertEqual(reset.call_count, 2)
        reset.assert_called_with("2606:4700::2", lane_dir=self.dir)

    def test_apply_health_summary_updates_pool_and_avoids_bad_current_edge(self) -> None:
        state = zen_proxy._WarpState(["old-a", "old-b"], "old-a")
        state.apply_health_summary({"healthy": ["2606:4700::1"]})
        self.assertEqual(state._pool, ["2606:4700::1"])
        self.assertEqual(state.current_edge(), "2606:4700::1")

        (self.dir / "edge_override.txt").write_text(
            "2606:4700::9\n", encoding="utf-8"
        )
        pinned = zen_proxy._WarpState(["2606:4700::9"], "2606:4700::9")
        pinned.apply_health_summary({"healthy": ["2606:4700::1"]})
        self.assertEqual(pinned._pool, ["2606:4700::1"])
        self.assertEqual(pinned.current_edge(), "2606:4700::9")


class AvatarEdgeHealthTests(unittest.TestCase):
    def test_edge_health_summary_reads_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(lane, {"2606:4700::1": _edge_entry(ok=True)})
            with mock.patch.object(avatar_ui, "LANE_DIR", lane), mock.patch.object(
                avatar_ui.edge_pool, "health_gate", return_value=OK_GATE
            ):
                summary = avatar_ui._edge_health_summary()
        self.assertEqual(summary["healthy"], ["2606:4700::1"])
        self.assertEqual(summary["healthy_count"], 1)
        self.assertTrue(summary["gate_ok"])

    def test_refresh_edge_pool_validates_and_updates_ui_pool(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._edge_pool = []

        def fake_validate(addr: str, timeout: float = 0.0) -> dict:
            if addr == "2606:4700::1":
                return {"ok": True, "status": "HTTP/1.1 200 OK", "colo": "SIN"}
            return {"ok": False, "error": "TLS timeout"}

        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            with mock.patch.object(avatar_ui, "LANE_DIR", lane), mock.patch.object(
                avatar_ui.edge_pool, "health_gate", return_value=OK_GATE
            ), mock.patch.object(
                avatar_ui.edge_pool, "fetch_opencode_aaaa_pool", return_value=[]
            ), mock.patch.object(
                avatar_ui.edge_pool,
                "_FALLBACK_OPENCODE_AAAA",
                ("2606:4700::1", "2606:4700::2"),
            ), mock.patch.object(
                avatar_ui.edge_pool, "validate_edge", side_effect=fake_validate
            ):
                result = api.refresh_edge_pool()
                summary = avatar_ui._edge_health_summary()
            self.assertTrue(edge_pool.cache_path(lane).exists())

        self.assertTrue(result["ok"])
        self.assertEqual(result["pool"], ["2606:4700::1"])
        self.assertEqual(api._edge_pool, ["2606:4700::1"])
        self.assertEqual(result["health"]["healthy_count"], 1)
        self.assertEqual(result["health"]["total"], 2)
        self.assertIn("Validated 1/2", result["message"])
        self.assertEqual(summary["healthy_count"], 1)

    def test_refresh_edge_pool_reports_isolated_skip_accurately(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._edge_pool = []
        isolated = {
            "ok": False,
            "reason": "warp_scope_isolated",
            "mode": "warp",
            "scope": "isolated",
            "local_v6": "",
        }
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            with mock.patch.object(avatar_ui, "LANE_DIR", lane), mock.patch.object(
                avatar_ui.edge_pool, "health_gate", return_value=isolated
            ), mock.patch.object(
                avatar_ui.edge_pool,
                "validate_edge",
                side_effect=AssertionError("isolated scope must not validate"),
            ):
                result = api.refresh_edge_pool()
            self.assertFalse(edge_pool.cache_path(lane).exists())

        self.assertFalse(result["ok"])
        self.assertEqual(result["pool"], [])
        self.assertIn("skipped", result["message"].lower())
        self.assertIn("isolated", result["message"].lower())

    def test_diagnostics_includes_edge_health(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        health = {"healthy_count": 1, "total": 2, "gate": {"ok": True, "reason": "ok"}}
        with mock.patch(
            "zen_relay.get_relay_budget", return_value={}
        ), mock.patch(
            "proxy_chain.get_egress_config", return_value={"mode": "warp"}
        ), mock.patch.object(
            avatar_ui, "_port_open", return_value=True
        ), mock.patch.object(
            avatar_ui, "find_opencode_desktop", return_value=None
        ), mock.patch.object(
            avatar_ui, "find_opencode_cli", return_value=None
        ), mock.patch.object(
            avatar_ui, "_edge_health_summary", return_value=health
        ):
            result = api.get_diagnostics()

        self.assertTrue(result["ok"])
        snapshot = json.loads(result["text"])
        self.assertEqual(snapshot["edge_health"]["healthy_count"], 1)
        self.assertEqual(snapshot["edge_health"]["total"], 2)

    def test_no_healthy_edges_is_surfaced_in_health_panel(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        health = api._build_health(
            warp_installed=True,
            warp_connected=True,
            rotating=False,
            egress={"mode": "warp"},
            keeper_running=True,
            guard_running=True,
            proxy_listening=True,
            svc_wired=True,
            installed=True,
            probe={"ok": True, "code": "ok", "ms": 120},
            proxy={"fallback_active": False},
            net_errors=[],
            desktop_installed=True,
            cli_installed=True,
            path_wired=True,
            edge_health={
                "gate": {"ok": True, "reason": "ok"},
                "total": 3,
                "healthy_count": 0,
            },
        )
        issue = next(
            item for item in health["issues"] if item["title"] == "No Cloudflare edge is answering"
        )
        self.assertEqual(issue["level"], "bad")
        self.assertEqual(issue["fix"], "repair_warp")


class DoctorEdgeHealthTests(unittest.TestCase):
    def test_report_edge_pool_shows_health_failures_and_current_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(
                lane,
                {
                    "2606:4700::1": _edge_entry(ok=True, tls_ms=90),
                    "2606:4700::2": _edge_entry(
                        ok=False,
                        error="TimeoutError: handshake timed out",
                        origins=["seed"],
                    ),
                },
                checked_at=int(time.time()),
            )
            (lane / "last_edge.txt").write_text("2606:4700::1\n", encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(
                doctor.edge_pool, "health_gate", return_value=OK_GATE
            ), contextlib.redirect_stdout(out):
                doctor._report_edge_pool(lane)

        text = out.getvalue()
        self.assertIn("edge pool: 1/2 healthy", text)
        self.assertIn("(fresh)", text)
        self.assertIn("failed edges:", text)
        self.assertIn("2606:4700::2", text)
        self.assertIn("TimeoutError: handshake timed out", text)
        self.assertIn("1 bootstrap seed failure", text)
        self.assertIn("current edge: 2606:4700::1 (healthy)", text)

    def test_report_edge_pool_marks_stale_and_gated_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp)
            _write_cache(
                lane,
                {"2606:4700::1": _edge_entry(ok=True)},
                checked_at=int(time.time()) - 500,
            )
            (lane / "last_edge.txt").write_text("2606:4700::9\n", encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(
                doctor.edge_pool,
                "health_gate",
                return_value={
                    "ok": False,
                    "reason": "warp_unhealthy",
                    "mode": "warp",
                    "scope": "tun",
                    "local_v6": "",
                },
            ), contextlib.redirect_stdout(out):
                doctor._report_edge_pool(lane)

        text = out.getvalue()
        self.assertIn("edge validation paused: WARP tunnel is not healthy", text)
        self.assertIn("edge pool: 1/1 healthy", text)
        self.assertIn("(stale)", text)
        self.assertIn("current edge: 2606:4700::9 (not in validated pool)", text)


if __name__ == "__main__":
    unittest.main()
