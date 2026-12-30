"""Focused regression tests for route failover, diagnostics, and health parsing."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import avatar_ui
import ouc_common
import proxy_chain
import tor_manager
import zen_guard
import zen_proxy
import zen_relay


class DataRootTests(unittest.TestCase):
    def test_windows_uses_local_appdata(self) -> None:
        with mock.patch.object(ouc_common.sys, "platform", "win32"), mock.patch.dict(
            os.environ, {"LOCALAPPDATA": r"C:\Users\tester\AppData\Local"}, clear=False
        ):
            self.assertEqual(
                ouc_common._default_data_root(),
                Path(r"C:\Users\tester\AppData\Local"),
            )

    def test_linux_uses_xdg_data_home(self) -> None:
        with mock.patch.object(ouc_common.sys, "platform", "linux"), mock.patch.dict(
            os.environ, {"XDG_DATA_HOME": "/srv/tester/.local/share"}, clear=False
        ):
            self.assertEqual(
                ouc_common._default_data_root(), Path("/srv/tester/.local/share")
            )

    def test_linux_falls_back_to_local_share(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "XDG_DATA_HOME"}
        with mock.patch.object(ouc_common.sys, "platform", "linux"), mock.patch.dict(
            os.environ, env, clear=True
        ), mock.patch.object(
            ouc_common.Path, "home", return_value=Path("/home/tester")
        ):
            self.assertEqual(
                ouc_common._default_data_root(), Path("/home/tester/.local/share")
            )


class RunHiddenTests(unittest.TestCase):
    def test_windows_suppresses_the_console_window(self) -> None:
        completed = mock.Mock()
        with mock.patch.object(
            ouc_common.sys, "platform", "win32"
        ), mock.patch.object(
            ouc_common.subprocess, "run", return_value=completed
        ) as run:
            result = ouc_common.run_hidden(["warp-cli", "status"], timeout=3.0)

        self.assertIs(result, completed)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["warp-cli", "status"])
        self.assertEqual(kwargs["creationflags"], ouc_common.CREATE_NO_WINDOW)
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])
        self.assertEqual(kwargs["timeout"], 3.0)

    def test_linux_does_not_pass_windows_creation_flags(self) -> None:
        with mock.patch.object(
            ouc_common.sys, "platform", "linux"
        ), mock.patch.object(ouc_common.subprocess, "run") as run:
            ouc_common.run_hidden(["warp-cli", "status"])

        _, kwargs = run.call_args
        self.assertNotIn("creationflags", kwargs)


class RecentNetworkErrorTests(unittest.TestCase):
    def _line(self, when: datetime, message: str) -> str:
        return (
            f"timestamp={when.strftime('%Y-%m-%dT%H:%M:%S')}.123Z "
            f'level=ERROR run=test message="{message}"'
        )

    def test_only_recent_upstream_failures_are_reported(self) -> None:
        now = datetime.now(timezone.utc)
        old = self._line(now - timedelta(hours=2), "ECONNRESET while contacting provider")
        recent = self._line(now - timedelta(seconds=30), "AI.Error: ECONNRESET")
        own_503 = (
            f"timestamp={now.strftime('%Y-%m-%dT%H:%M:%S')}.123Z level=INFO "
            'message="Sent HTTP response" http.method=GET http.url=/api/info http.status=503'
        )
        upstream_503 = self._line(
            now - timedelta(seconds=20), "AI_APICallError statusCode=503"
        )

        found = avatar_ui._recent_network_errors(
            [old, recent, own_503, upstream_503]
        )

        self.assertEqual(len(found), 2)
        self.assertTrue(any("ECONNRESET" in line for line in found))
        self.assertTrue(any("AI_APICallError" in line for line in found))
        self.assertFalse(any("api/info" in line for line in found))

    def test_lines_without_a_timestamp_are_ignored(self) -> None:
        self.assertEqual(
            avatar_ui._recent_network_errors(["stack trace: ECONNRESET"]), []
        )

    def test_local_cli_broken_pipe_is_not_a_network_error(self) -> None:
        now = datetime.now(timezone.utc)
        line = (
            f"timestamp={now.strftime('%Y-%m-%dT%H:%M:%S')}.507Z level=ERROR "
            'run=5aa107ed message="unhandled rejection" '
            'cause="Error: EPIPE: broken pipe, write" role=cli'
        )
        self.assertEqual(avatar_ui._recent_network_errors([line]), [])


class EdgeFailoverTests(unittest.TestCase):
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
        zen_proxy._LAST_STREAM_RESET_NOTE = 0.0

    def tearDown(self) -> None:
        (
            zen_proxy.LANE_DIR,
            zen_proxy.PROXY_STATUS_FILE,
            zen_proxy.FALLBACK_FLAG,
            zen_proxy.PROXY_LOG_FILE,
        ) = self._saved
        self.tmp.cleanup()

    def test_stale_warp_address_is_refreshed_once(self) -> None:
        state = zen_proxy._WarpState(["edge-a"], "edge-a")
        calls: list[tuple[str, str]] = []
        fresh = object()

        def fake_open(edge, port, local_v6, timeout=0.0):
            calls.append((edge, local_v6))
            if local_v6 == "2001:db8::1":
                raise OSError(errno.EADDRNOTAVAIL, "address not available")
            return fresh

        with mock.patch.object(
            zen_proxy, "get_warp_local_v6", side_effect=["2001:db8::1", "2001:db8::2"]
        ), mock.patch.object(zen_proxy, "_open_pinned_v6", side_effect=fake_open):
            sock, edge = zen_proxy._open_pinned_any("opencode.ai", 443, state)

        self.assertIs(sock, fresh)
        self.assertEqual(edge, "edge-a")
        self.assertEqual(
            calls, [("edge-a", "2001:db8::1"), ("edge-a", "2001:db8::2")]
        )

    def test_new_warp_address_is_polled_until_the_adapter_publishes_it(self) -> None:
        state = zen_proxy._WarpState(["edge-a"], "edge-a")
        reported = ["2001:db8::1", "2001:db8::1", "2001:db8::2"]

        with mock.patch.object(zen_proxy, "get_warp_local_v6", side_effect=reported):
            fresh = zen_proxy._wait_for_new_local_v6(
                state, "2001:db8::1", time.monotonic() + 5.0
            )

        self.assertEqual(fresh, "2001:db8::2")

    def test_stale_address_wait_gives_up_at_the_deadline(self) -> None:
        state = zen_proxy._WarpState(["edge-a"], "edge-a")

        with mock.patch.object(zen_proxy, "get_warp_local_v6", return_value="2001:db8::1"):
            fresh = zen_proxy._wait_for_new_local_v6(
                state, "2001:db8::1", time.monotonic() - 1.0
            )

        self.assertEqual(fresh, "")

    def test_tun_route_reaches_the_edge_without_binding_an_address(self) -> None:
        # Binding a tunnel address WARP has just replaced is what raised
        # WinError 10049 on every edge and stalled requests for the whole
        # repair window. Under TUN the route already owns the source address.
        state = zen_proxy._WarpState(["edge-a"], "edge-a")
        calls: list[str] = []
        fresh = object()

        def fake_open(edge, port, local_v6="", timeout=0.0):
            calls.append(local_v6)
            return fresh

        with mock.patch.object(
            zen_proxy, "get_warp_local_v6", return_value="2001:db8::1"
        ), mock.patch.object(zen_proxy, "_open_pinned_v6", side_effect=fake_open):
            sock, edge = zen_proxy._open_pinned_any(
                "opencode.ai", 443, state, bind_local=False
            )

        self.assertIs(sock, fresh)
        self.assertEqual(edge, "edge-a")
        self.assertEqual(calls, [""])

    def test_pinned_open_skips_the_bind_when_no_address_is_given(self) -> None:
        sock = mock.Mock()

        with mock.patch.object(zen_proxy.socket, "socket", return_value=sock):
            zen_proxy._open_pinned_v6("2606:4700::1", 443, "")

        sock.bind.assert_not_called()
        sock.connect.assert_called_once_with(("2606:4700::1", 443))

    def test_primary_edge_is_first_and_failed_edge_is_skipped(self) -> None:
        state = zen_proxy._WarpState(["edge-a", "edge-b", "edge-c"], "edge-a")
        self.assertEqual(state.edges_to_try()[0], "edge-a")

        state.mark_edge_failed("edge-a")
        choices = state.edges_to_try()

        self.assertNotIn("edge-a", choices)
        self.assertLessEqual(len(choices), zen_proxy.EDGE_TRY_LIMIT)
        self.assertNotEqual(state.get(wait_if_rotating=False)[1], "edge-a")

    def test_success_clears_fallback_and_switches_primary(self) -> None:
        state = zen_proxy._WarpState(["edge-a", "edge-b"], "edge-a")
        zen_proxy.FALLBACK_FLAG.write_text("1", encoding="utf-8")

        state.mark_edge_ok("edge-b")

        self.assertFalse(zen_proxy.FALLBACK_FLAG.exists())
        self.assertEqual(state.get(wait_if_rotating=False)[1], "edge-b")
        self.assertEqual(
            (self.dir / "last_edge.txt").read_text(encoding="utf-8").strip(),
            "edge-b",
        )

    def test_status_counts_errors_and_fallbacks(self) -> None:
        zen_proxy._record_event("reset", "ConnectionResetError", "opencode.ai", "edge-a")
        zen_proxy._record_event("fallback", "direct route used", "opencode.ai")
        status = zen_proxy.proxy_status()

        self.assertEqual(status["errors_5m"], 1)
        self.assertEqual(status["fallbacks_5m"], 1)
        self.assertIsNotNone(status["fallback_age"])
        self.assertLessEqual(status["fallback_age"], 2)
        log = (self.dir / "proxy.log").read_text(encoding="utf-8")
        self.assertIn("reset:", log)
        self.assertIn("fallback:", log)

    def test_mid_stream_reset_retires_edge_only_after_a_second_cut(self) -> None:
        state = zen_proxy._WarpState(["edge-a", "edge-b"], "edge-a")

        zen_proxy._note_stream_reset(
            "opencode.ai", "ConnectionResetError after response", state, "edge-a"
        )
        self.assertEqual(state.current_edge(), "edge-a")
        self.assertEqual(zen_proxy.proxy_status()["stream_resets_5m"], 1)

        zen_proxy._LAST_STREAM_RESET_NOTE = 0.0
        zen_proxy._note_stream_reset(
            "opencode.ai", "ConnectionResetError after response", state, "edge-a"
        )
        self.assertEqual(state.current_edge(), "edge-b")
        self.assertEqual(zen_proxy.proxy_status()["stream_resets_5m"], 2)
        log = (self.dir / "proxy.log").read_text(encoding="utf-8")
        self.assertIn("stream_reset:", log)
        self.assertIn("moved to edge-b", log)

    def test_isolated_start_skips_the_pinned_edge_pool_fetch(self) -> None:
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="isolated"
        ), mock.patch.object(
            zen_proxy,
            "fetch_opencode_aaaa_pool",
            side_effect=AssertionError("isolated startup must not resolve edges"),
        ), mock.patch.object(
            zen_proxy, "ensure_dirs", lambda: None
        ):
            server, port, edge = zen_proxy.start_proxy_server(0)

        try:
            self.assertGreater(port, 0)
            self.assertEqual(edge, "")
            self.assertEqual(zen_proxy.proxy_status()["last_event"]["kind"], "start")
        finally:
            server.shutdown()
            server.server_close()

    def test_pool_is_bootstrapped_lazily_after_scope_change(self) -> None:
        state = zen_proxy._WarpState([], "")
        with mock.patch.object(
            zen_proxy, "get_warp_local_v6", return_value="2001:db8::1"
        ), mock.patch.object(
            zen_proxy.edge_pool, "bootstrap_pool", return_value=["edge-a", "edge-b"]
        ):
            v6, edge = state.get(wait_if_rotating=False)
        self.assertEqual(v6, "2001:db8::1")
        self.assertIn(edge, ["edge-a", "edge-b"])
        self.assertEqual(sorted(state.edges_to_try()[:2]), ["edge-a", "edge-b"])


class StrictTunRoutingTests(unittest.TestCase):
    """Strict TUN keeps OpenCode on pinned edges and gates every other host."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.dir = self.root / "lane"
        self.dir.mkdir()
        self._saved = (
            zen_proxy.LANE_DIR,
            zen_proxy.PROXY_STATUS_FILE,
            zen_proxy.FALLBACK_FLAG,
            zen_proxy.PROXY_LOG_FILE,
            zen_proxy._LAST_FALLBACK_NOTE,
            zen_proxy._LAST_REPAIR,
        )
        zen_proxy.LANE_DIR = self.dir
        zen_proxy.PROXY_STATUS_FILE = self.dir / "proxy_status.json"
        zen_proxy.FALLBACK_FLAG = self.dir / "fallback.flag"
        zen_proxy.PROXY_LOG_FILE = self.dir / "proxy.log"
        zen_proxy._LAST_FALLBACK_NOTE = 0.0
        zen_proxy._LAST_REPAIR = 0.0

    def tearDown(self) -> None:
        (
            zen_proxy.LANE_DIR,
            zen_proxy.PROXY_STATUS_FILE,
            zen_proxy.FALLBACK_FLAG,
            zen_proxy.PROXY_LOG_FILE,
            zen_proxy._LAST_FALLBACK_NOTE,
            zen_proxy._LAST_REPAIR,
        ) = self._saved
        self.tmp.cleanup()

    def _state(self) -> zen_proxy._WarpState:
        return zen_proxy._WarpState(["edge-a"], "edge-a")

    def test_hot_standby_reports_the_fallback_instead_of_crashing(self) -> None:
        (self.root / "keeper.pause").write_text("1", encoding="utf-8")
        standby = mock.Mock()
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy, "_strict_mode", return_value=False
        ), mock.patch.object(
            tor_manager, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(
            tor_manager, "open_socks5_tunnel", return_value=standby
        ), mock.patch.object(zen_proxy, "_open_pinned_any") as pinned:
            result = zen_proxy._open_warp_direct("api.opencode.ai", 443, self._state())

        self.assertIs(result, standby)
        pinned.assert_not_called()
        self.assertTrue(zen_proxy.FALLBACK_FLAG.is_file())
        status = zen_proxy.proxy_status()
        self.assertGreaterEqual(status["fallbacks_5m"], 1)
        self.assertIn("warm Tor standby", status["last_event"]["detail"])

    def test_strict_tun_opencode_host_stays_pinned_without_binding(self) -> None:
        sock = mock.Mock()
        state = self._state()
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy, "_strict_mode", return_value=True
        ), mock.patch.object(
            zen_proxy, "_open_pinned_any", return_value=(sock, "edge-a")
        ) as pinned:
            self.assertIs(
                zen_proxy._open_warp_direct("api.opencode.ai", 443, state), sock
            )

        pinned.assert_called_once_with("api.opencode.ai", 443, state, bind_local=False)

    def test_strict_tun_opencode_failure_never_binds_or_falls_back(self) -> None:
        state = self._state()
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy, "_strict_mode", return_value=True
        ), mock.patch.object(
            zen_proxy,
            "_open_pinned_any",
            side_effect=ConnectionRefusedError("edge dead"),
        ) as pinned, mock.patch.object(
            zen_proxy, "_mark_fallback"
        ) as fallback, mock.patch.object(
            zen_proxy.socket, "create_connection"
        ) as direct:
            with self.assertRaises(ConnectionRefusedError):
                zen_proxy._open_warp_direct("api.opencode.ai", 443, state)

        pinned.assert_called_once_with("api.opencode.ai", 443, state, bind_local=False)
        fallback.assert_not_called()
        direct.assert_not_called()

    def test_strict_tun_routes_non_opencode_hosts_when_gate_is_healthy(self) -> None:
        state = self._state()
        for host in ("1.1.1.1", "1.0.0.1", "github.com"):
            sock = mock.Mock()
            with mock.patch.object(
                zen_proxy, "_active_warp_scope", return_value="tun"
            ), mock.patch.object(
                zen_proxy, "_strict_mode", return_value=True
            ), mock.patch.object(
                zen_proxy.edge_pool,
                "health_gate",
                return_value={"ok": True, "reason": "ok"},
            ), mock.patch.object(
                zen_proxy.socket, "create_connection", return_value=sock
            ) as dial:
                self.assertIs(zen_proxy._open_warp_direct(host, 443, state), sock)

            dial.assert_called_once_with((host, 443), timeout=8.0)
            sock.settimeout.assert_called_with(None)

    def test_strict_tun_non_opencode_fails_closed_when_gate_is_unhealthy(self) -> None:
        state = self._state()
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy, "_strict_mode", return_value=True
        ), mock.patch.object(
            zen_proxy.edge_pool,
            "health_gate",
            return_value={"ok": False, "reason": "warp_unhealthy"},
        ), mock.patch.object(
            zen_proxy.socket, "create_connection"
        ) as dial:
            with self.assertRaises(ConnectionRefusedError) as ctx:
                zen_proxy._open_warp_direct("1.1.1.1", 443, state)

        dial.assert_not_called()
        self.assertIn("fail-closed strict mode", str(ctx.exception))

    def test_non_strict_tun_fallback_is_recorded_for_other_hosts(self) -> None:
        sock = mock.Mock()
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="tun"
        ), mock.patch.object(
            zen_proxy, "_strict_mode", return_value=False
        ), mock.patch.object(
            zen_proxy.edge_pool,
            "health_gate",
            return_value={"ok": False, "reason": "warp_unhealthy"},
        ), mock.patch.object(
            tor_manager, "get_active_tor_target", return_value=None
        ), mock.patch.object(
            zen_proxy.socket, "create_connection", return_value=sock
        ):
            self.assertIs(
                zen_proxy._open_warp_direct("github.com", 443, self._state()), sock
            )

        self.assertTrue(zen_proxy.FALLBACK_FLAG.is_file())
        log = (self.dir / "proxy.log").read_text(encoding="utf-8")
        self.assertIn("fallback:", log)

    def test_isolated_scope_routes_any_host_over_warp_socks(self) -> None:
        sock = mock.Mock()
        with mock.patch.object(
            zen_proxy, "_active_warp_scope", return_value="isolated"
        ), mock.patch.object(
            zen_proxy, "_strict_mode", return_value=True
        ), mock.patch.object(
            tor_manager, "open_socks5_tunnel", return_value=sock
        ) as socks:
            self.assertIs(
                zen_proxy._open_warp_direct("github.com", 443, self._state()), sock
            )

        socks.assert_called_once_with(
            "github.com", 443, socks_host="127.0.0.1", socks_port=40000, timeout=3.0
        )

    def test_repair_skips_a_connected_tun_with_its_address(self) -> None:
        with mock.patch.object(
            proxy_chain,
            "get_egress_config",
            return_value={"mode": "warp", "warp_scope": "tun"},
        ), mock.patch.object(
            ouc_common, "find_warp_cli", return_value="warp-cli"
        ), mock.patch.object(
            ouc_common, "warp_status", return_value=(True, "warp", "Connected")
        ), mock.patch.object(
            ouc_common, "get_warp_local_v6", return_value="2001:db8::1"
        ), mock.patch.object(zen_proxy, "_record_event") as event:
            self.assertFalse(zen_proxy._repair_warp_tunnel(mock.Mock()))

        event.assert_not_called()

    def test_repair_reconnects_when_warp_disconnected_with_lingering_address(
        self,
    ) -> None:
        state = mock.Mock()
        with mock.patch.object(
            proxy_chain,
            "get_egress_config",
            return_value={"mode": "warp", "warp_scope": "tun"},
        ), mock.patch.object(
            ouc_common, "find_warp_cli", return_value="warp-cli"
        ), mock.patch.object(
            ouc_common, "warp_status", return_value=(False, "warp", "Disconnected")
        ), mock.patch.object(
            ouc_common, "get_warp_local_v6", return_value="2001:db8::1"
        ), mock.patch.object(
            ouc_common, "warp_registration_healthy", return_value=True
        ), mock.patch.object(
            ouc_common, "ensure_warp_protocol", return_value=True
        ), mock.patch.object(
            ouc_common, "ensure_warp_mode", return_value=True
        ) as mode, mock.patch.object(
            ouc_common, "run_warp", return_value=(0, "")
        ) as run, mock.patch.object(
            zen_proxy.time, "sleep"
        ), mock.patch.object(
            zen_proxy, "_record_event"
        ) as event, mock.patch.object(
            zen_proxy, "_LAST_REPAIR", 0.0
        ):
            self.assertTrue(zen_proxy._repair_warp_tunnel(state))

        run.assert_any_call(["connect"], warp_bin="warp-cli", timeout=12.0)
        mode.assert_called_once_with("warp-cli", "tun")
        state.poll_controls.assert_called_once()
        self.assertEqual(event.call_args_list[0][0][0], "repair")


class DoorHoldTests(unittest.TestCase):
    """A request that arrives during a rotation waits instead of failing."""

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

    def test_connect_waits_while_the_guard_rotates(self) -> None:
        sock = object()
        paused = [True, True, False]
        attempts: list[int] = []

        def fake_open(host, port, state):
            attempts.append(len(attempts))
            if len(attempts) < 3:
                raise ConnectionRefusedError("tunnel is down for the rotation")
            return sock

        with mock.patch.object(zen_proxy, "_open_upstream", side_effect=fake_open), mock.patch.object(
            zen_proxy, "_rotation_in_progress", side_effect=lambda: paused.pop(0) if paused else False
        ), mock.patch.object(zen_proxy, "time") as fake_time:
            fake_time.monotonic.side_effect = lambda: 0.0
            fake_time.sleep.return_value = None
            result = zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        self.assertIs(result, sock)
        self.assertEqual(len(attempts), 3)
        log = (self.dir / "proxy.log").read_text(encoding="utf-8")
        self.assertIn("hold:", log)
        self.assertNotIn("connect_fail:", log)

    def test_connect_gives_up_when_the_rotation_never_ends(self) -> None:
        with mock.patch.object(
            zen_proxy,
            "_open_upstream",
            side_effect=ConnectionRefusedError("tunnel is down"),
        ), mock.patch.object(zen_proxy, "_rotation_in_progress", return_value=True), mock.patch.object(
            zen_proxy, "_active_tunnels", return_value=1
        ), mock.patch.object(zen_proxy, "ROTATION_HOLD_SECONDS", 0.0):
            with self.assertRaises(ConnectionRefusedError):
                zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        log = (self.dir / "proxy.log").read_text(encoding="utf-8")
        self.assertIn("connect_fail:", log)

    def test_a_fresh_pause_file_means_a_rotation_is_running(self) -> None:
        pause = self.dir / "keeper.pause"
        pause.write_text(json.dumps({"until": time.time() + 600}), encoding="utf-8")

        with mock.patch.object(zen_proxy, "PAUSE_FILE", pause), mock.patch.object(
            zen_proxy, "is_keeper_paused", return_value=True
        ):
            self.assertTrue(zen_proxy._rotation_in_progress())

    def test_a_pause_left_by_a_killed_guard_does_not_hold_requests(self) -> None:
        pause = self.dir / "keeper.pause"
        pause.write_text(json.dumps({"until": time.time() + 600}), encoding="utf-8")
        old = time.time() - zen_proxy.ROTATION_FRESH_SECONDS - 30
        os.utime(pause, (old, old))

        with mock.patch.object(zen_proxy, "PAUSE_FILE", pause), mock.patch.object(
            zen_proxy, "is_keeper_paused", return_value=True
        ):
            self.assertFalse(zen_proxy._rotation_in_progress())

    def test_connect_repairs_once_when_no_tunnel_is_streaming(self) -> None:
        sock = object()
        attempts: list[int] = []

        def fake_open(host, port, state):
            attempts.append(len(attempts))
            if len(attempts) < 2:
                raise ConnectionRefusedError("edge is dead")
            return sock

        with mock.patch.object(zen_proxy, "_open_upstream", side_effect=fake_open), mock.patch.object(
            zen_proxy, "_rotation_in_progress", return_value=False
        ), mock.patch.object(zen_proxy, "_active_tunnels", return_value=0), mock.patch.object(
            zen_proxy, "_repair_warp_tunnel", return_value=True
        ) as repair:
            result = zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        self.assertIs(result, sock)
        repair.assert_called_once()

    def test_connect_does_not_repair_while_another_stream_is_open(self) -> None:
        with mock.patch.object(
            zen_proxy,
            "_open_upstream",
            side_effect=ConnectionRefusedError("edge is dead"),
        ), mock.patch.object(zen_proxy, "_rotation_in_progress", return_value=False), mock.patch.object(
            zen_proxy, "_active_tunnels", return_value=2
        ), mock.patch.object(zen_proxy, "_repair_warp_tunnel") as repair:
            with self.assertRaises(ConnectionRefusedError):
                zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        repair.assert_not_called()

    def test_failed_repair_fails_fast_instead_of_retrying_for_budget(self) -> None:
        with mock.patch.object(
            zen_proxy,
            "_open_upstream",
            side_effect=ConnectionRefusedError("edge is dead"),
        ) as dial, mock.patch.object(
            zen_proxy, "_rotation_in_progress", return_value=False
        ), mock.patch.object(
            zen_proxy, "_active_tunnels", return_value=0
        ), mock.patch.object(
            zen_proxy, "_repair_warp_tunnel", return_value=False
        ) as repair, mock.patch.object(
            zen_proxy.time, "sleep"
        ) as sleep:
            with self.assertRaises(ConnectionRefusedError):
                zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        dial.assert_called_once()
        repair.assert_called_once()
        sleep.assert_not_called()

    def test_rotation_still_running_after_hold_does_not_repair(self) -> None:
        with mock.patch.object(
            zen_proxy,
            "_open_upstream",
            side_effect=ConnectionRefusedError("tunnel is down"),
        ), mock.patch.object(
            zen_proxy, "_rotation_in_progress", return_value=True
        ), mock.patch.object(
            zen_proxy, "_active_tunnels", return_value=0
        ), mock.patch.object(
            zen_proxy, "_repair_warp_tunnel"
        ) as repair, mock.patch.object(
            zen_proxy, "ROTATION_HOLD_SECONDS", 0.0
        ):
            with self.assertRaises(ConnectionRefusedError):
                zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        repair.assert_not_called()
        log = (self.dir / "proxy.log").read_text(encoding="utf-8")
        self.assertIn("connect_fail:", log)

    def test_future_pause_file_mtime_does_not_hold_requests(self) -> None:
        pause = self.dir / "keeper.pause"
        pause.write_text("{}", encoding="utf-8")
        future = time.time() + 3600
        os.utime(pause, (future, future))

        with mock.patch.object(zen_proxy, "PAUSE_FILE", pause), mock.patch.object(
            zen_proxy, "is_keeper_paused", return_value=True
        ):
            self.assertFalse(zen_proxy._rotation_in_progress())


class RegistrationBackoffTests(unittest.TestCase):
    def test_retries_wait_longer_each_time(self) -> None:
        sleeps: list[float] = []

        def fake_run_warp(args, **kwargs):
            return 1, "registration failed"

        with mock.patch.object(
            ouc_common, "warp_registration_healthy", return_value=False
        ), mock.patch.object(ouc_common, "run_warp", side_effect=fake_run_warp), mock.patch.object(
            ouc_common.time, "sleep", side_effect=sleeps.append
        ):
            ok = ouc_common.repair_warp_registration("warp-cli", max_tries=4)

        self.assertFalse(ok)
        self.assertEqual(sleeps, [2.0, 4.0, 8.0])

    def test_success_stops_the_backoff(self) -> None:
        sleeps: list[float] = []
        results = [(1, "failed"), (0, "ok")]

        with mock.patch.object(
            ouc_common, "warp_registration_healthy", return_value=False
        ), mock.patch.object(
            ouc_common, "run_warp", side_effect=lambda *a, **k: results.pop(0)
        ), mock.patch.object(ouc_common.time, "sleep", side_effect=sleeps.append):
            ok = ouc_common.repair_warp_registration("warp-cli", max_tries=4)

        self.assertTrue(ok)
        self.assertEqual(sleeps, [2.0])

    def test_healthy_registration_skips_every_retry(self) -> None:
        with mock.patch.object(
            ouc_common, "warp_registration_healthy", return_value=True
        ), mock.patch.object(ouc_common, "run_warp") as run:
            self.assertTrue(ouc_common.repair_warp_registration("warp-cli"))

        run.assert_not_called()


class BodyReadTests(unittest.TestCase):
    def test_unbuffered_short_reads_are_reassembled(self) -> None:
        class ShortReadStream:
            def __init__(self, data: bytes) -> None:
                self.data = data

            def read(self, size: int) -> bytes:
                chunk = self.data[: min(size, 3)]
                self.data = self.data[len(chunk) :]
                return chunk

        payload = b'{"model":"deepseek-v4.1","stream":true}'
        self.assertEqual(
            zen_proxy._read_exact(ShortReadStream(payload), len(payload)), payload
        )

    def test_eof_before_the_declared_length_returns_what_arrived(self) -> None:
        class TruncatedStream:
            def __init__(self) -> None:
                self.calls = 0

            def read(self, size: int) -> bytes:
                self.calls += 1
                return b"abc" if self.calls == 1 else b""

        self.assertEqual(zen_proxy._read_exact(TruncatedStream(), 10), b"abc")


class StreamResetReportingTests(unittest.TestCase):
    class _FakeSocket:
        def __init__(self, recv_events: list[object]) -> None:
            self.recv_events = list(recv_events)
            self.sent: list[bytes] = []
            self.shutdowns: list[int] = []

        def setsockopt(self, *args) -> None:
            pass

        def ioctl(self, *args) -> None:
            pass

        def recv(self, size: int, flags: int = 0) -> bytes:
            event = self.recv_events.pop(0)
            if isinstance(event, Exception):
                raise event
            return event

        def sendall(self, data: bytes) -> None:
            self.sent.append(data)

        def shutdown(self, how: int) -> None:
            self.shutdowns.append(how)

    def test_reset_after_the_client_closed_is_not_a_cut_stream(self) -> None:
        client = self._FakeSocket([b""])
        upstream = self._FakeSocket(
            [b"HTTP/1.1 200 OK\r\n\r\n", ConnectionResetError("cut")]
        )
        with mock.patch.object(
            zen_proxy.select,
            "select",
            side_effect=[
                ([upstream], [], []),
                ([client], [], []),
                ([upstream], [], []),
            ],
        ), mock.patch.object(
            zen_proxy, "_drain_client"
        ), mock.patch.object(
            zen_proxy, "_note_stream_reset"
        ) as note, mock.patch.object(
            zen_proxy, "_record_reset"
        ) as reset:
            zen_proxy._relay(client, upstream, "opencode.ai", None, "edge-a")

        self.assertFalse(note.called)
        self.assertFalse(reset.called)

    def test_reset_while_the_client_waits_is_reported(self) -> None:
        client = self._FakeSocket([])
        upstream = self._FakeSocket(
            [b"HTTP/1.1 200 OK\r\n\r\n", ConnectionResetError("cut")]
        )
        with mock.patch.object(
            zen_proxy.select,
            "select",
            side_effect=[
                ([upstream], [], []),
                ([upstream], [], []),
                ([], [], []),
            ],
        ), mock.patch.object(
            zen_proxy, "_drain_client"
        ), mock.patch.object(
            zen_proxy, "_note_stream_reset"
        ) as note:
            zen_proxy._relay(client, upstream, "opencode.ai", None, "edge-a")

        note.assert_called_once()
        host, detail, state, edge = note.call_args.args
        self.assertEqual(host, "opencode.ai")
        self.assertIn("after response", detail)
        self.assertIsNone(state)
        self.assertEqual(edge, "edge-a")

    def test_client_gone_detects_a_pending_close(self) -> None:
        left, right = socket.socketpair()
        try:
            self.assertFalse(zen_proxy._client_gone(left, set(), seconds=0.02))
            right.close()
            self.assertTrue(zen_proxy._client_gone(left, set(), seconds=0.5))
        finally:
            left.close()


class TaskEnabledParseTests(unittest.TestCase):
    def _enabled_with(self, xml: str) -> bool:
        res = mock.Mock(returncode=0, stdout=xml)
        with mock.patch.object(ouc_common, "run_hidden", return_value=res):
            return ouc_common.task_enabled("Example-Task")

    def test_enabled_tasks_omit_the_element(self) -> None:
        self.assertTrue(self._enabled_with("<Task><Settings></Settings></Task>"))

    def test_disabled_task_is_detected(self) -> None:
        self.assertFalse(
            self._enabled_with("<Task><Settings><Enabled>false</Enabled></Settings></Task>")
        )

    def test_utf16_text_decoded_as_single_bytes_still_parses(self) -> None:
        xml = "<Task><Settings><Enabled>false</Enabled></Settings></Task>"
        interleaved = "".join(char + "\x00" for char in xml)
        self.assertFalse(self._enabled_with(interleaved))

    def test_missing_task_is_not_enabled(self) -> None:
        res = mock.Mock(returncode=1, stdout="")
        with mock.patch.object(ouc_common, "run_hidden", return_value=res):
            self.assertFalse(ouc_common.task_enabled("Missing-Task"))


class AutoRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self._saved_log = avatar_ui.AUTO_REPAIR_LOG
        avatar_ui.AUTO_REPAIR_LOG = Path(self.tmp.name) / "auto_repair.log"

    def tearDown(self) -> None:
        avatar_ui.AUTO_REPAIR_LOG = self._saved_log
        self.tmp.cleanup()

    def _api(self, state: dict) -> avatar_ui.AvatarControlApi:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._repair_lock = threading.Lock()
        api._repair_last = {}
        api._repair_actions = []
        api._repair_status = ""
        api._repair_enabled = True
        api._action_lock = threading.Lock()
        api.get_state = lambda force_egress=False: state
        api._repair_performed = []
        api._run_repair_action = lambda action: (
            api._repair_performed.append(action) or {"ok": True, "message": "done"}
        )
        return api

    def _state(self, *, wired: bool, listening: bool, keeper_running: bool) -> dict:
        return {
            "services": {
                "proxy_listening": listening,
                "keeper_running": keeper_running,
                "keeper_heartbeat": 1.0,
            },
            "warp": {"connected": True, "rotating": False},
            "proxy": {"fallback_active": False, "errors_5m": 0},
            "probe": {"code": "ok"},
            "egress": {"mode": "warp"},
            "lane": {"desktop_service_wired": wired, "path_wired": False},
        }

    def test_repairs_proxy_only_when_the_task_was_not_disabled(self) -> None:
        state = self._state(wired=True, listening=False, keeper_running=False)
        api = self._api(state)

        with mock.patch.object(avatar_ui, "task_enabled", return_value=True):
            api._auto_repair_tick()
        self.assertEqual(api._repair_performed, ["start_keeper"])

        api2 = self._api(state)
        with mock.patch.object(avatar_ui, "task_enabled", return_value=False):
            api2._auto_repair_tick()
        self.assertEqual(api2._repair_performed, [])

    def test_fallback_changes_edge_instead_of_restarting_a_healthy_route(self) -> None:
        state = self._state(wired=True, listening=True, keeper_running=True)
        state["proxy"] = {"fallback_active": True, "errors_5m": 1}
        api = self._api(state)

        api._auto_repair_tick()

        self.assertEqual(api._repair_performed, ["hop"])

    def test_repeated_repairs_respect_the_cooldown(self) -> None:
        state = self._state(wired=True, listening=False, keeper_running=False)
        api = self._api(state)

        with mock.patch.object(avatar_ui, "task_enabled", return_value=True):
            api._auto_repair_tick()
            api._auto_repair_tick()

        self.assertEqual(api._repair_performed, ["start_keeper"])


class HealthTests(unittest.TestCase):
    def _health(
        self,
        *,
        proxy: dict,
        net_errors: list[str],
        guard_free_wall: int = 0,
        guard_backoff: int = 0,
    ) -> dict:
        api = object.__new__(avatar_ui.AvatarControlApi)
        return api._build_health(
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
            proxy=proxy,
            net_errors=net_errors,
            desktop_installed=True,
            cli_installed=True,
            path_wired=True,
            guard_free_wall=guard_free_wall,
            guard_backoff=guard_backoff,
        )

    def test_direct_fallback_is_visible_and_actionable(self) -> None:
        health = self._health(
            proxy={"fallback_active": True, "fallback_age": 120}, net_errors=[]
        )
        issue = next(i for i in health["issues"] if i["title"] == "Using a direct connection")

        self.assertEqual(issue["level"], "warn")
        self.assertEqual(issue["fix"], "repair_warp")
        self.assertIn("2 minutes ago", issue["detail"])

    def test_recent_transport_errors_are_reported_without_duplicate_fallback(self) -> None:
        health = self._health(
            proxy={"fallback_active": False}, net_errors=["ECONNRESET while reading"]
        )
        titles = [i["title"] for i in health["issues"]]
        self.assertIn("OpenCode hit a network error", titles)

        duplicate = self._health(
            proxy={"fallback_active": True, "fallback_age": 120},
            net_errors=["ECONNRESET while reading"],
        )
        duplicate_titles = [i["title"] for i in duplicate["issues"]]
        self.assertIn("Using a direct connection", duplicate_titles)
        self.assertNotIn("OpenCode hit a network error", duplicate_titles)

    def test_free_limit_that_ignores_new_ips_is_explained(self) -> None:
        future = int(time.time()) + 3600
        health = self._health(
            proxy={"fallback_active": False},
            net_errors=[],
            guard_free_wall=future,
        )
        issue = next(
            i
            for i in health["issues"]
            if i["title"] == "The free limit is not following the IP"
        )

        self.assertEqual(issue["level"], "warn")
        self.assertEqual(issue["fix"], "hop")
        self.assertIn("refills around", issue["detail"])
        self.assertIn("continue by themselves", issue["detail"])
        self.assertNotIn(
            "Auto-rotation is taking a break",
            [i["title"] for i in health["issues"]],
        )

    def test_repeated_stream_resets_are_surfaced_with_a_rotation_action(self) -> None:
        health = self._health(
            proxy={"fallback_active": False, "stream_resets_5m": 2}, net_errors=[]
        )
        issue = next(
            i for i in health["issues"] if i["title"] == "Response streams keep dropping"
        )

        self.assertEqual(issue["level"], "warn")
        self.assertEqual(issue["fix"], "hop")

        single = self._health(
            proxy={"fallback_active": False, "stream_resets_5m": 1}, net_errors=[]
        )
        self.assertNotIn(
            "Response streams keep dropping",
            [i["title"] for i in single["issues"]],
        )


class PublicEgressTests(unittest.TestCase):
    def test_local_warp_address_is_not_accepted_as_public_egress(self) -> None:
        with mock.patch.object(
            ouc_common, "get_egress_ip", return_value="203.0.113.7"
        ), mock.patch.object(
            ouc_common, "get_warp_local_v6", return_value="2606:4700:110:8a1e::1"
        ), mock.patch.object(
            proxy_chain, "get_egress_config", return_value={"mode": "warp", "warp_scope": "tun"}
        ):
            self.assertEqual(
                ouc_common.get_egress_v6(timeout=0.1), "2606:4700:110:8a1e::1"
            )
            self.assertEqual(ouc_common.get_public_v6(timeout=0.1), "")

    def test_public_ipv6_is_returned(self) -> None:
        with mock.patch.object(
            ouc_common, "get_egress_ip", return_value="2606:4700:110:8a1e::2"
        ):
            self.assertEqual(
                ouc_common.get_public_v6(timeout=0.1), "2606:4700:110:8a1e::2"
            )

    def test_the_egress_probe_measures_the_inference_host_first(self) -> None:
        # A trace from another Cloudflare host can report an address the model
        # traffic never uses, which makes a rotation that changed nothing look
        # successful.
        self.assertTrue(
            ouc_common._EGRESS_ENDPOINTS[0].startswith("https://opencode.ai/")
        )

    def test_a_trace_body_is_parsed_to_its_address(self) -> None:
        body = "fl=abc\nh=opencode.ai\nip=2a09:bac5:48e9:682::a6:d\nts=1\nwarp=on\n"

        self.assertEqual(
            ouc_common._parse_egress_body(body), "2a09:bac5:48e9:682::a6:d"
        )


class HopGuardTests(unittest.TestCase):
    def test_a_disconnected_tunnel_is_not_rotated_in_a_loop(self) -> None:
        calls: list[list[str]] = []

        def fake_run(args, **_kwargs):
            calls.append(list(args))
            return (0, "")

        with mock.patch.object(
            ouc_common, "warp_status", return_value=(False, "warp", "Disconnected")
        ), mock.patch.object(
            ouc_common, "run_warp", side_effect=fake_run
        ), mock.patch.object(
            ouc_common, "ensure_warp_mode"
        ), mock.patch.object(
            ouc_common, "ensure_warp_protocol"
        ), mock.patch.object(
            ouc_common.time, "sleep"
        ):
            self.assertEqual(ouc_common.hop_once("warp-cli"), "")

        self.assertEqual(calls, [["connect"]])


class HopReportTests(unittest.TestCase):
    """hop_report distinguishes the four ways a rotation can end."""

    def _run(self, status, rotated, observed, reset=False):
        with mock.patch.object(
            ouc_common, "ensure_warp_mode", return_value=True
        ), mock.patch.object(
            ouc_common, "ensure_warp_protocol", return_value=True
        ), mock.patch.object(
            ouc_common, "warp_status", return_value=status
        ), mock.patch.object(
            ouc_common, "run_warp", return_value=(0, "")
        ), mock.patch.object(
            ouc_common, "time"
        ) as fake_time, mock.patch.object(
            ouc_common, "_rotated_egress", return_value=rotated
        ), mock.patch.object(
            ouc_common, "get_public_v6", return_value=observed
        ), mock.patch.object(
            ouc_common, "_full_registration_reset", return_value=reset
        ):
            fake_time.sleep.return_value = None
            fake_time.time.return_value = 1_800_000_000.0
            return ouc_common.hop_report("warp-cli", previous="2606:4700:1::")

    def test_a_new_block_is_reported_as_fresh_with_its_address(self) -> None:
        report = self._run((True, "warp", ""), "2606:4700:2::7", "")

        self.assertEqual(report["status"], "fresh")
        self.assertEqual(report["address"], "2606:4700:2::7")
        self.assertEqual(report["block"], "2606:4700:2::")
        self.assertEqual(report["previous_block"], "2606:4700:1::")

    def test_a_reused_block_is_reported_without_an_address(self) -> None:
        report = self._run((True, "warp", ""), "", "2606:4700:1::5")

        self.assertEqual(report["status"], "reused")
        self.assertEqual(report["address"], "")
        self.assertEqual(report["block"], "2606:4700:1::")
        self.assertIn("already", report["detail"])

    def test_a_tunnel_that_never_returns_is_reported_as_down(self) -> None:
        calls: list[list[str]] = []

        def fake_run(args, **_kwargs):
            calls.append(list(args))
            return (0, "")

        with mock.patch.object(
            ouc_common, "warp_status", return_value=(False, "warp", "Disconnected")
        ), mock.patch.object(
            ouc_common, "run_warp", side_effect=fake_run
        ), mock.patch.object(
            ouc_common, "ensure_warp_mode"
        ), mock.patch.object(
            ouc_common, "ensure_warp_protocol"
        ), mock.patch.object(
            ouc_common.time, "sleep"
        ):
            report = ouc_common.hop_report("warp-cli")

        self.assertEqual(report["status"], "down")
        self.assertEqual(report["address"], "")
        self.assertEqual(calls, [["connect"]])

    def test_a_connected_tunnel_without_a_probe_is_not_called_fresh(self) -> None:
        report = self._run((True, "warp", ""), "", "")

        self.assertEqual(report["status"], "unreachable")
        self.assertEqual(report["address"], "")
        self.assertIn("never answered", report["detail"])

    def test_hop_once_keeps_its_contract_of_an_address_or_nothing(self) -> None:
        with mock.patch.object(
            ouc_common, "hop_report", return_value={"status": "reused", "address": ""}
        ):
            self.assertEqual(ouc_common.hop_once("warp-cli"), "")


class FreeWallTests(unittest.TestCase):
    def test_reset_is_the_next_utc_midnight(self) -> None:
        now = int(datetime(2026, 11, 17, 12, 29, tzinfo=timezone.utc).timestamp())
        reset = datetime.fromtimestamp(
            zen_guard._next_utc_midnight(now), timezone.utc
        )
        self.assertEqual(reset, datetime(2026, 11, 18, 0, 0, tzinfo=timezone.utc))

    def test_two_fresh_addresses_that_hit_the_free_wall_hold_rotation_briefly(self) -> None:
        now = int(datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc).timestamp())
        state = zen_guard._default_state()
        state["last_ok_hop"] = now - 30
        state["last_free_wall"] = now - 5

        with mock.patch.object(zen_guard, "_save_state"), mock.patch.object(
            zen_guard, "append_log"
        ), mock.patch.object(zen_guard, "_egress_mode", return_value="warp"), mock.patch.object(
            proxy_chain, "move_to_tor_if_ready", return_value=False
        ):
            self.assertFalse(zen_guard._note_wall(state, now))
            self.assertEqual(state["free_wall_hops"], 1)

            state["last_ok_hop"] = now + 100
            state["last_free_wall"] = now + 105
            self.assertTrue(zen_guard._note_wall(state, now + 110))

        # Tor was unavailable, so the latch resets and waits a bounded breather
        # instead of parking the lane until the allowance resets at midnight.
        self.assertEqual(state["free_wall_hops"], 0)
        self.assertEqual(
            state["backoff_until"], now + 110 + zen_guard.FREE_WALL_BREATHER
        )


class CustomProxyFailoverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._saved = (
            proxy_chain.EGRESS_CONFIG_FILE,
            proxy_chain.PROXY_INDEX_FILE,
            proxy_chain.ensure_dirs,
        )
        proxy_chain.EGRESS_CONFIG_FILE = self.dir / "egress_mode.json"
        proxy_chain.PROXY_INDEX_FILE = self.dir / "custom_proxy_index.txt"
        proxy_chain.ensure_dirs = lambda: None
        proxy_chain.EGRESS_CONFIG_FILE.write_text(
            json.dumps(
                {
                    "mode": "custom",
                    "warp_scope": "tun",
                    "custom_proxy": "10.0.0.1:1080,10.0.0.2:1080",
                    "custom_type": "socks5",
                }
            ),
            encoding="utf-8",
        )
        proxy_chain.PROXY_INDEX_FILE.write_text("0", encoding="utf-8")

    def tearDown(self) -> None:
        (
            proxy_chain.EGRESS_CONFIG_FILE,
            proxy_chain.PROXY_INDEX_FILE,
            proxy_chain.ensure_dirs,
        ) = self._saved
        self.tmp.cleanup()

    def test_failover_advances_without_blocking_verification(self) -> None:
        def warp_down(host: str, port: int):
            raise ConnectionError("warp down")

        with mock.patch.object(
            proxy_chain, "open_socks5_tunnel", side_effect=OSError("node down")
        ), mock.patch.object(
            proxy_chain, "open_http_proxy_tunnel", side_effect=OSError("node down")
        ), mock.patch.object(
            proxy_chain,
            "rotate_custom_proxy",
            side_effect=AssertionError("request path must not verify proxy nodes"),
        ), mock.patch.object(
            proxy_chain, "advance_custom_proxy", wraps=proxy_chain.advance_custom_proxy
        ) as advance:
            with self.assertRaises(ConnectionError):
                proxy_chain.open_multi_egress_upstream("opencode.ai", 443, warp_down)

        self.assertGreaterEqual(advance.call_count, 1)
        self.assertEqual(proxy_chain.PROXY_INDEX_FILE.read_text(encoding="utf-8"), "0")


class CmdWrapperEncodingTests(unittest.TestCase):
    def test_non_ascii_path_switches_the_shim_to_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "opencode.cmd"
            content = (
                "@echo off\r\n"
                '"C:\\Users\\\u043f\u0440\u043e\u0444\u0438\u043b\u044c\\python.exe" '
                '"C:\\Users\\\u043f\u0440\u043e\u0444\u0438\u043b\u044c\\zen_lane.py" %*\r\n'
                "exit /b %ERRORLEVEL%\r\n"
            )
            avatar_ui._write_cmd_wrapper(target, content)
            data = target.read_bytes()
            self.assertIn(b"chcp 65001 >nul", data)
            self.assertEqual(
                data.decode("utf-8"),
                content.replace("@echo off\r\n", "@echo off\r\nchcp 65001 >nul\r\n", 1),
            )

    def test_ascii_path_keeps_the_shim_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "opencode.cmd"
            content = (
                '@echo off\r\n"C:\\Python310\\python.exe" '
                '"C:\\ouc\\zen_lane.py" %*\r\nexit /b %ERRORLEVEL%\r\n'
            )
            avatar_ui._write_cmd_wrapper(target, content)
            self.assertEqual(target.read_bytes(), content.encode("ascii"))
            self.assertNotIn(b"chcp", target.read_bytes())

    def test_deploy_handles_a_non_ascii_install_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "\u043f\u0440\u043e\u0444\u0438\u043b\u044c"
            bin_dir = base / "bin"
            scripts_dir = base / "scripts"
            bin_dir.mkdir(parents=True)
            scripts_dir.mkdir(parents=True)
            with mock.patch.object(avatar_ui, "BIN_DIR", bin_dir), mock.patch.object(
                avatar_ui, "SCRIPTS_DIR", scripts_dir
            ), mock.patch.object(avatar_ui, "ensure_dirs"), mock.patch.object(
                avatar_ui.sys, "frozen", True, create=True
            ):
                avatar_ui._deploy_scripts_and_shims()

            shim = bin_dir / "opencode.cmd"
            self.assertTrue(shim.is_file())
            self.assertIn(b"chcp 65001 >nul", shim.read_bytes())


class RegistrationResetTests(unittest.TestCase):
    def setUp(self) -> None:
        ouc_common._LAST_REG_RESET = 0.0

    def tearDown(self) -> None:
        ouc_common._LAST_REG_RESET = 0.0

    def test_a_second_reset_inside_the_cooldown_is_refused(self) -> None:
        with mock.patch.object(ouc_common, "run_warp", return_value=(0, "")), mock.patch.object(
            ouc_common, "warp_registration_healthy", return_value=False
        ), mock.patch.object(
            ouc_common, "repair_warp_registration", return_value=True
        ), mock.patch.object(
            ouc_common, "ensure_warp_mode", return_value=True
        ):
            self.assertTrue(ouc_common._full_registration_reset("warp-cli", "warp"))
            self.assertFalse(ouc_common._full_registration_reset("warp-cli", "warp"))

    def test_a_refused_registration_leaves_warp_alone(self) -> None:
        calls: list[str] = []

        def fake_run(args, **kwargs):
            calls.append(args[0])
            return 0, ""

        with mock.patch.object(ouc_common, "run_warp", side_effect=fake_run), mock.patch.object(
            ouc_common, "warp_registration_healthy", return_value=False
        ), mock.patch.object(
            ouc_common, "repair_warp_registration", return_value=False
        ), mock.patch.object(ouc_common, "time") as fake_time:
            fake_time.sleep.return_value = None
            fake_time.time.return_value = 1_800_000_000.0
            self.assertFalse(ouc_common._full_registration_reset("warp-cli", "warp"))

        self.assertIn("registration", calls)
        self.assertNotIn("connect", calls)

    def test_hop_falls_back_to_a_registration_reset(self) -> None:
        with mock.patch.object(
            ouc_common, "ensure_warp_mode", return_value=True
        ), mock.patch.object(
            ouc_common, "ensure_warp_protocol", return_value=True
        ), mock.patch.object(
            ouc_common, "warp_status", return_value=(True, "warp", "")
        ), mock.patch.object(
            ouc_common, "run_warp", return_value=(0, "")
        ), mock.patch.object(
            ouc_common, "time"
        ) as fake_time, mock.patch.object(
            ouc_common, "_rotated_egress", return_value=""
        ), mock.patch.object(
            ouc_common, "_full_registration_reset", return_value=False
        ) as reset:
            fake_time.sleep.return_value = None
            fake_time.time.return_value = 1_800_000_000.0
            ouc_common.hop_once("warp-cli", previous="2606:4700:1::")

        reset.assert_called_once()


class ServiceWiringTests(unittest.TestCase):
    """The dashboard and doctor agree with OpenCode about the proxy env."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / "service.json"
        self._saved = ouc_common.SERVICE_FILE
        ouc_common.SERVICE_FILE = self.file

    def tearDown(self) -> None:
        ouc_common.SERVICE_FILE = self._saved
        self.tmp.cleanup()

    def _write(self, env) -> None:
        self.file.write_text(json.dumps({"env": env}), encoding="utf-8")

    def test_lowercase_keys_written_by_opencode_still_count(self) -> None:
        self._write({"https_proxy": "http://127.0.0.1:41987"})

        self.assertTrue(ouc_common.service_proxy_wired(41987))

    def test_uppercase_keys_count(self) -> None:
        self._write({"HTTPS_PROXY": "http://127.0.0.1:41987"})

        self.assertTrue(ouc_common.service_proxy_wired(41987))

    def test_a_port_mismatch_is_not_wired(self) -> None:
        self._write({"HTTPS_PROXY": "http://127.0.0.1:1080"})

        self.assertFalse(ouc_common.service_proxy_wired(41987))

    def test_a_missing_file_is_not_wired(self) -> None:
        self.assertFalse(ouc_common.service_proxy_wired(41987))

    def test_a_service_file_without_env_is_not_wired(self) -> None:
        self.file.write_text(json.dumps({"password": "x", "env": None}), encoding="utf-8")

        self.assertFalse(ouc_common.service_proxy_wired(41987))


class ModelRelayWiringTests(unittest.TestCase):
    """A provider entry must point at the relay or rotation cannot matter."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / "opencode.json"
        self._saved = ouc_common.CLIENT_CONFIG_FILE
        ouc_common.CLIENT_CONFIG_FILE = self.file

    def tearDown(self) -> None:
        ouc_common.CLIENT_CONFIG_FILE = self._saved
        self.tmp.cleanup()

    def _write(self, providers) -> None:
        self.file.write_text(json.dumps({"provider": providers}), encoding="utf-8")

    def test_a_provider_pointing_at_the_relay_is_wired(self) -> None:
        self._write(
            {"opencode": {"options": {"baseURL": "http://127.0.0.1:41988/v1"}}}
        )

        self.assertTrue(ouc_common.model_relay_wired(41988))

    def test_a_provider_on_another_port_is_not_wired(self) -> None:
        self._write(
            {"opencode": {"options": {"baseURL": "http://127.0.0.1:8787/v1"}}}
        )

        self.assertFalse(ouc_common.model_relay_wired(41988))

    def test_a_config_without_providers_is_not_wired(self) -> None:
        self.file.write_text(json.dumps({"model": "x"}), encoding="utf-8")

        self.assertFalse(ouc_common.model_relay_wired(41988))

    def test_a_missing_config_is_not_wired(self) -> None:
        self.assertFalse(ouc_common.model_relay_wired(41988))


class _FakeKey:
    def __init__(self, store: "_FakeRunKey") -> None:
        self.store = store

    def __enter__(self) -> "_FakeKey":
        return self

    def __exit__(self, *_exc) -> bool:
        return False


class _FakeRunKey:
    """Stands in for the winreg module so no real Run values are touched."""

    HKEY_CURRENT_USER = object()
    KEY_READ = 1
    KEY_WRITE = 2

    def __init__(self, values: dict[str, str], undeletable: tuple[str, ...] = ()) -> None:
        self.values = dict(values)
        self.undeletable = set(undeletable)
        self.deleted: list[str] = []

    def OpenKey(self, _hive, _path, *_args) -> _FakeKey:
        return _FakeKey(self)

    def QueryValueEx(self, _key, name: str):
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name], 1

    def DeleteValue(self, _key, name: str) -> None:
        if name in self.undeletable:
            raise OSError("access denied")
        self.values.pop(name, None)
        self.deleted.append(name)


class AutostartTests(unittest.TestCase):
    """Auto-start is one trigger, not a task plus a forgotten Run value."""

    def setUp(self) -> None:
        self.api = object.__new__(avatar_ui.AvatarControlApi)
        self.api._action_lock = threading.Lock()

    def _reg(self, values: dict[str, str], undeletable: tuple[str, ...] = ()) -> _FakeRunKey:
        reg = _FakeRunKey(values, undeletable)
        patcher = mock.patch.dict(sys.modules, {"winreg": reg})
        patcher.start()
        self.addCleanup(patcher.stop)
        return reg

    def test_run_entries_report_only_names_that_exist(self) -> None:
        self._reg({"OpencodeUnlimited-Keeper": "x"})

        found = self.api._run_entries((avatar_ui.TASK_KEEPER, avatar_ui.TASK_GUARD))

        self.assertEqual(found, ["OpencodeUnlimited-Keeper"])

    def test_clear_removes_every_present_value(self) -> None:
        reg = self._reg(
            {"OpencodeUnlimited-Keeper": "x", "OpencodeUnlimited-Guard": "y", "Other": "z"}
        )

        removed = self.api._clear_run_entries(
            (avatar_ui.TASK_KEEPER, avatar_ui.TASK_GUARD)
        )

        self.assertEqual(sorted(removed), ["OpencodeUnlimited-Guard", "OpencodeUnlimited-Keeper"])
        self.assertEqual(reg.values, {"Other": "z"})

    def test_turning_autostart_off_deletes_tasks_and_run_values(self) -> None:
        reg = self._reg({"OpencodeUnlimited-Keeper": "x"})
        ok = mock.Mock(returncode=0, stdout="", stderr="")
        registered = {"task": True}

        def fake_run(command, timeout=0.0):
            if any("/Delete" in part for part in command):
                registered["task"] = False
            return ok

        with mock.patch.object(
            avatar_ui, "task_exists", side_effect=lambda _name: registered["task"]
        ), mock.patch.object(avatar_ui, "run_hidden", side_effect=fake_run):
            result = self.api.toggle_autostart(False)

        self.assertTrue(result["ok"])
        self.assertEqual(reg.values, {})
        self.assertIn("Nothing starts at logon", result["message"])

    def test_a_run_value_that_survives_is_reported_as_still_on(self) -> None:
        self._reg({"OpencodeUnlimited-Keeper": "x"}, undeletable=("OpencodeUnlimited-Keeper",))
        ok = mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(avatar_ui, "task_exists", return_value=False), mock.patch.object(
            avatar_ui, "run_hidden", return_value=ok
        ):
            result = self.api.toggle_autostart(False)

        self.assertFalse(result["ok"])
        self.assertIn("OpencodeUnlimited-Keeper (Run key)", result["message"])

    def test_stopping_one_worker_also_clears_its_run_value(self) -> None:
        reg = self._reg(
            {"OpencodeUnlimited-Keeper": "x", "OpencodeUnlimited-Guard": "y"}
        )

        with mock.patch.object(avatar_ui, "task_exists", return_value=True), mock.patch.object(
            avatar_ui, "run_hidden"
        ) as run, mock.patch.object(
            avatar_ui, "_stop_worker_processes", return_value=(1, "")
        ), mock.patch.object(
            avatar_ui, "task_enabled", return_value=False
        ):
            self.api.toggle_worker("guard", False)

        self.assertEqual(reg.values, {"OpencodeUnlimited-Keeper": "x"})
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn(
            ["schtasks", "/Change", "/TN", avatar_ui.TASK_GUARD, "/DISABLE"], commands
        )

    def test_a_task_that_stays_enabled_is_not_reported_as_stopped(self) -> None:
        self._reg({})

        with mock.patch.object(avatar_ui, "task_exists", return_value=True), mock.patch.object(
            avatar_ui, "run_hidden"
        ), mock.patch.object(
            avatar_ui, "_stop_worker_processes", return_value=(1, "")
        ), mock.patch.object(
            avatar_ui, "task_enabled", return_value=True
        ):
            result = self.api.toggle_worker("guard", False)

        self.assertFalse(result["ok"])
        self.assertIn("still enabled", result["message"])

    def test_turning_autostart_on_starts_from_the_tasks_only(self) -> None:
        reg = self._reg({"OpencodeUnlimited-Keeper": "x"})
        ok = mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(avatar_ui, "task_exists", return_value=False), mock.patch.object(
            avatar_ui, "run_hidden", return_value=ok
        ), mock.patch.object(avatar_ui, "_deploy_scripts_and_shims"), mock.patch.object(
            avatar_ui, "_find_pythonw", return_value=None
        ), mock.patch.object(
            avatar_ui, "SCRIPTS_DIR", Path(tempfile.gettempdir())
        ):
            result = self.api.toggle_autostart(True)

        self.assertTrue(result["ok"])
        self.assertEqual(reg.values, {})
        self.assertIn("Keeper", result["message"])

    def test_turning_autostart_off_clears_all_three_workers(self) -> None:
        reg = self._reg(
            {
                avatar_ui.TASK_KEEPER: "x",
                avatar_ui.TASK_GUARD: "y",
                avatar_ui.TASK_WATCHDOG: "z",
                "Other": "keep",
            }
        )
        present = {
            avatar_ui.TASK_KEEPER,
            avatar_ui.TASK_GUARD,
            avatar_ui.TASK_WATCHDOG,
        }
        deleted: list[str] = []

        def fake_run(command, timeout=0.0):
            if "/Delete" in command:
                name = command[command.index("/TN") + 1]
                deleted.append(name)
                present.discard(name)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(
            avatar_ui, "task_exists", side_effect=lambda name: name in present
        ), mock.patch.object(avatar_ui, "run_hidden", side_effect=fake_run):
            result = self.api.toggle_autostart(False)

        self.assertTrue(result["ok"], result)
        self.assertEqual(
            set(deleted),
            {
                avatar_ui.TASK_KEEPER,
                avatar_ui.TASK_GUARD,
                avatar_ui.TASK_WATCHDOG,
            },
        )
        self.assertEqual(reg.values, {"Other": "keep"})

    def test_run_key_fallback_is_written_only_for_the_task_that_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scripts_dir = Path(tmp) / "scripts"
            scripts_dir.mkdir(parents=True)
            for name in ("warp_keeper.py", "zen_guard.py", "ouc_watchdog.py"):
                (scripts_dir / name).write_text("", encoding="utf-8")
            written = mock.Mock(return_value=1)

            def fake_run(command, timeout=0.0):
                ps = command[command.index("-Command") + 1]
                rc = 1 if f"'{avatar_ui.TASK_GUARD}'" in ps else 0
                return mock.Mock(returncode=rc, stdout="", stderr="")

            self.api._write_run_entries = written
            with mock.patch.object(
                avatar_ui, "SCRIPTS_DIR", scripts_dir
            ), mock.patch.object(
                avatar_ui, "_find_pythonw", return_value=r"C:\Python\pythonw.exe"
            ), mock.patch.object(
                avatar_ui, "_deploy_scripts_and_shims"
            ), mock.patch.object(
                avatar_ui.AvatarControlApi, "_clear_run_entries", return_value=[]
            ), mock.patch.object(
                avatar_ui, "run_hidden", side_effect=fake_run
            ):
                result = self.api.toggle_autostart(True)

        self.assertTrue(result["ok"], result)
        written.assert_called_once()
        entries = written.call_args.args[0]
        self.assertEqual([name for name, _command in entries], [avatar_ui.TASK_GUARD])
        self.assertIn("Guard", result["message"])
        self.assertIn("Run key", result["message"])

    def test_ensure_lane_running_does_nothing_while_stop_flag_exists(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        with tempfile.TemporaryDirectory() as tmp:
            flag = Path(tmp) / "workers_off.flag"
            flag.write_text("1700000000", encoding="ascii")
            with mock.patch.object(
                avatar_ui, "WORKERS_OFF_FILE", flag
            ), mock.patch.object(
                avatar_ui, "is_mutex_held"
            ) as held, mock.patch.object(
                avatar_ui.AvatarControlApi, "toggle_autostart"
            ) as autostart, mock.patch.object(
                avatar_ui.AvatarControlApi, "toggle_worker"
            ) as worker:
                api._ensure_lane_running()
        held.assert_not_called()
        autostart.assert_not_called()
        worker.assert_not_called()


class ChildEnvironmentIsolationTests(unittest.TestCase):
    """Onefile runtime state must never leak into long-lived child processes."""

    def _polluted_env(self) -> tuple[dict[str, str], str, str]:
        temp = os.path.abspath(tempfile.gettempdir())
        mei = os.path.join(temp, "_MEI00004f942")
        kept = os.path.join(os.path.dirname(temp), "Tools", "bin")
        env = {
            "PATH": os.pathsep.join(
                [
                    os.path.join(mei, "pywin32_system32"),
                    kept,
                    os.path.join(mei, "webview", "lib"),
                ]
            ),
            "_PYI_ARCHIVE_FILE": r"D:\Project\Switchback.exe",
            "_PYI_APPLICATION_HOME_DIR": mei,
            "_PYI_PARENT_PROCESS_LEVEL": "1",
            "_MEIPASS2": mei,
            "PYINSTALLER_RESET_ENVIRONMENT": "1",
            "KEEP_ME": "yes",
        }
        return env, mei, kept

    def test_clean_child_env_strips_pyinstaller_state_and_mei_paths(self) -> None:
        polluted, mei, kept = self._polluted_env()
        with mock.patch.dict(os.environ, polluted, clear=True):
            env = ouc_common.clean_child_env({"HTTPS_PROXY": "http://127.0.0.1:41987"})
            reset = ouc_common.clean_child_env(reset_pyinstaller=True)

        self.assertEqual(env["PATH"], kept)
        self.assertEqual(env["KEEP_ME"], "yes")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:41987")
        for key in (
            "_PYI_ARCHIVE_FILE",
            "_PYI_APPLICATION_HOME_DIR",
            "_PYI_PARENT_PROCESS_LEVEL",
            "_MEIPASS2",
            "PYINSTALLER_RESET_ENVIRONMENT",
        ):
            self.assertNotIn(key, env)
        self.assertNotIn(mei.lower(), env["PATH"].lower())
        self.assertEqual(reset["PYINSTALLER_RESET_ENVIRONMENT"], "1")
        self.assertNotIn("_PYI_ARCHIVE_FILE", reset)

    def test_run_hidden_passes_the_clean_environment(self) -> None:
        polluted, mei, kept = self._polluted_env()
        completed = mock.Mock()
        with mock.patch.dict(os.environ, polluted, clear=True), mock.patch.object(
            ouc_common.subprocess, "run", return_value=completed
        ) as run:
            ouc_common.run_hidden(["warp-cli", "status"], timeout=3.0)

        env = run.call_args.kwargs["env"]
        self.assertEqual(env["PATH"], kept)
        self.assertNotIn("_PYI_ARCHIVE_FILE", env)
        self.assertNotIn("_PYI_APPLICATION_HOME_DIR", env)
        self.assertNotIn(mei.lower(), env["PATH"].lower())

    def test_launch_desktop_uses_clean_environment(self) -> None:
        polluted, mei, kept = self._polluted_env()
        api = object.__new__(avatar_ui.AvatarControlApi)
        with mock.patch.dict(os.environ, polluted, clear=True), mock.patch.object(
            avatar_ui, "find_opencode_desktop", return_value=r"C:\OpenCode\opencode-desktop.exe"
        ), mock.patch.object(
            avatar_ui, "clear_opencode_free_limit", return_value=0
        ), mock.patch.object(
            avatar_ui, "service_proxy_wired", return_value=True
        ), mock.patch.object(
            avatar_ui.AvatarControlApi, "_ensure_proxy_ready", return_value=True
        ), mock.patch.object(
            avatar_ui.subprocess, "Popen"
        ) as popen:
            result = api.launch_desktop()

        self.assertTrue(result["ok"])
        popen.assert_called_once()
        env = popen.call_args.kwargs["env"]
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:41987")
        self.assertEqual(env["PATH"], kept)
        self.assertNotIn("_PYI_ARCHIVE_FILE", env)
        self.assertNotIn("_PYI_APPLICATION_HOME_DIR", env)
        self.assertNotIn(mei.lower(), env["PATH"].lower())

    def test_launch_cli_uses_clean_environment(self) -> None:
        polluted, _mei, kept = self._polluted_env()
        api = object.__new__(avatar_ui.AvatarControlApi)
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp)
            (bin_dir / "opencode.cmd").write_text("@echo off\r\n", encoding="ascii")
            with mock.patch.dict(os.environ, polluted, clear=True), mock.patch.object(
                avatar_ui, "_deploy_scripts_and_shims"
            ), mock.patch.object(
                avatar_ui, "BIN_DIR", bin_dir
            ), mock.patch.object(
                avatar_ui.shutil, "which", return_value=None
            ), mock.patch.object(
                avatar_ui.subprocess, "Popen"
            ) as popen:
                result = api.launch_cli()

        self.assertTrue(result["ok"])
        popen.assert_called_once()
        env = popen.call_args.kwargs["env"]
        self.assertEqual(env["PATH"], kept)
        self.assertNotIn("_PYI_ARCHIVE_FILE", env)

    def test_bundled_worker_fallback_resets_pyinstaller_environment(self) -> None:
        polluted, _mei, kept = self._polluted_env()
        api = object.__new__(avatar_ui.AvatarControlApi)
        with tempfile.TemporaryDirectory() as tmp:
            off_file = Path(tmp) / "workers.off"
            with mock.patch.dict(os.environ, polluted, clear=True), mock.patch.object(
                avatar_ui, "_deploy_scripts_and_shims"
            ), mock.patch.object(
                avatar_ui.AvatarControlApi, "_clear_run_entries", return_value=[]
            ), mock.patch.object(
                avatar_ui, "task_exists", return_value=False
            ), mock.patch.object(
                avatar_ui, "_find_pythonw", return_value=None
            ), mock.patch.object(
                avatar_ui.sys, "frozen", True, create=True
            ), mock.patch.object(
                avatar_ui, "WORKERS_OFF_FILE", off_file
            ), mock.patch.object(
                avatar_ui.time, "sleep"
            ), mock.patch.object(
                avatar_ui, "assign_process_to_job", return_value=True
            ), mock.patch.object(
                avatar_ui.subprocess, "Popen"
            ) as popen:
                result = api.toggle_worker("keeper", True)

        self.assertTrue(result["ok"])
        popen.assert_called_once()
        env = popen.call_args.kwargs["env"]
        self.assertEqual(env["PATH"], kept)
        self.assertEqual(env["PYINSTALLER_RESET_ENVIRONMENT"], "1")
        self.assertNotIn("_PYI_ARCHIVE_FILE", env)
        self.assertNotIn("_PYI_APPLICATION_HOME_DIR", env)

    def test_frozen_shims_reset_the_pyinstaller_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            scripts_dir = Path(tmp) / "scripts"
            bin_dir.mkdir()
            scripts_dir.mkdir()
            with mock.patch.object(avatar_ui, "BIN_DIR", bin_dir), mock.patch.object(
                avatar_ui, "SCRIPTS_DIR", scripts_dir
            ), mock.patch.object(avatar_ui, "ensure_dirs"), mock.patch.object(
                avatar_ui.sys, "frozen", True, create=True
            ), mock.patch.object(avatar_ui.shutil, "which", return_value=None):
                avatar_ui._deploy_scripts_and_shims()

            text = (bin_dir / "opencode.cmd").read_text(encoding="ascii")
            self.assertIn('set "PYINSTALLER_RESET_ENVIRONMENT=1"', text)

    def test_clear_pyinstaller_dll_directory_is_noop_for_dev_runs(self) -> None:
        with mock.patch.object(ouc_common.sys, "frozen", False, create=True), mock.patch.object(
            ouc_common.ctypes, "WinDLL"
        ) as win_dll, mock.patch.object(ouc_common.os, "add_dll_directory") as add_dir:
            self.assertFalse(ouc_common.clear_pyinstaller_dll_directory())

        win_dll.assert_not_called()
        add_dir.assert_not_called()

    def test_clear_pyinstaller_dll_directory_detaches_meipass(self) -> None:
        set_dll_directory = mock.Mock(return_value=1)
        kernel32 = mock.Mock(SetDllDirectoryW=set_dll_directory)
        handle = object()
        prior = ouc_common._MEI_DLL_DIRECTORY_HANDLE
        ouc_common._MEI_DLL_DIRECTORY_HANDLE = None
        try:
            with mock.patch.object(
                ouc_common.sys, "platform", "win32"
            ), mock.patch.object(
                ouc_common.sys, "frozen", True, create=True
            ), mock.patch.object(
                ouc_common.sys, "_MEIPASS", r"C:\Temp\_MEI00004f942", create=True
            ), mock.patch.object(
                ouc_common.ctypes, "WinDLL", return_value=kernel32
            ) as win_dll, mock.patch.object(
                ouc_common.os, "add_dll_directory", return_value=handle
            ) as add_dir:
                self.assertTrue(ouc_common.clear_pyinstaller_dll_directory())
                self.assertTrue(ouc_common.clear_pyinstaller_dll_directory())

            win_dll.assert_called_with("kernel32", use_last_error=True)
            set_dll_directory.assert_called_with(None)
            add_dir.assert_called_once_with(r"C:\Temp\_MEI00004f942")
            self.assertIs(ouc_common._MEI_DLL_DIRECTORY_HANDLE, handle)
        finally:
            ouc_common._MEI_DLL_DIRECTORY_HANDLE = prior

    def test_main_clears_inherited_dll_directory_before_any_child_spawn(self) -> None:
        events: list[str] = []
        with mock.patch.object(
            avatar_ui,
            "clear_pyinstaller_dll_directory",
            side_effect=lambda: events.append("clear") or True,
        ), mock.patch.object(
            avatar_ui,
            "_run_cli_mode",
            side_effect=lambda argv: events.append("cli") or 0,
        ):
            rc = avatar_ui.main()

        self.assertEqual(rc, 0)
        self.assertEqual(events, ["clear", "cli"])


class ProxyCredentialRedactionTests(unittest.TestCase):
    def test_url_credentials_are_masked_but_host_stays_readable(self) -> None:
        text = ouc_common.redact_proxy_credentials(
            "dial socks5://alice:s3cr3t@proxy.example.com:1080 failed"
        )
        self.assertNotIn("s3cr3t", text)
        self.assertIn("proxy.example.com:1080", text)
        self.assertEqual(
            text, "dial socks5://alice:***@proxy.example.com:1080 failed"
        )

    def test_bare_pool_entry_credentials_are_masked(self) -> None:
        text = ouc_common.redact_proxy_credentials(
            "user:secret@10.0.0.1:1080 refused"
        )
        self.assertEqual(text, "user:***@10.0.0.1:1080 refused")

    def test_json_embedded_credentials_are_masked(self) -> None:
        text = ouc_common.redact_proxy_credentials(
            '{"custom_proxy": "user:pass@host:1080", "x": 1}'
        )
        self.assertNotIn("user:pass", text)
        self.assertIn('"custom_proxy": "user:***@host:1080"', text)

    def test_email_addresses_are_not_mistaken_for_proxy_credentials(self) -> None:
        text = "contact admin@example.com for help"
        self.assertEqual(ouc_common.redact_proxy_credentials(text), text)

    def test_redaction_is_idempotent(self) -> None:
        once = ouc_common.redact_proxy_credentials(
            "socks5://alice:secret@proxy.example.com:1080"
        )
        self.assertEqual(ouc_common.redact_proxy_credentials(once), once)

    def test_non_string_input_is_safe(self) -> None:
        self.assertEqual(ouc_common.redact_proxy_credentials(None), "")


class DiagnosticsRedactionTests(unittest.TestCase):
    def test_diagnostics_never_expose_inline_proxy_credentials(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            keeper_log = base / "keeper.log"
            guard_log = base / "guard.log"
            keeper_log.write_text(
                "dial socks5://alice:keeperSecret@proxy.example.com:1080 failed\n",
                encoding="utf-8",
            )
            guard_log.write_text(
                "custom_proxy=user:guardSecret@10.0.0.1:1080 refused\n",
                encoding="utf-8",
            )
            egress = {
                "mode": "custom",
                "warp_scope": "tun",
                "custom_proxy": "bob:egressSecret@198.51.100.7:8080",
                "custom_type": "socks5",
            }
            with mock.patch.object(avatar_ui, "KEEPER_LOG_FILE", keeper_log), mock.patch.object(
                avatar_ui, "GUARD_LOG_FILE", guard_log
            ), mock.patch(
                "proxy_chain.get_egress_config", return_value=egress
            ), mock.patch(
                "zen_relay.get_relay_budget",
                return_value={"notes": ["user:budgetSecret@203.0.113.9:9000"]},
            ), mock.patch.object(
                avatar_ui, "_port_open", return_value=False
            ), mock.patch.object(
                avatar_ui, "find_opencode_desktop", return_value=None
            ), mock.patch.object(
                avatar_ui, "find_opencode_cli", return_value=None
            ), mock.patch.object(
                avatar_ui, "_edge_health_summary", return_value={}
            ):
                result = api.get_diagnostics()

        self.assertTrue(result["ok"])
        text = result["text"]
        for secret in (
            "keeperSecret",
            "guardSecret",
            "egressSecret",
            "budgetSecret",
        ):
            self.assertNotIn(secret, text)
        self.assertIn("alice:***@proxy.example.com:1080", text)
        self.assertIn("user:***@10.0.0.1:1080", text)
        self.assertIn("proxy.example.com:1080", text)
        self.assertIn("198.51.100.7:8080", text)
        snapshot = json.loads(text)
        self.assertEqual(snapshot["egress_mode"], "custom")
        self.assertIn("***@198.51.100.7:8080", snapshot["egress"]["custom_proxy"])


class ServiceJsonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.cfg_file = self.home / ".config" / "opencode" / "service.json"
        self.cfg_file.parent.mkdir(parents=True)
        self.api = object.__new__(avatar_ui.AvatarControlApi)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _call(self, enable: bool, unwire=(True, "opencode provider restored"), cli=None):
        with mock.patch.object(
            avatar_ui.Path, "home", return_value=self.home
        ), mock.patch.object(
            avatar_ui, "find_opencode_cli", return_value=cli
        ), mock.patch.object(
            avatar_ui, "_unwire_client_provider", return_value=unwire
        ) as unwire_mock, mock.patch.object(
            avatar_ui, "_port_open", return_value=True
        ):
            result = self.api.toggle_desktop_service_proxy(enable)
        return result, unwire_mock

    def test_corrupt_service_json_is_left_untouched(self) -> None:
        original = b"{ this is not json"
        self.cfg_file.write_bytes(original)

        result, unwire_mock = self._call(False)

        self.assertFalse(result["ok"])
        self.assertIn("not valid JSON", result["message"])
        self.assertEqual(self.cfg_file.read_bytes(), original)
        unwire_mock.assert_not_called()
        self.assertEqual(list(self.cfg_file.parent.iterdir()), [self.cfg_file])

    def test_non_object_service_json_is_left_untouched(self) -> None:
        original = b'["not", "an", "object"]'
        self.cfg_file.write_bytes(original)

        result, _ = self._call(True)

        self.assertFalse(result["ok"])
        self.assertIn("not a JSON object", result["message"])
        self.assertEqual(self.cfg_file.read_bytes(), original)
        self.assertEqual(list(self.cfg_file.parent.iterdir()), [self.cfg_file])

    def test_enabling_merges_env_atomically_and_preserves_other_keys(self) -> None:
        self.cfg_file.write_text(
            json.dumps(
                {
                    "password": "keep-me",
                    "theme": "dark",
                    "env": {"PATH": "C:\\Tools", "FOO": "bar"},
                }
            ),
            encoding="utf-8",
        )

        result, _ = self._call(True)

        self.assertTrue(result["ok"])
        cfg = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(cfg["password"], "keep-me")
        self.assertEqual(cfg["theme"], "dark")
        self.assertEqual(cfg["env"]["PATH"], "C:\\Tools")
        self.assertEqual(cfg["env"]["FOO"], "bar")
        self.assertEqual(cfg["env"]["HTTPS_PROXY"], "http://127.0.0.1:41987")
        self.assertEqual(cfg["env"]["http_proxy"], "http://127.0.0.1:41987")
        self.assertEqual(cfg["env"]["NO_PROXY"], "127.0.0.1,localhost,::1")
        self.assertEqual(list(self.cfg_file.parent.iterdir()), [self.cfg_file])

    def test_disabling_removes_only_proxy_env_and_unwires_provider(self) -> None:
        self.cfg_file.write_text(
            json.dumps(
                {
                    "password": "keep-me",
                    "env": {
                        "HTTPS_PROXY": "http://127.0.0.1:41987",
                        "HTTP_PROXY": "http://127.0.0.1:41987",
                        "https_proxy": "http://127.0.0.1:41987",
                        "http_proxy": "http://127.0.0.1:41987",
                        "NO_PROXY": "127.0.0.1,localhost,::1",
                        "no_proxy": "127.0.0.1,localhost,::1",
                        "FOO": "bar",
                    },
                }
            ),
            encoding="utf-8",
        )

        result, unwire_mock = self._call(False)

        self.assertTrue(result["ok"])
        cfg = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(cfg["password"], "keep-me")
        self.assertEqual(cfg["env"], {"FOO": "bar"})
        unwire_mock.assert_called_once_with(force=True)
        self.assertEqual(list(self.cfg_file.parent.iterdir()), [self.cfg_file])

    def test_empty_env_is_dropped_on_disable(self) -> None:
        self.cfg_file.write_text(
            json.dumps({"password": "keep", "env": {"HTTPS_PROXY": "http://127.0.0.1:41987"}}),
            encoding="utf-8",
        )

        result, _ = self._call(False)

        self.assertTrue(result["ok"])
        cfg = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(cfg, {"password": "keep"})

    def test_non_dict_env_is_preserved_on_disable(self) -> None:
        self.cfg_file.write_text(
            json.dumps({"password": "keep", "env": ["custom"]}), encoding="utf-8"
        )

        result, _ = self._call(False)

        self.assertTrue(result["ok"])
        cfg = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(cfg, {"password": "keep", "env": ["custom"]})

    def test_unwire_failure_is_reported_not_hidden(self) -> None:
        self.cfg_file.write_text(
            json.dumps({"env": {"HTTPS_PROXY": "http://127.0.0.1:41987"}}),
            encoding="utf-8",
        )

        result, _ = self._call(
            False, unwire=(False, "client config is not valid JSON: boom")
        )

        self.assertFalse(result["ok"])
        self.assertIn("model provider", result["message"])
        self.assertIn("not valid JSON", result["message"])

    def test_unwire_client_provider_reports_errors(self) -> None:
        with mock.patch.object(avatar_ui, "_port_open", return_value=False), mock.patch.object(
            zen_relay, "unwire_client", return_value="client config could not be read: denied"
        ):
            ok, detail = avatar_ui._unwire_client_provider(force=True)
        self.assertFalse(ok)
        self.assertIn("could not be read", detail)

        with mock.patch.object(avatar_ui, "_port_open", return_value=False), mock.patch.object(
            zen_relay, "unwire_client", return_value="opencode provider restored"
        ):
            ok, detail = avatar_ui._unwire_client_provider(force=True)
        self.assertTrue(ok)
        self.assertEqual(detail, "opencode provider restored")

    def test_unwire_client_provider_is_skipped_while_relay_listens_unless_forced(self) -> None:
        with mock.patch.object(avatar_ui, "_port_open", return_value=True), mock.patch.object(
            zen_relay, "unwire_client", return_value="opencode provider restored"
        ) as unwire:
            ok, _ = avatar_ui._unwire_client_provider(force=False)
            self.assertTrue(ok)
            unwire.assert_not_called()
            ok, _ = avatar_ui._unwire_client_provider(force=True)
            self.assertTrue(ok)
            unwire.assert_called_once()

    def test_stopping_keeper_writes_stop_flag_and_reports_proxy_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            off_file = Path(tmp) / "workers_off.flag"
            with mock.patch.object(avatar_ui, "WORKERS_OFF_FILE", off_file), mock.patch.object(
                avatar_ui, "task_exists", return_value=False
            ), mock.patch.object(
                avatar_ui.AvatarControlApi, "_clear_run_entries", return_value=[]
            ), mock.patch.object(
                avatar_ui, "_stop_worker_processes", return_value=(0, "")
            ), mock.patch.object(
                avatar_ui.AvatarControlApi,
                "toggle_desktop_service_proxy",
                return_value={"ok": False, "message": "provider restore failed"},
            ):
                result = self.api.toggle_worker("keeper", False)

            self.assertFalse(result["ok"])
            self.assertIn("provider restore failed", result["message"])
            self.assertTrue(off_file.is_file())
            self.assertTrue(off_file.read_text(encoding="ascii").strip().isdigit())


class UninstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.off_file = base / "lane" / "workers_off.flag"
        self.dest_dir = base / "installed"
        (self.dest_dir / "bin").mkdir(parents=True)
        (self.dest_dir / "bin" / "opencode.cmd").write_text("x", encoding="ascii")
        self.api = object.__new__(avatar_ui.AvatarControlApi)
        self.api._action_lock = threading.Lock()
        self.api._egress_lock = threading.Lock()
        self.api._egress_v6 = "2606:4700:1::"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_uninstall_stops_watchdog_unwires_provider_and_removes_state(self) -> None:
        events: list[str] = []

        def autostart(enable):
            events.append(f"autostart:{enable}:{self.off_file.is_file()}")
            return {"ok": True, "message": ""}

        def stop(name):
            events.append(f"stop:{name}:{self.off_file.is_file()}")
            return (0, "")

        def worker(name, enable):
            events.append(f"worker:{name}:{enable}")
            return {"ok": True, "message": ""}

        def service(enable):
            events.append(f"service:{enable}")
            return {"ok": True, "message": ""}

        def unwire(force=False):
            events.append(f"unwire:{force}")
            return True, "opencode provider restored"

        with mock.patch.object(avatar_ui, "WORKERS_OFF_FILE", self.off_file), mock.patch.object(
            avatar_ui, "DEST_DIR", self.dest_dir
        ), mock.patch.object(
            avatar_ui, "is_killswitch_installed", return_value=False
        ), mock.patch.object(
            avatar_ui, "find_warp_cli", return_value=None
        ), mock.patch.object(
            avatar_ui, "_update_user_path", return_value=True
        ), mock.patch.object(
            avatar_ui, "_unwire_client_provider", side_effect=unwire
        ), mock.patch.object(
            avatar_ui, "_stop_worker_processes", side_effect=stop
        ), mock.patch.object(
            avatar_ui.AvatarControlApi, "toggle_autostart", side_effect=autostart
        ), mock.patch.object(
            avatar_ui.AvatarControlApi, "toggle_worker", side_effect=worker
        ), mock.patch.object(
            avatar_ui.AvatarControlApi, "toggle_desktop_service_proxy", side_effect=service
        ):
            result = self.api.uninstall_all()

        self.assertTrue(result["ok"], result)
        self.assertTrue(self.off_file.is_file())
        self.assertFalse(self.dest_dir.exists())
        self.assertEqual(self.api._egress_v6, "")
        self.assertEqual(events[0], "autostart:False:True")
        self.assertIn("stop:watchdog:True", events)
        self.assertIn("worker:guard:False", events)
        self.assertIn("worker:keeper:False", events)
        self.assertIn("service:False", events)
        self.assertIn("unwire:True", events)

    def test_uninstall_failures_are_surfaced_and_other_steps_still_run(self) -> None:
        calls: list[str] = []

        def worker(name, enable):
            calls.append(f"worker:{name}")
            if name == "guard":
                return {"ok": False, "message": "guard is stuck"}
            return {"ok": True, "message": ""}

        with mock.patch.object(avatar_ui, "WORKERS_OFF_FILE", self.off_file), mock.patch.object(
            avatar_ui, "DEST_DIR", self.dest_dir
        ), mock.patch.object(
            avatar_ui, "is_killswitch_installed", return_value=False
        ), mock.patch.object(
            avatar_ui, "find_warp_cli", return_value=None
        ), mock.patch.object(
            avatar_ui, "_update_user_path", return_value=True
        ), mock.patch.object(
            avatar_ui, "_unwire_client_provider", return_value=(False, "bad client config")
        ), mock.patch.object(
            avatar_ui, "_stop_worker_processes", return_value=(0, "")
        ), mock.patch.object(
            avatar_ui.AvatarControlApi,
            "toggle_autostart",
            return_value={"ok": True, "message": ""},
        ), mock.patch.object(
            avatar_ui.AvatarControlApi, "toggle_worker", side_effect=worker
        ), mock.patch.object(
            avatar_ui.AvatarControlApi,
            "toggle_desktop_service_proxy",
            return_value={"ok": True, "message": ""},
        ):
            result = self.api.uninstall_all()

        self.assertFalse(result["ok"])
        self.assertIn("guard stop", result["message"])
        self.assertIn("guard is stuck", result["message"])
        self.assertIn("model provider restore", result["message"])
        self.assertIn("bad client config", result["message"])
        self.assertIn("worker:keeper", calls)
        self.assertFalse(self.dest_dir.exists())

    def test_stop_worker_processes_targets_watchdog_script_and_flag(self) -> None:
        class _Proc:
            def __init__(self, pid: int, cmdline: list[str], name: str = "pythonw.exe"):
                self.pid = pid
                self.info = {"pid": pid, "name": name, "cmdline": cmdline}
                self.killed = False
                self.waited = False

            def kill(self) -> None:
                self.killed = True

            def wait(self, timeout: float = 0.0) -> None:
                self.waited = True

        watchdog_script = _Proc(
            101, ["pythonw.exe", r"C:\Users\x\AppData\Local\opencode-unlimited\scripts\ouc_watchdog.py"]
        )
        watchdog_flag = _Proc(102, ["python.exe", "--worker", "watchdog"])
        keeper_proc = _Proc(103, ["python.exe", "--worker", "keeper"])
        fake_psutil = mock.Mock()
        fake_psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
        fake_psutil.AccessDenied = type("AccessDenied", (Exception,), {})
        fake_psutil.process_iter.return_value = [
            watchdog_script,
            watchdog_flag,
            keeper_proc,
        ]

        with mock.patch.object(avatar_ui, "psutil", fake_psutil):
            killed, error = avatar_ui._stop_worker_processes("watchdog")

        self.assertEqual(killed, 2)
        self.assertEqual(error, "")
        self.assertTrue(watchdog_script.killed and watchdog_script.waited)
        self.assertTrue(watchdog_flag.killed and watchdog_flag.waited)
        self.assertFalse(keeper_proc.killed)


class CmdAndPowerShellEscapingTests(unittest.TestCase):
    def test_cmd_quote_path_escapes_percent_expansion(self) -> None:
        self.assertEqual(
            avatar_ui._cmd_quote_path(r"C:\100%\My Tools\python.exe"),
            '"C:\\100%%\\My Tools\\python.exe"',
        )

    def test_cmd_wrapper_leaves_no_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "opencode.cmd"
            content = (
                '@echo off\r\n"C:\\100%%\\python.exe" '
                '"C:\\ouc\\zen_lane.py" --ouc-desktop %*\r\n'
            )
            avatar_ui._write_cmd_wrapper(target, content)
            self.assertEqual(target.read_bytes(), content.encode("ascii"))
            self.assertEqual(list(Path(tmp).iterdir()), [target])

    def test_ps_quote_doubles_single_quotes(self) -> None:
        self.assertEqual(
            avatar_ui.AvatarControlApi._ps_quote("C:\\o'brien\\$x\\a.exe"),
            "'C:\\o''brien\\$x\\a.exe'",
        )

    def test_autostart_power_shell_commands_escape_user_paths_and_register_watchdog(
        self,
    ) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        with tempfile.TemporaryDirectory() as tmp:
            scripts_dir = Path(tmp) / "o'brien" / "scripts"
            scripts_dir.mkdir(parents=True)
            for name in ("warp_keeper.py", "zen_guard.py", "ouc_watchdog.py"):
                (scripts_dir / name).write_text("", encoding="utf-8")
            ok = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(
                avatar_ui, "SCRIPTS_DIR", scripts_dir
            ), mock.patch.object(
                avatar_ui, "_find_pythonw", return_value=r"C:\Py'thon\pythonw.exe"
            ), mock.patch.object(
                avatar_ui, "_deploy_scripts_and_shims"
            ), mock.patch.object(
                avatar_ui.AvatarControlApi, "_clear_run_entries", return_value=[]
            ), mock.patch.object(
                avatar_ui, "run_hidden", return_value=ok
            ) as run:
                result = api.toggle_autostart(True)

        self.assertTrue(result["ok"])
        self.assertEqual(run.call_count, 3)
        for call in run.call_args_list:
            command = call.args[0]
            ps = command[command.index("-Command") + 1]
            self.assertNotIn("o'brien", ps)
            self.assertIn("o''brien", ps)
            self.assertNotIn("Py'thon", ps)
            self.assertIn("Py''thon", ps)
        self.assertIn("Watchdog", result["message"])
        self.assertIn("Keeper", result["message"])
        self.assertIn("Guard", result["message"])


class WindowsInstallerScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.install = (ROOT / "install.ps1").read_text(encoding="utf-8")
        self.uninstall = (ROOT / "uninstall.ps1").read_text(encoding="utf-8")

    def test_installer_does_not_execute_remote_code(self) -> None:
        self.assertNotIn("Invoke-Expression", self.install)
        self.assertNotIn("Invoke-RestMethod", self.install)
        self.assertIn("install OpenCode from https://opencode.ai first", self.install)

    def test_installer_writes_shims_and_json_atomically_with_utf8_fallback(self) -> None:
        self.assertIn("function Write-FileTextAtomic", self.install)
        self.assertIn("function Copy-FileAtomic", self.install)
        self.assertIn("function Write-CmdShim", self.install)
        self.assertIn("function Quote-CmdPath", self.install)
        self.assertIn("chcp 65001 >nul", self.install)
        self.assertIn("Write-FileTextAtomic -Path $ServiceCfg", self.install)
        self.assertIn("ConvertFrom-Json -ErrorAction Stop", self.install)
        self.assertIn("service.json is not valid JSON; left unchanged", self.install)
        self.assertNotIn("Set-Content -Path (Join-Path $BinDest", self.install)

    def test_installer_handles_all_three_tasks_and_stop_flag(self) -> None:
        self.assertIn("$TaskWatchdog", self.install)
        self.assertIn("$tk3", self.install)
        self.assertIn("workers_off.flag", self.install)
        self.assertNotIn("if ($tk1 -and $tk2)", self.install)
        self.assertIn("Run key fallback kept", self.install)
        self.assertIn("ouc_watchdog.py", self.install)

    def test_uninstaller_unwires_provider_and_verifies_removal(self) -> None:
        self.assertIn("zen_relay.py", self.uninstall)
        self.assertIn("--unwire", self.uninstall)
        self.assertIn("workers_off.flag", self.uninstall)
        self.assertIn("ouc_watchdog.py", self.uninstall)
        self.assertIn("--worker watchdog", self.uninstall)
        self.assertIn("function Write-FileTextAtomic", self.uninstall)
        self.assertIn("ServiceCfg", self.uninstall)
        self.assertIn("service.json is not a JSON object", self.uninstall)
        self.assertIn("OUC_LEAKGUARD_CLI firewall rule could not be removed", self.uninstall)
        self.assertIn("uninstall incomplete", self.uninstall)
        self.assertIn("exit 1", self.uninstall)
        self.assertIn("exit 0", self.uninstall)
        self.assertIn("scheduled task $tn is still registered", self.uninstall)
        self.assertIn("background worker process(es) still running", self.uninstall)


class _IdCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        for key, value in attrs:
            if key == "id" and value:
                self.ids.append(value)


class DashboardHtmlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html = (ROOT / "src" / "ui" / "index.html").read_text(encoding="utf-8")

    def test_element_ids_are_unique(self) -> None:
        parser = _IdCollector()
        parser.feed(self.html)
        duplicates = sorted(
            {name for name in parser.ids if parser.ids.count(name) > 1}
        )
        self.assertEqual(duplicates, [])
        self.assertIn("btnCopyDiag", parser.ids)
        self.assertIn("btnCopyDiagMenu", parser.ids)

    def test_both_diagnostics_buttons_share_the_snapshot_handler_with_clipboard_fallback(
        self,
    ) -> None:
        self.assertIn("async function copyDiagnostics()", self.html)
        self.assertIn("window.pywebview.api.get_diagnostics()", self.html)
        self.assertIn("async function copyWithFallback(text, okMessage)", self.html)
        self.assertIn('$("btnCopyDiag").onclick = copyDiagHandler;', self.html)
        self.assertIn('$("btnCopyDiagMenu").onclick = copyDiagHandler;', self.html)
        self.assertNotIn("JSON.stringify(state, null, 2)", self.html)

    def test_ping_result_is_rendered_without_inner_html(self) -> None:
        self.assertNotIn("cleanPingResult.innerHTML", self.html)
        self.assertIn("box.textContent = \"\";", self.html)
        self.assertIn("document.createTextNode(line)", self.html)
        for match in re.finditer(r"\.innerHTML\s*=\s*([^;]+);", self.html):
            self.assertEqual(match.group(1).strip(), '""')

    def test_proxy_labels_use_the_redaction_helper(self) -> None:
        self.assertIn("function redactProxy(text)", self.html)
        self.assertIn("redactProxy(state.egress.custom_current_node", self.html)
        self.assertIn("state.egress.custom_proxy_display", self.html)
        self.assertIn(
            "redactProxy(eg.custom_proxy_display || eg.custom_proxy",
            self.html,
        )
        self.assertIn("redactProxy(eg.custom_current_node)", self.html)


class AutoRepairLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._saved_log = avatar_ui.AUTO_REPAIR_LOG
        avatar_ui.AUTO_REPAIR_LOG = Path(self.tmp.name) / "auto_repair.log"
        self.addCleanup(setattr, avatar_ui, "AUTO_REPAIR_LOG", self._saved_log)

    def _api(self, state: dict) -> avatar_ui.AvatarControlApi:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._repair_lock = threading.Lock()
        api._repair_last = {}
        api._repair_actions = []
        api._repair_status = ""
        api._repair_enabled = True
        api._action_lock = threading.Lock()
        api.get_state = lambda force_egress=False: state
        api._repair_performed = []
        api._run_repair_action = lambda action: (
            api._repair_performed.append(action) or {"ok": True, "message": "done"}
        )
        return api

    def _state(self) -> dict:
        return {
            "services": {
                "proxy_listening": True,
                "keeper_running": True,
                "keeper_heartbeat": 1.0,
            },
            "warp": {"connected": True, "rotating": False},
            "proxy": {"fallback_active": True, "errors_5m": 1},
            "probe": {"code": "ok"},
            "egress": {"mode": "warp"},
            "lane": {"desktop_service_wired": True, "path_wired": False},
        }

    def test_tick_does_not_run_while_an_action_holds_the_lock(self) -> None:
        api = self._api(self._state())
        api._action_lock.acquire()
        try:
            api._auto_repair_tick()
        finally:
            api._action_lock.release()
        self.assertEqual(api._repair_performed, [])

    def test_tick_holds_the_lock_during_the_repair_action(self) -> None:
        api = self._api(self._state())
        observed: list[tuple[str, bool]] = []

        def action(name: str) -> dict:
            observed.append((name, api._action_lock.locked()))
            return {"ok": True, "message": "done"}

        api._run_repair_action = action
        api._auto_repair_tick()

        self.assertEqual(observed, [("hop", True)])
        self.assertFalse(api._action_lock.locked())
        self.assertTrue(api._acquire_action_lock(blocking=False))
        api._release_action_lock()

    def test_action_lock_helper_is_reentrant_for_same_thread(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._action_lock = threading.Lock()

        self.assertTrue(api._acquire_action_lock(blocking=False))
        self.assertTrue(api._acquire_action_lock(blocking=False))
        self.assertTrue(api._action_lock.locked())
        api._release_action_lock()
        self.assertTrue(api._action_lock.locked())
        api._release_action_lock()
        self.assertFalse(api._action_lock.locked())

    def test_tick_restarts_a_keeper_with_no_heartbeat(self) -> None:
        state = self._state()
        state["services"]["keeper_heartbeat"] = None
        api = self._api(state)

        api._auto_repair_tick()

        self.assertEqual(api._repair_performed, ["restart_keeper"])
        self.assertFalse(api._action_lock.locked())

    def test_wedged_keeper_with_no_heartbeat_is_restarted(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api.toggle_worker = mock.Mock(return_value={"ok": True, "message": ""})
        with tempfile.TemporaryDirectory() as tmp:
            keeper_log = Path(tmp) / "keeper" / "keeper.log"
            guard_log = Path(tmp) / "guard" / "guard.log"
            with mock.patch.object(
                avatar_ui, "KEEPER_LOG_FILE", keeper_log
            ), mock.patch.object(
                avatar_ui, "GUARD_LOG_FILE", guard_log
            ), mock.patch.object(
                avatar_ui,
                "is_mutex_held",
                side_effect=lambda name: name == "OpencodeUnlimitedKeeper",
            ), mock.patch.object(
                avatar_ui, "_heartbeat_age", return_value=None
            ), mock.patch.object(
                avatar_ui, "_stop_worker_processes", return_value=(1, "")
            ) as stop, mock.patch.object(
                avatar_ui, "append_log"
            ) as log, mock.patch.object(
                avatar_ui.time, "sleep", return_value=None
            ):
                api._restart_if_wedged()

        stop.assert_called_once_with("keeper")
        api.toggle_worker.assert_called_once_with("keeper", True)
        self.assertIn("had no heartbeat", log.call_args.args[1])

    def test_deep_reset_refuses_when_another_action_is_running(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._action_lock = threading.Lock()
        api._egress_v6 = ""
        api._action_lock.acquire()
        try:
            result = api.deep_reset_identity()
        finally:
            api._action_lock.release()
        self.assertFalse(result["ok"])
        self.assertIn("Another", result["message"])

    def _run_deep_reset(
        self,
        hop_result: str,
        hop_error: Exception | None = None,
        *,
        mode: str = "warp",
        tor_result: tuple[bool, str] | None = None,
        custom_result: tuple[bool, str] | None = None,
    ) -> dict:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._action_lock = threading.Lock()
        api._egress_lock = threading.Lock()
        api._egress_v6 = ""
        api.clear_blacklist = lambda: {"ok": True, "message": ""}
        api.set_edge_override = lambda edge: {"ok": True, "message": ""}
        root = Path(self.tmp.name)
        hop = mock.Mock(return_value=hop_result)
        if hop_error is not None:
            hop.side_effect = hop_error
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(avatar_ui.Path, "home", return_value=root / "home")
            )
            stack.enter_context(
                mock.patch.object(tempfile, "gettempdir", return_value=str(root / "tmp"))
            )
            stack.enter_context(
                mock.patch.dict(os.environ, {"LOCALAPPDATA": str(root / "local")})
            )
            stack.enter_context(
                mock.patch.object(avatar_ui, "clear_opencode_free_limit", return_value=0)
            )
            stack.enter_context(
                mock.patch.object(
                    avatar_ui,
                    "keeper_pause_ctx",
                    side_effect=lambda *a, **k: contextlib.nullcontext(),
                )
            )
            stack.enter_context(
                mock.patch.object(avatar_ui, "find_warp_cli", return_value="warp-cli")
            )
            stack.enter_context(
                mock.patch.object(ouc_common, "find_warp_cli", return_value="warp-cli")
            )
            stack.enter_context(mock.patch.object(avatar_ui, "hop_once", hop))
            stack.enter_context(mock.patch.object(ouc_common, "hop_once", hop))
            stack.enter_context(
                mock.patch.object(
                    proxy_chain, "get_egress_config", return_value={"mode": mode}
                )
            )
            if mode == "tor":
                stack.enter_context(
                    mock.patch.object(
                        tor_manager,
                        "rotate_tor_circuit",
                        return_value=tor_result,
                    )
                )
            elif mode == "custom":
                stack.enter_context(
                    mock.patch.object(
                        proxy_chain,
                        "rotate_custom_proxy",
                        return_value=custom_result,
                    )
                )
            result = api.deep_reset_identity()
        self.assertFalse(api._action_lock.locked())
        return result

    def test_deep_reset_reports_rotation_failure(self) -> None:
        result = self._run_deep_reset("")
        self.assertFalse(result["ok"])
        self.assertIn("WARP reconnect failed", result["message"])

    def test_deep_reset_reports_rotation_exception(self) -> None:
        result = self._run_deep_reset("", hop_error=RuntimeError("tunnel down"))
        self.assertFalse(result["ok"])
        self.assertIn("tunnel down", result["message"])

    def test_deep_reset_reports_success_only_when_rotation_worked(self) -> None:
        result = self._run_deep_reset("2606:4700:1234::")
        self.assertTrue(result["ok"])
        self.assertIn("Rotated WARP IP", result["message"])

    def test_deep_reset_tor_mode_uses_tor_rotation_result(self) -> None:
        result = self._run_deep_reset(
            "",
            mode="tor",
            tor_result=(True, "Tor circuit rotated"),
        )
        self.assertTrue(result["ok"], result)
        self.assertIn("Tor circuit rotated", result["message"])

    def test_deep_reset_custom_mode_reports_failure(self) -> None:
        result = self._run_deep_reset(
            "",
            mode="custom",
            custom_result=(False, "No custom node answered"),
        )
        self.assertFalse(result["ok"])
        self.assertIn("No custom node answered", result["message"])


class GuiFailureReportingTests(unittest.TestCase):
    def test_install_or_repair_aggregates_failures_and_continues(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._action_lock = threading.Lock()
        calls: list[tuple] = []

        api.toggle_autostart = lambda enable: calls.append(("autostart", enable)) or {
            "ok": True,
            "message": "ok",
        }

        def worker(name: str, enable: bool) -> dict:
            calls.append(("worker", name, enable))
            if name == "guard":
                return {"ok": False, "message": "guard broken"}
            return {"ok": True, "message": "ok"}

        api.toggle_worker = worker
        api.warp_connect = lambda: calls.append(("warp",)) or {
            "ok": False,
            "message": "no tunnel",
        }
        api.toggle_desktop_service_proxy = lambda enable: calls.append(("service", enable)) or {
            "ok": True,
            "message": "ok",
        }
        api._refresh_egress_async = lambda force=False: calls.append(("refresh", force))

        with mock.patch.object(avatar_ui, "find_warp_cli", return_value="warp-cli"), mock.patch.object(
            avatar_ui, "find_opencode_cli", return_value="opencode"
        ), mock.patch.object(
            avatar_ui, "_deploy_scripts_and_shims", return_value={"bin_dir": "bin"}
        ), mock.patch.object(
            avatar_ui, "_update_user_path", return_value=False
        ):
            result = api.install_or_repair()

        self.assertFalse(result["ok"])
        self.assertIn("PATH update failed", result["failed"])
        self.assertTrue(any("guard broken" in item for item in result["failed"]))
        self.assertTrue(any("no tunnel" in item for item in result["failed"]))
        self.assertIn(("worker", "keeper", True), calls)
        self.assertIn(("worker", "guard", True), calls)
        self.assertIn(("warp",), calls)
        self.assertIn(("service", True), calls)
        self.assertIn(("refresh", True), calls)
        self.assertFalse(api._action_lock.locked())

    def test_install_or_repair_succeeds_only_when_every_step_succeeds(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._action_lock = threading.Lock()
        api.toggle_autostart = lambda enable: {"ok": True, "message": "ok"}
        api.toggle_worker = lambda name, enable: {"ok": True, "message": "ok"}
        api.warp_connect = lambda: {"ok": True, "message": "ok"}
        api.toggle_desktop_service_proxy = lambda enable: {"ok": True, "message": "ok"}
        api._refresh_egress_async = lambda force=False: None
        with mock.patch.object(avatar_ui, "find_warp_cli", return_value="warp-cli"), mock.patch.object(
            avatar_ui, "find_opencode_cli", return_value="opencode"
        ), mock.patch.object(
            avatar_ui, "_deploy_scripts_and_shims", return_value={"bin_dir": "bin"}
        ), mock.patch.object(
            avatar_ui, "_update_user_path", return_value=True
        ):
            result = api.install_or_repair()
        self.assertTrue(result["ok"], result)

    def test_connect_opencode_reports_deploy_and_path_failures(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api.toggle_desktop_service_proxy = lambda enable: {
            "ok": True,
            "message": "connected",
        }
        path_mock = mock.Mock(return_value=False)
        with mock.patch.object(
            avatar_ui, "_deploy_scripts_and_shims", side_effect=RuntimeError("deploy boom")
        ), mock.patch.object(avatar_ui, "_update_user_path", path_mock):
            result = api.fix_issue("connect_opencode")

        self.assertFalse(result["ok"])
        self.assertIn("deploy boom", result["message"])
        self.assertTrue(any("PATH update failed" in item for item in result["failed"]))
        path_mock.assert_called_once_with(True)

    def test_connect_opencode_success_message_kept_when_setup_works(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api.toggle_desktop_service_proxy = lambda enable: {
            "ok": True,
            "message": "connected",
        }
        with mock.patch.object(
            avatar_ui, "_deploy_scripts_and_shims", return_value={"bin_dir": "bin"}
        ), mock.patch.object(avatar_ui, "_update_user_path", return_value=True):
            result = api.fix_issue("connect_opencode")
        self.assertTrue(result["ok"])
        self.assertIn("Close and reopen OpenCode", result["message"])


class GuardStateLockTests(unittest.TestCase):
    def test_clear_blacklist_preserves_other_guard_fields_and_uses_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            state.write_text(
                json.dumps(
                    {
                        "blacklist": ["2606:4700:1::"],
                        "pending": {"s1": 1},
                        "resumed": {"s2": 2},
                    }
                ),
                encoding="utf-8",
            )
            api = object.__new__(avatar_ui.AvatarControlApi)
            with mock.patch.object(avatar_ui, "GUARD_STATE_FILE", state):
                result = api.clear_blacklist()

            self.assertTrue(result["ok"])
            data = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(data["blacklist"], [])
            self.assertEqual(data["pending"], {"s1": 1})
            self.assertEqual(data["resumed"], {"s2": 2})
            self.assertTrue(state.with_name(state.name + ".lock").is_file())

    def test_set_edge_override_uses_shared_lock_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp) / "lane"
            api = object.__new__(avatar_ui.AvatarControlApi)
            with mock.patch.object(avatar_ui, "LANE_DIR", lane), mock.patch.object(
                avatar_ui, "ensure_dirs", return_value=None
            ), mock.patch.object(avatar_ui.time, "sleep", return_value=None):
                result = api.set_edge_override(" edge.example ")
            self.assertTrue(result["ok"])
            self.assertEqual(
                (lane / "edge_override.txt").read_text(encoding="utf-8"),
                "edge.example\n",
            )
            self.assertTrue((lane / "edge_override.txt.lock").is_file())

    def test_hop_now_updates_guard_state_under_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lane = Path(tmp) / "lane"
            state = Path(tmp) / "state.json"
            api = object.__new__(avatar_ui.AvatarControlApi)
            api._action_lock = threading.Lock()
            api._egress_lock = threading.Lock()
            api._egress_v6 = "2606:4700:1::"
            api._last_egress_ts = 0.0
            api._refresh_egress_async = mock.Mock()
            with mock.patch.object(
                proxy_chain, "get_egress_config", return_value={"mode": "warp"}
            ), mock.patch.object(
                avatar_ui, "find_warp_cli", return_value="warp-cli"
            ), mock.patch.object(
                avatar_ui, "get_warp_local_v6", return_value="2606:4700:1::"
            ), mock.patch.object(
                avatar_ui,
                "hop_report",
                return_value={"address": "2606:4700:2::", "status": "ok"},
            ), mock.patch.object(
                avatar_ui, "keeper_pause_ctx", side_effect=lambda *a, **k: contextlib.nullcontext()
            ), mock.patch.object(
                avatar_ui, "LANE_DIR", lane
            ), mock.patch.object(
                avatar_ui, "GUARD_STATE_FILE", state
            ):
                result = api.hop_now()

            self.assertTrue(result["ok"], result)
            data = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(data["hops"], 1)
            self.assertEqual(data["current"], "2606:4700:2::")
            self.assertTrue(state.with_name(state.name + ".lock").is_file())
            self.assertFalse(api._action_lock.locked())


class WorkerProcessMatchTests(unittest.TestCase):
    class _Proc:
        def __init__(self, pid: int, cmdline: list[str], name: str = "pythonw.exe"):
            self.pid = pid
            self.info = {"pid": pid, "name": name, "cmdline": cmdline}
            self.killed = False

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float = 0.0) -> None:
            pass

    def _run_stop(self, procs: list) -> tuple[int, str, mock.Mock]:
        fake_psutil = mock.Mock()
        fake_psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
        fake_psutil.AccessDenied = type("AccessDenied", (Exception,), {})
        fake_psutil.process_iter.return_value = procs
        with mock.patch.object(avatar_ui, "psutil", fake_psutil):
            killed, error = avatar_ui._stop_worker_processes("watchdog")
        return killed, error, fake_psutil

    def test_false_positive_lookalikes_are_not_killed(self) -> None:
        procs = [
            self._Proc(1, ["pythonw.exe", r"C:\tmp\not_ouc_watchdog.py"]),
            self._Proc(2, ["pythonw.exe", r"C:\tmp\ouc_watchdog.py"]),
            self._Proc(3, ["pythonw.exe", r"C:\tmp\scripts\ouc_watchdog.py"]),
            self._Proc(4, [r"C:\Users\x\AppData\Local\opencode-unlimited\scripts\other.py"]),
            self._Proc(5, [r"C:\Users\x\AppData\Local\opencode-unlimited\scripts\ouc_watchdog.py.bak"]),
            self._Proc(6, ["python.exe", "--worker", "watchdog-extra"]),
            self._Proc(7, ["python.exe", "--worker", "keeper"]),
            self._Proc(
                8,
                [
                    "python.exe",
                    "-c",
                    r"print('C:\Users\x\AppData\Local\opencode-unlimited\scripts\ouc_watchdog.py --worker watchdog')",
                ],
            ),
        ]
        killed, error, _ = self._run_stop(procs)
        self.assertEqual(killed, 0)
        self.assertEqual(error, "")
        self.assertFalse(any(proc.killed for proc in procs))

    def test_structured_flag_and_case_insensitive_absolute_path_match(self) -> None:
        script = self._Proc(
            1,
            ["python.exe", r"C:/Users/x/AppData/Local/opencode-unlimited/scripts/OUC_WATCHDOG.PY"],
        )
        flag = self._Proc(2, ["python.exe", "--worker=watchdog"])
        keeper = self._Proc(3, ["python.exe", "--worker", "keeper"])
        killed, error, _ = self._run_stop([script, flag, keeper])
        self.assertEqual(killed, 2)
        self.assertEqual(error, "")
        self.assertTrue(script.killed and flag.killed)
        self.assertFalse(keeper.killed)


class OpenExternalUrlTests(unittest.TestCase):
    def test_non_https_urls_are_rejected_without_opening_browser(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        bad_urls = [
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
            "http://example.com/",
            "https://",
            "https://user:pass@example.com/",
            " https://example.com/",
            "https://example.com/\nfile:///C:/x",
            "",
            None,
        ]
        with mock.patch.object(avatar_ui.webbrowser, "open") as opener:
            for url in bad_urls:
                result = api.open_external_url(url)  # type: ignore[arg-type]
                self.assertFalse(result["ok"], url)
                self.assertIn("https://", result["message"])
            opener.assert_not_called()

    def test_https_url_is_opened(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        with mock.patch.object(avatar_ui.webbrowser, "open", return_value=True) as opener:
            result = api.open_external_url("https://gitlab.com/Shadowy_Sphinx?x=1#top")
        self.assertTrue(result["ok"])
        opener.assert_called_once_with("https://gitlab.com/Shadowy_Sphinx?x=1#top")


class AutoResumeFallbackTests(unittest.TestCase):
    def test_exception_reports_disabled(self) -> None:
        import types

        api = object.__new__(avatar_ui.AvatarControlApi)
        fake = types.ModuleType("auto_resume")
        fake.is_auto_resume_enabled = mock.Mock(side_effect=RuntimeError("boom"))
        with mock.patch.dict(sys.modules, {"auto_resume": fake}):
            self.assertFalse(api._is_auto_resume_active())

    def test_normal_answer_is_returned(self) -> None:
        import types

        api = object.__new__(avatar_ui.AvatarControlApi)
        fake = types.ModuleType("auto_resume")
        fake.is_auto_resume_enabled = mock.Mock(return_value=True)
        with mock.patch.dict(sys.modules, {"auto_resume": fake}):
            self.assertTrue(api._is_auto_resume_active())
        fake.is_auto_resume_enabled = mock.Mock(return_value=False)
        with mock.patch.dict(sys.modules, {"auto_resume": fake}):
            self.assertFalse(api._is_auto_resume_active())


class WarpKeeperDesktopBrandTests(unittest.TestCase):
    def test_sync_is_throttled_but_intents_and_archive_changes_bypass(self) -> None:
        import desktop_brand
        import warp_keeper

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "desktop"
            asar = root / "app.asar"
            asar.write_bytes(b"original")
            st = asar.stat()
            brand_state_file = state_dir / "state.json"
            wanted = state_dir / "wanted.flag"
            keeper_log = root / "keeper.log"
            with mock.patch.object(desktop_brand, "STATE_DIR", state_dir), mock.patch.object(
                desktop_brand, "STATE_FILE", brand_state_file
            ), mock.patch.object(
                desktop_brand, "INTENT_FILE", wanted
            ), mock.patch.object(
                desktop_brand, "BRAND_LOG_FILE", state_dir / "brand.log"
            ), mock.patch.object(
                desktop_brand, "sync_copy", return_value="ok"
            ) as sync, mock.patch.object(
                warp_keeper, "KEEPER_LOG_FILE", keeper_log
            ):
                state: dict = {}
                warp_keeper._desktop_brand_once(state, now=1000.0)
                self.assertEqual(sync.call_count, 1)
                self.assertEqual(state["desktop_brand"], "ok")
                self.assertEqual(state["desktop_brand_at"], 1000.0)

                warp_keeper._desktop_brand_once(state, now=1030.0)
                self.assertEqual(sync.call_count, 1)

                state_dir.mkdir(parents=True, exist_ok=True)
                wanted.write_text("1", encoding="utf-8")
                warp_keeper._desktop_brand_once(state, now=1060.0)
                self.assertEqual(sync.call_count, 2)
                wanted.unlink()

                (state_dir / "restore.flag").write_text("1", encoding="utf-8")
                warp_keeper._desktop_brand_once(state, now=1090.0)
                self.assertEqual(sync.call_count, 3)
                (state_dir / "restore.flag").unlink()

                brand_state_file.write_text(
                    json.dumps(
                        {
                            "asar": str(asar),
                            "archive_bytes": st.st_size,
                            "archive_mtime_ns": st.st_mtime_ns,
                        }
                    ),
                    encoding="utf-8",
                )
                warp_keeper._desktop_brand_once(state, now=1120.0)
                self.assertEqual(sync.call_count, 3)

                asar.write_bytes(b"original plus update")
                warp_keeper._desktop_brand_once(state, now=1150.0)
                self.assertEqual(sync.call_count, 4)

                warp_keeper._desktop_brand_once(
                    state, now=1150.0 + warp_keeper.DESKTOP_BRAND_SYNC_SECONDS
                )
                self.assertEqual(sync.call_count, 5)


class KeeperPauseContextTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pause = Path(self.tmp.name) / "keeper.pause"
        self._pause_patch = mock.patch.object(ouc_common, "PAUSE_FILE", self.pause)
        self._pause_patch.start()
        self.addCleanup(self._pause_patch.stop)
        self._dirs_patch = mock.patch.object(ouc_common, "ensure_dirs", lambda: None)
        self._dirs_patch.start()
        self.addCleanup(self._dirs_patch.stop)

    def test_pause_file_is_written_atomically_with_owner_token(self) -> None:
        with mock.patch.object(
            ouc_common, "atomic_write_text", wraps=ouc_common.atomic_write_text
        ) as write:
            with ouc_common.keeper_pause_ctx("rotate", seconds=60):
                data = json.loads(self.pause.read_text(encoding="utf-8"))
                self.assertEqual(data["reason"], "rotate")
                self.assertEqual(data["pid"], os.getpid())
                self.assertTrue(data["token"])
                self.assertGreater(data["until"], time.time())
                self.assertTrue(ouc_common.is_keeper_paused())
                write.assert_called_once()
        self.assertFalse(self.pause.exists())

    def test_cleanup_never_removes_a_pause_owned_by_another_caller(self) -> None:
        other = {
            "until": time.time() + 60,
            "reason": "other",
            "pid": os.getpid() + 1,
            "token": "other-token",
        }
        with ouc_common.keeper_pause_ctx("outer", seconds=60):
            self.pause.write_text(json.dumps(other), encoding="utf-8")

        self.assertTrue(self.pause.is_file())
        self.assertEqual(json.loads(self.pause.read_text(encoding="utf-8")), other)

    def test_nested_contexts_keep_the_outer_pause_until_the_outer_exit(self) -> None:
        with ouc_common.keeper_pause_ctx("outer", seconds=60):
            outer = json.loads(self.pause.read_text(encoding="utf-8"))
            with ouc_common.keeper_pause_ctx("inner", seconds=60):
                inner = json.loads(self.pause.read_text(encoding="utf-8"))
                self.assertEqual(inner["token"], outer["token"])
            self.assertTrue(self.pause.is_file())
            after_inner = json.loads(self.pause.read_text(encoding="utf-8"))
            self.assertEqual(after_inner["token"], outer["token"])
            self.assertTrue(ouc_common.is_keeper_paused())
        self.assertFalse(self.pause.exists())

    def test_overlapping_contexts_in_other_threads_are_serialized(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        second_entered = threading.Event()
        errors: list[str] = []

        def first() -> None:
            try:
                with ouc_common.keeper_pause_ctx("first", seconds=30):
                    entered.set()
                    if not release.wait(5.0):
                        errors.append("first timed out")
            except Exception as exc:
                errors.append(str(exc))

        def second() -> None:
            try:
                with ouc_common.keeper_pause_ctx("second", seconds=30):
                    second_entered.set()
            except Exception as exc:
                errors.append(str(exc))

        t1 = threading.Thread(target=first)
        t2 = threading.Thread(target=second)
        t1.start()
        try:
            self.assertTrue(entered.wait(2.0))
            t2.start()
            time.sleep(0.1)
            self.assertFalse(second_entered.is_set())
            release.set()
            t1.join(3.0)
            t2.join(3.0)
        finally:
            release.set()
            if t2.is_alive():
                t2.join(3.0)

        self.assertEqual(errors, [])
        self.assertTrue(second_entered.is_set())
        self.assertFalse(self.pause.exists())

    def test_malformed_pause_payload_is_not_treated_as_active(self) -> None:
        self.pause.write_text('["not", "an", "object"]', encoding="utf-8")
        self.assertFalse(ouc_common.is_keeper_paused())

    def test_pause_reads_never_wait_for_the_active_rotation_lock(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def holder() -> None:
            with ouc_common.keeper_pause_ctx("rotate", seconds=60):
                entered.set()
                release.wait(5.0)

        thread = threading.Thread(target=holder)
        thread.start()
        try:
            self.assertTrue(entered.wait(2.0))
            started = time.monotonic()
            self.assertTrue(ouc_common.is_keeper_paused())
            self.assertLess(time.monotonic() - started, 0.5)
        finally:
            release.set()
            thread.join(3.0)
        self.assertFalse(self.pause.exists())


class EgressConfigValidationTests(unittest.TestCase):
    def test_non_object_config_falls_back_to_default_dict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "egress_mode.json"
            for payload in ('["warp_scope"]', '"warp_scope"', "null", "123"):
                cfg_file.write_text(payload, encoding="utf-8")
                with mock.patch.object(
                    proxy_chain, "EGRESS_CONFIG_FILE", cfg_file
                ):
                    cfg = proxy_chain.get_egress_config()
                self.assertIsInstance(cfg, dict)
                self.assertEqual(cfg["mode"], "warp")
                self.assertEqual(
                    cfg["warp_scope"], proxy_chain.get_default_warp_scope()
                )

    def test_object_config_gets_the_platform_default_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "egress_mode.json"
            cfg_file.write_text(
                json.dumps({"mode": "custom", "custom_proxy": "127.0.0.1:1080"}),
                encoding="utf-8",
            )
            with mock.patch.object(proxy_chain, "EGRESS_CONFIG_FILE", cfg_file):
                cfg = proxy_chain.get_egress_config()
        self.assertEqual(cfg["mode"], "custom")
        self.assertEqual(cfg["warp_scope"], proxy_chain.get_default_warp_scope())


if __name__ == "__main__":
    unittest.main()
