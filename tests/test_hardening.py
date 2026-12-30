"""Wave 6 regression tests: endpoint validation, honest checks, and hardening."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import account_pool
import avatar_ui
import clean_endpoint
import doctor
import ouc_common
import ouc_firewall
import proxy_chain
import zen_lane


class EndpointValidationTests(unittest.TestCase):
    def test_normalize_endpoint_accepts_ip_hostname_and_bracketed_ipv6(self) -> None:
        cases = {
            "162.159.192.1:2408": "162.159.192.1:2408",
            "  162.159.192.1:500  ": "162.159.192.1:500",
            "engage.cloudflareclient.com:2408": "engage.cloudflareclient.com:2408",
            "[2606:4700:d0::a29f:c001]:2408": "[2606:4700:d0::a29f:c001]:2408",
            "localhost:8080": "localhost:8080",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(clean_endpoint.normalize_endpoint(raw), (True, expected))

    def test_normalize_endpoint_rejects_injection_and_malformed_values(self) -> None:
        bad = [
            "",
            "   ",
            "162.159.192.1",
            "162.159.192.1:",
            ":2408",
            "162.159.192.1:0",
            "162.159.192.1:65536",
            "162.159.192.1:abc",
            "162.159.192.1:80/path",
            "162.159.192.1:80?x=1",
            "162.159.192.1:80 foo",
            "http://162.159.192.1:2408",
            "user:pass@162.159.192.1:2408",
            "2606:4700::1:2408",
            "[2606:4700::1]",
            "[2606:4700::1]:",
            "[fe80::1%eth0]:2408",
            "999.999.999.999:2408",
            "host_name:2408",
            "-bad.example:2408",
            "a..b:2408",
            "162.159.192.1:2408;calc",
            "162.159.192.1:2408$(whoami)",
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                self.assertEqual(clean_endpoint.normalize_endpoint(raw), (False, ""))

    def test_set_custom_endpoint_rejects_before_touching_warp(self) -> None:
        with mock.patch.object(clean_endpoint, "find_warp_cli") as find_cli, mock.patch.object(
            clean_endpoint, "run_warp"
        ) as run_warp:
            ok, message = clean_endpoint.set_custom_endpoint(
                "http://162.159.192.1:2408/path"
            )
        self.assertFalse(ok)
        self.assertIn("Invalid WARP endpoint", message)
        find_cli.assert_not_called()
        run_warp.assert_not_called()

    def test_set_custom_endpoint_passes_the_normalized_endpoint(self) -> None:
        with mock.patch.object(
            clean_endpoint, "find_warp_cli", return_value="warp-cli.exe"
        ), mock.patch.object(
            ouc_common, "ensure_warp_protocol"
        ), mock.patch.object(
            clean_endpoint, "run_warp", return_value=(0, "Success")
        ) as run_warp, mock.patch.object(
            clean_endpoint, "warp_status", return_value=(True, "warp", "Connected")
        ), mock.patch.object(
            clean_endpoint.time, "sleep"
        ):
            ok, message = clean_endpoint.set_custom_endpoint(" 162.159.192.1:2408 ")

        self.assertTrue(ok)
        self.assertIn("162.159.192.1:2408", message)
        self.assertEqual(
            run_warp.call_args_list[0],
            mock.call(
                ["tunnel", "endpoint", "set", "162.159.192.1:2408"],
                warp_bin="warp-cli.exe",
            ),
        )

    def test_latency_probe_rejects_invalid_endpoint_without_network(self) -> None:
        with mock.patch.object(clean_endpoint.subprocess, "run") as run, mock.patch.object(
            clean_endpoint.socket, "create_connection"
        ) as connect:
            self.assertIsNone(clean_endpoint.test_endpoint_latency("bad endpoint"))
        run.assert_not_called()
        connect.assert_not_called()

    def test_auto_heal_requires_verified_route_before_returning_success(self) -> None:
        latencies = {
            "162.159.192.1:2408": 5.0,
            "162.159.192.2:2408": 10.0,
            "162.159.193.1:2408": 20.0,
        }

        def fake_latency(endpoint: str, timeout: float = 1.0):
            return latencies.get(endpoint)

        with mock.patch(
            "proxy_chain.get_egress_config", return_value={"mode": "warp"}
        ), mock.patch.object(
            clean_endpoint, "test_endpoint_latency", side_effect=fake_latency
        ), mock.patch.object(
            clean_endpoint, "set_custom_endpoint", return_value=(True, "ok")
        ) as set_endpoint, mock.patch.object(
            clean_endpoint,
            "_warp_route_healthy",
            side_effect=[(False, "handshake failed"), (True, "2606:4700::1234")],
        ):
            ok, message = clean_endpoint.auto_heal_warp_endpoint()

        self.assertTrue(ok)
        self.assertIn("162.159.192.2:2408", message)
        self.assertIn("egress 2606:4700::1234", message)
        self.assertEqual(
            [call.args[0] for call in set_endpoint.call_args_list],
            ["162.159.192.1:2408", "162.159.192.2:2408"],
        )

    def test_auto_heal_fails_when_no_candidate_carries_warp_egress(self) -> None:
        latencies = {
            "162.159.192.1:2408": 5.0,
            "162.159.192.2:2408": 10.0,
            "162.159.193.1:2408": 20.0,
        }
        with mock.patch(
            "proxy_chain.get_egress_config", return_value={"mode": "warp"}
        ), mock.patch.object(
            clean_endpoint,
            "test_endpoint_latency",
            side_effect=lambda ep, timeout=1.0: latencies.get(ep),
        ), mock.patch.object(
            clean_endpoint, "set_custom_endpoint", return_value=(True, "ok")
        ) as set_endpoint, mock.patch.object(
            clean_endpoint, "_warp_route_healthy", return_value=(False, "dead route")
        ):
            ok, message = clean_endpoint.auto_heal_warp_endpoint()

        self.assertFalse(ok)
        self.assertIn("No clean endpoint passed WARP verification", message)
        self.assertEqual(set_endpoint.call_count, 3)

    def test_auto_heal_refuses_to_touch_a_parked_warp_route(self) -> None:
        for mode in ("tor", "custom"):
            with self.subTest(mode=mode):
                with mock.patch(
                    "proxy_chain.get_egress_config", return_value={"mode": mode}
                ), mock.patch.object(
                    clean_endpoint, "test_endpoint_latency"
                ) as latency, mock.patch.object(
                    clean_endpoint, "set_custom_endpoint"
                ) as set_endpoint:
                    ok, message = clean_endpoint.auto_heal_warp_endpoint()
                self.assertFalse(ok)
                self.assertIn("only available while WARP is the active egress", message)
                latency.assert_not_called()
                set_endpoint.assert_not_called()

    def test_warp_route_health_requires_real_egress_for_tun(self) -> None:
        with mock.patch(
            "proxy_chain.get_egress_config",
            return_value={"mode": "warp", "warp_scope": "tun"},
        ), mock.patch.object(
            clean_endpoint, "find_warp_cli", return_value="warp-cli.exe"
        ), mock.patch.object(
            clean_endpoint,
            "warp_status",
            return_value=(True, "warp", "Connected"),
        ), mock.patch.object(
            clean_endpoint, "get_egress_ip", return_value="2606:4700::1"
        ) as get_egress:
            self.assertEqual(
                clean_endpoint._warp_route_healthy(timeout=1.5),
                (True, "2606:4700::1"),
            )
        get_egress.assert_called_once_with(timeout=1.5)

        with mock.patch(
            "proxy_chain.get_egress_config",
            return_value={"mode": "warp", "warp_scope": "tun"},
        ), mock.patch.object(
            clean_endpoint, "find_warp_cli", return_value="warp-cli.exe"
        ), mock.patch.object(
            clean_endpoint, "warp_status", return_value=(False, "", "Disconnected")
        ), mock.patch.object(clean_endpoint, "get_egress_ip") as get_egress:
            ok, detail = clean_endpoint._warp_route_healthy()
        self.assertFalse(ok)
        self.assertIn("not connected", detail)
        get_egress.assert_not_called()

    def test_warp_route_health_probes_isolated_socks_listener(self) -> None:
        with mock.patch(
            "proxy_chain.get_egress_config",
            return_value={"mode": "warp", "warp_scope": "isolated"},
        ), mock.patch.object(
            clean_endpoint, "find_warp_cli", return_value="warp-cli.exe"
        ), mock.patch.object(
            clean_endpoint,
            "warp_status",
            return_value=(True, "warp", "Connected"),
        ), mock.patch(
            "tor_manager.test_socks5_alive", return_value=True
        ) as alive:
            self.assertEqual(clean_endpoint._warp_route_healthy(), (True, ""))
        alive.assert_called_once_with(40000, host="127.0.0.1")


class DoctorExitCodeTests(unittest.TestCase):
    def _run_doctor(self, **overrides):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        values = {
            "_is_mutex_held": mock.Mock(return_value=True),
            "_task_exists": mock.Mock(return_value=True),
            "_report_edge_pool": mock.Mock(),
            "_report_version": mock.Mock(),
            "find_warp_cli": mock.Mock(return_value="warp-cli.exe"),
            "warp_status": mock.Mock(return_value=(True, "warp", "Connected")),
            "get_warp_local_v6": mock.Mock(return_value="2606:4700:110::1"),
            "get_egress_ip": mock.Mock(return_value="2606:4700:110::1234"),
            "is_killswitch_installed": mock.Mock(return_value=True),
            "find_opencode_cli": mock.Mock(return_value=r"C:\Tools\opencode.exe"),
            "model_relay_wired": mock.Mock(return_value=True),
            "GUARD_STATE_FILE": base / "missing_state.json",
            "BIN_DIR": base / "bin",
        }
        values.update(overrides)
        out = io.StringIO()
        with contextlib.ExitStack() as stack:
            for name, value in values.items():
                stack.enter_context(mock.patch.object(doctor, name, value))
            stack.enter_context(
                mock.patch(
                    "proxy_chain.get_egress_config",
                    return_value={"mode": "warp", "warp_scope": "tun"},
                )
            )
            stack.enter_context(
                mock.patch.object(
                    doctor.socket, "create_connection", return_value=mock.MagicMock()
                )
            )
            stack.enter_context(contextlib.redirect_stdout(out))
            rc = doctor.main()
        return rc, out.getvalue()

    def test_failed_check_returns_nonzero_and_summary(self) -> None:
        rc, text = self._run_doctor(
            find_opencode_cli=mock.Mock(return_value=None)
        )
        self.assertEqual(rc, 1)
        self.assertIn("[X]  real opencode CLI not found", text)
        self.assertIn("1 check failed", text)
        self.assertNotIn("all [OK] = ready", text)

    def test_successful_run_returns_zero_and_counter_resets_between_runs(self) -> None:
        rc_fail, _ = self._run_doctor(
            find_opencode_cli=mock.Mock(return_value=None)
        )
        rc_ok, text_ok = self._run_doctor()
        self.assertEqual(rc_fail, 1)
        self.assertEqual(rc_ok, 0)
        self.assertIn("all [OK] = ready", text_ok)
        self.assertNotIn("[X]", text_ok)


class ZenLaneProbeTests(unittest.TestCase):
    def _strict_lane(self, strict: bool):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        lane = Path(tmp.name)
        if strict:
            (lane / "strict_proxy.flag").write_text("1", encoding="utf-8")
        return lane

    def test_missing_upstream_fails_closed_only_in_strict_mode(self) -> None:
        for mode in ("tor", "custom"):
            for strict in (True, False):
                with self.subTest(mode=mode, strict=strict):
                    lane = self._strict_lane(strict)
                    with mock.patch.object(zen_lane, "LANE_DIR", lane), mock.patch.dict(
                        os.environ, {"OUC_STRICT_PROXY": "0"}, clear=False
                    ), mock.patch(
                        "proxy_chain.get_egress_config",
                        return_value={"mode": mode},
                    ), mock.patch.object(
                        zen_lane, "_upstream_ready", return_value=False
                    ) as ready:
                        result = zen_lane._ensure_tunnel_up()
                    self.assertEqual(result, not strict)
                    ready.assert_called_once_with(mode)

    def test_reachable_upstream_passes_in_strict_mode(self) -> None:
        lane = self._strict_lane(True)
        with mock.patch.object(zen_lane, "LANE_DIR", lane), mock.patch(
            "proxy_chain.get_egress_config", return_value={"mode": "custom"}
        ), mock.patch.object(zen_lane, "_upstream_ready", return_value=True):
            self.assertTrue(zen_lane._ensure_tunnel_up())

    def test_probe_endpoint_performs_a_socks5_handshake(self) -> None:
        fake = mock.MagicMock()
        fake.__enter__.return_value = fake
        fake.recv.return_value = b"\x05\x00"
        with mock.patch.object(
            zen_lane.socket, "create_connection", return_value=fake
        ) as connect:
            self.assertTrue(
                zen_lane._probe_endpoint("127.0.0.1", 1080, socks5=True)
            )
        connect.assert_called_once_with(("127.0.0.1", 1080), timeout=0.8)
        fake.sendall.assert_called_once_with(b"\x05\x01\x00")

        fake.recv.return_value = b"\x05\xff"
        with mock.patch.object(zen_lane.socket, "create_connection", return_value=fake):
            self.assertTrue(
                zen_lane._probe_endpoint("127.0.0.1", 1080, socks5=True)
            )

        fake.recv.return_value = b"\x05\x02"
        with mock.patch.object(zen_lane.socket, "create_connection", return_value=fake):
            self.assertFalse(
                zen_lane._probe_endpoint("127.0.0.1", 1080, socks5=True)
            )

    def test_probe_endpoint_reports_closed_port(self) -> None:
        with mock.patch.object(
            zen_lane.socket, "create_connection", side_effect=OSError("refused")
        ):
            self.assertFalse(
                zen_lane._probe_endpoint("127.0.0.1", 1080, socks5=True)
            )

    def test_upstream_ready_probes_custom_socks_listener(self) -> None:
        fake = mock.MagicMock()
        fake.__enter__.return_value = fake
        fake.recv.return_value = b"\x05\x00"
        with mock.patch(
            "proxy_chain.get_current_proxy_spec",
            return_value={"host": "127.0.0.1", "port": 1080, "type": "socks5"},
        ), mock.patch.object(
            zen_lane.socket, "create_connection", return_value=fake
        ) as connect:
            self.assertTrue(zen_lane._upstream_ready("custom"))
        connect.assert_called_once_with(("127.0.0.1", 1080), timeout=0.8)
        fake.sendall.assert_called_once_with(b"\x05\x01\x00")

    def test_upstream_ready_uses_active_tor_target_or_default_ports(self) -> None:
        with mock.patch(
            "tor_manager.get_active_tor_target", return_value=("127.0.0.1", 9150)
        ), mock.patch.object(
            zen_lane, "_probe_endpoint", return_value=True
        ) as probe:
            self.assertTrue(zen_lane._upstream_ready("tor"))
        probe.assert_called_once_with("127.0.0.1", 9150, socks5=True)

        with mock.patch(
            "tor_manager.get_active_tor_target", return_value=None
        ), mock.patch.object(
            zen_lane, "_probe_endpoint", side_effect=[False, True]
        ) as probe:
            self.assertTrue(zen_lane._upstream_ready("tor"))
        self.assertEqual(
            probe.call_args_list,
            [
                mock.call("127.0.0.1", 9050, socks5=True),
                mock.call("127.0.0.1", 9150, socks5=True),
            ],
        )


class FirewallTests(unittest.TestCase):
    def test_remove_reports_netsh_failure_when_rule_survives(self) -> None:
        failed = SimpleNamespace(returncode=1, stdout="", stderr="Access is denied")
        with mock.patch.object(
            ouc_firewall, "is_admin", return_value=True
        ), mock.patch.object(
            ouc_firewall, "_rule_exists", return_value=True
        ), mock.patch.object(
            ouc_firewall, "run_hidden", return_value=failed
        ) as run:
            ok, message = ouc_firewall.remove_killswitch()
        self.assertFalse(ok)
        self.assertIn("failed to remove firewall rule", message)
        self.assertIn("Access is denied", message)
        self.assertEqual(run.call_count, 2)

    def test_remove_succeeds_when_no_rules_exist_without_calling_netsh(self) -> None:
        with mock.patch.object(
            ouc_firewall, "is_admin", return_value=True
        ), mock.patch.object(
            ouc_firewall, "_rule_exists", return_value=False
        ), mock.patch.object(ouc_firewall, "run_hidden") as run:
            ok, message = ouc_firewall.remove_killswitch()
        self.assertTrue(ok)
        self.assertIn("no firewall rules to remove", message)
        run.assert_not_called()

    def test_remove_deletes_cli_and_desktop_rules(self) -> None:
        ok_proc = SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            ouc_firewall, "is_admin", return_value=True
        ), mock.patch.object(
            ouc_firewall, "_rule_exists", return_value=True
        ), mock.patch.object(
            ouc_firewall, "run_hidden", return_value=ok_proc
        ) as run:
            ok, message = ouc_firewall.remove_killswitch()
        self.assertTrue(ok)
        self.assertIn("OUC_LEAKGUARD_CLI", message)
        self.assertIn("OUC_LEAKGUARD_DESKTOP", message)
        names = [call.args[0][5] for call in run.call_args_list]
        self.assertEqual(
            names,
            ["name=OUC_LEAKGUARD_CLI", "name=OUC_LEAKGUARD_DESKTOP"],
        )

    def test_install_covers_cli_and_desktop_binaries(self) -> None:
        ok_proc = SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            ouc_firewall, "is_admin", return_value=True
        ), mock.patch.object(
            ouc_firewall, "find_opencode_cli", return_value=r"C:\OC\opencode-cli.exe"
        ), mock.patch.object(
            ouc_firewall,
            "find_opencode_desktop",
            return_value=r"C:\OC\OpenCode.exe",
        ), mock.patch.object(
            ouc_firewall, "remove_killswitch", return_value=(True, "")
        ) as remove, mock.patch.object(
            ouc_firewall, "run_hidden", return_value=ok_proc
        ) as run:
            ok, message = ouc_firewall.install_killswitch()
        self.assertTrue(ok)
        self.assertIn("OUC_LEAKGUARD_CLI", message)
        self.assertIn("OUC_LEAKGUARD_DESKTOP", message)
        self.assertEqual(run.call_count, 2)
        first, second = [call.args[0] for call in run.call_args_list]
        self.assertIn("name=OUC_LEAKGUARD_CLI", first)
        self.assertIn(r"program=C:\OC\opencode-cli.exe", first)
        self.assertIn("name=OUC_LEAKGUARD_DESKTOP", second)
        self.assertIn(r"program=C:\OC\OpenCode.exe", second)
        remove.assert_called_once_with()

    def test_install_cleans_up_when_second_rule_fails(self) -> None:
        ok_proc = SimpleNamespace(returncode=0, stdout="", stderr="")
        bad_proc = SimpleNamespace(returncode=1, stdout="", stderr="boom")
        with mock.patch.object(
            ouc_firewall, "is_admin", return_value=True
        ), mock.patch.object(
            ouc_firewall, "find_opencode_cli", return_value=r"C:\OC\opencode-cli.exe"
        ), mock.patch.object(
            ouc_firewall,
            "find_opencode_desktop",
            return_value=r"C:\OC\OpenCode.exe",
        ), mock.patch.object(
            ouc_firewall, "remove_killswitch", return_value=(True, "")
        ) as remove, mock.patch.object(
            ouc_firewall, "run_hidden", side_effect=[ok_proc, bad_proc]
        ):
            ok, message = ouc_firewall.install_killswitch()
        self.assertFalse(ok)
        self.assertIn("failed to install OUC_LEAKGUARD_DESKTOP", message)
        self.assertIn("boom", message)
        self.assertEqual(remove.call_count, 2)

    def test_uninstall_script_removes_desktop_rule(self) -> None:
        text = (ROOT / "uninstall.ps1").read_text(encoding="utf-8")
        self.assertIn("name=OUC_LEAKGUARD_DESKTOP", text)
        self.assertIn("OUC_LEAKGUARD_DESKTOP firewall rule could not be removed", text)


class CredentialExposureTests(unittest.TestCase):
    def test_egress_state_sends_only_the_redacted_display_value(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        cfg = {
            "mode": "custom",
            "warp_scope": "tun",
            "custom_proxy": "socks5://alice:TopSecret@proxy.example.com:1080",
            "custom_type": "socks5",
        }
        with mock.patch(
            "proxy_chain.get_egress_config", return_value=cfg
        ), mock.patch(
            "proxy_chain.get_current_custom_proxy",
            return_value=("proxy.example.com", 1080, 0, 1),
        ), mock.patch(
            "tor_manager.get_active_tor_target", return_value=None
        ), mock.patch(
            "tor_manager.is_portable_tor_running", return_value=False
        ):
            state = api._get_egress_state()

        self.assertNotIn("custom_proxy", state)
        self.assertNotIn("TopSecret", json.dumps(state))
        self.assertEqual(
            state["custom_proxy_display"],
            "socks5://alice:***@proxy.example.com:1080",
        )

    def test_resolve_custom_proxy_input_maps_masked_value_to_stored_secret(self) -> None:
        current = "socks5://alice:TopSecret@proxy.example.com:1080"
        self.assertEqual(
            avatar_ui._resolve_custom_proxy_input(
                "socks5://alice:***@proxy.example.com:1080", current
            ),
            (True, current, ""),
        )
        ok, value, error = avatar_ui._resolve_custom_proxy_input(
            "socks5://alice:***@evil.example:1080", current
        )
        self.assertFalse(ok)
        self.assertEqual(value, "")
        self.assertIn("masked", error.lower())
        self.assertEqual(
            avatar_ui._resolve_custom_proxy_input(
                "socks5://bob:newpass@proxy.example.com:1080", current
            ),
            (True, "socks5://bob:newpass@proxy.example.com:1080", ""),
        )
        self.assertFalse(avatar_ui._resolve_custom_proxy_input("  ", current)[0])

    def test_redact_egress_config_does_not_mutate_input(self) -> None:
        cfg = {
            "mode": "custom",
            "custom_proxy": "user:Secret@10.0.0.1:1080",
        }
        safe = avatar_ui._redact_egress_config(cfg)
        self.assertEqual(safe["custom_proxy"], "user:***@10.0.0.1:1080")
        self.assertEqual(cfg["custom_proxy"], "user:Secret@10.0.0.1:1080")

    def _api(self):
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._refresh_egress_async = mock.Mock()
        return api

    def test_saving_masked_proxy_preserves_real_credentials(self) -> None:
        saved = []

        def fake_set(mode, custom_proxy="127.0.0.1:10808", custom_type="socks5", **kwargs):
            cfg = {
                "mode": mode,
                "custom_proxy": custom_proxy,
                "custom_type": custom_type,
                "warp_scope": kwargs.get("warp_scope") or "tun",
            }
            saved.append(cfg)
            return cfg

        current = {
            "mode": "warp",
            "warp_scope": "tun",
            "custom_proxy": "socks5://alice:TopSecret@10.0.0.1:1080",
            "custom_type": "socks5",
        }
        api = self._api()
        with mock.patch.object(
            proxy_chain, "get_egress_config", return_value=current
        ), mock.patch.object(
            proxy_chain, "set_egress_config", side_effect=fake_set
        ), mock.patch.object(
            proxy_chain, "clear_auto_tor"
        ), mock.patch.object(
            proxy_chain, "apply_warp_for_egress", return_value="off"
        ), mock.patch.object(
            avatar_ui, "find_warp_cli", return_value="warp-cli.exe"
        ), mock.patch.object(
            avatar_ui.socket, "create_connection", return_value=mock.MagicMock()
        ):
            result = api.set_egress_mode(
                "custom", "socks5://alice:***@10.0.0.1:1080", "socks5"
            )

        self.assertTrue(result["ok"])
        self.assertEqual(saved[0]["custom_proxy"], current["custom_proxy"])
        self.assertNotIn("TopSecret", json.dumps(result))
        self.assertEqual(
            result["config"]["custom_proxy"],
            "socks5://alice:***@10.0.0.1:1080",
        )

    def test_tampered_masked_proxy_is_rejected_before_saving(self) -> None:
        current = {
            "mode": "warp",
            "warp_scope": "tun",
            "custom_proxy": "socks5://alice:TopSecret@10.0.0.1:1080",
            "custom_type": "socks5",
        }
        api = self._api()
        with mock.patch.object(
            proxy_chain, "get_egress_config", return_value=current
        ), mock.patch.object(
            proxy_chain, "set_egress_config"
        ) as save, mock.patch.object(
            proxy_chain, "apply_warp_for_egress"
        ) as apply_warp, mock.patch.object(
            avatar_ui.socket, "create_connection"
        ) as connect:
            result = api.set_egress_mode(
                "custom", "socks5://alice:***@evil.example:1080", "socks5"
            )

        self.assertFalse(result["ok"])
        self.assertIn("masked", result["message"].lower())
        save.assert_not_called()
        apply_warp.assert_not_called()
        connect.assert_not_called()

    def test_switching_to_warp_keeps_saved_custom_proxy_pool(self) -> None:
        saved = []

        def fake_set(mode, custom_proxy="127.0.0.1:10808", custom_type="socks5", **kwargs):
            cfg = {
                "mode": mode,
                "custom_proxy": custom_proxy,
                "custom_type": custom_type,
                "warp_scope": kwargs.get("warp_scope") or "tun",
            }
            saved.append(cfg)
            return cfg

        current = {
            "mode": "custom",
            "warp_scope": "tun",
            "custom_proxy": "user:Secret@10.0.0.1:1080",
            "custom_type": "socks5",
        }
        api = self._api()
        with mock.patch.object(
            proxy_chain, "get_egress_config", return_value=current
        ), mock.patch.object(
            proxy_chain, "set_egress_config", side_effect=fake_set
        ), mock.patch.object(
            proxy_chain, "clear_auto_tor"
        ), mock.patch.object(
            proxy_chain, "apply_warp_for_egress", return_value="connected"
        ), mock.patch.object(
            avatar_ui, "find_warp_cli", return_value="warp-cli.exe"
        ):
            result = api.set_egress_mode("warp", "ignored:1", "http")

        self.assertTrue(result["ok"])
        self.assertEqual(saved[0]["mode"], "warp")
        self.assertEqual(saved[0]["custom_proxy"], current["custom_proxy"])
        self.assertEqual(saved[0]["custom_type"], "socks5")
        self.assertNotIn("Secret", json.dumps(result))

    def test_dead_custom_listener_is_not_persisted(self) -> None:
        current = {
            "mode": "warp",
            "warp_scope": "tun",
            "custom_proxy": "127.0.0.1:10808",
            "custom_type": "socks5",
        }
        api = self._api()
        with mock.patch.object(
            proxy_chain, "get_egress_config", return_value=current
        ), mock.patch.object(
            proxy_chain, "set_egress_config"
        ) as save, mock.patch.object(
            proxy_chain, "clear_auto_tor"
        ) as clear, mock.patch.object(
            avatar_ui.socket, "create_connection", side_effect=OSError("refused")
        ):
            result = api.set_egress_mode(
                "custom", "127.0.0.1:10808", "socks5"
            )

        self.assertFalse(result["ok"])
        self.assertIn("not saved", result["message"])
        save.assert_not_called()
        clear.assert_not_called()

    def test_dashboard_custom_proxy_input_uses_redacted_display(self) -> None:
        html = (ROOT / "src" / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            'if (!$("txtProxyAddr").dataset.userEdited && eg.custom_proxy_display)',
            html,
        )
        self.assertIn('$("txtProxyAddr").value = eg.custom_proxy_display;', html)
        self.assertNotIn('$("txtProxyAddr").value = eg.custom_proxy;', html)


class ApiTokenGuardTests(unittest.TestCase):
    def test_inject_token_places_one_meta_tag_and_replaces_old_tokens(self) -> None:
        html = "<html><head><title>UI</title></head><body></body></html>"
        once = avatar_ui._inject_api_token(html, "token-one")
        self.assertEqual(once.count('name="ouc-api-token"'), 1)
        self.assertIn('<meta name="ouc-api-token" content="token-one">', once)
        self.assertLess(once.index("ouc-api-token"), once.index("</head>"))

        twice = avatar_ui._inject_api_token(once, "token-two")
        self.assertNotIn("token-one", twice)
        self.assertEqual(twice.count('name="ouc-api-token"'), 1)
        self.assertIn('content="token-two"', twice)

        no_head = avatar_ui._inject_api_token("<body>x</body>", "token-three")
        self.assertTrue(no_head.startswith('<meta name="ouc-api-token"'))
        with self.assertRaises(ValueError):
            avatar_ui._inject_api_token(html, "")

    def test_guard_requires_the_launch_token_on_every_public_method(self) -> None:
        class Dummy:
            def __init__(self) -> None:
                self.calls = []

            def add(self, a: int, b: int = 1) -> int:
                self.calls.append((a, b))
                return a + b

            def secret(self) -> str:
                return "value"

        dummy = Dummy()
        guarded = avatar_ui.ApiTokenGuard(dummy, "launch-token")
        self.assertEqual(guarded.add(2, 3, "launch-token"), 5)
        self.assertEqual(dummy.calls, [(2, 3)])
        self.assertEqual(guarded.add(7, "launch-token"), 8)
        self.assertEqual(dummy.calls[-1], (7, 1))

        with self.assertRaises(PermissionError):
            guarded.add(1, 2)
        with self.assertRaises(PermissionError):
            guarded.secret("wrong-token")
        self.assertEqual(dummy.calls, [(2, 3), (7, 1)])

    def test_dashboard_installs_token_guard_before_polling(self) -> None:
        html = (ROOT / "src" / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("function installApiTokenGuard()", html)
        self.assertIn('meta[name="ouc-api-token"]', html)
        self.assertIn("[...args, token]", html)
        self.assertIn("installApiTokenGuard();", html)
        self.assertIn(
            "const delay = Date.now() < _fastPollUntil ? 500 : 5000;",
            html,
        )
        self.assertIn("refresh(true).finally(() => setTimeout(tick, 3000));", html)


class StateCacheTests(unittest.TestCase):
    def test_cached_probe_reuses_value_within_ttl_and_fresh_bypasses_cache(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        calls = []
        value = {"items": [1]}
        now = [100.0]

        def factory():
            calls.append(1)
            return value

        with mock.patch.object(
            avatar_ui.time, "monotonic", side_effect=lambda: now[0]
        ):
            first = api._cached_probe("probe", 2.0, factory)
            second = api._cached_probe("probe", 2.0, factory)
            self.assertEqual(len(calls), 1)
            now[0] = 105.0
            third = api._cached_probe("probe", 2.0, factory)
            self.assertEqual(len(calls), 2)
            second["items"].append(2)
            self.assertEqual(third, {"items": [1]})
            cached = api._cached_probe("probe", 2.0, factory)
            self.assertEqual(len(calls), 2)
            self.assertEqual(cached, {"items": [1]})
            fresh = api._cached_probe("probe", 2.0, factory, fresh=True)
            self.assertEqual(len(calls), 3)
            self.assertEqual(fresh, {"items": [1]})
        self.assertEqual(first, {"items": [1]})

    def test_get_state_caches_heavy_probes_until_forced_refresh(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        cfg = {
            "mode": "warp",
            "warp_scope": "tun",
            "custom_proxy": "127.0.0.1:10808",
            "custom_type": "socks5",
        }
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._egress_lock = threading.Lock()
        api._egress_v6 = ""
        api._egress_checking = False
        api._last_egress_ts = 0.0
        api._last_local_v6 = ""
        api._edge_pool = []
        api._action_lock = threading.Lock()
        api._probe_lock = threading.Lock()
        api._probe = {"ok": True, "code": "ok", "ms": 1, "ts": 0}
        api._probe_checking = False
        api._probe_ts = 0.0
        api._state_cache_lock = threading.Lock()
        api._probe_cache = {}
        api._repair_lock = threading.Lock()
        api._repair_last = {}
        api._repair_actions = []
        api._repair_status = "Watching"
        api._repair_enabled = False
        api._refresh_egress_async = mock.Mock()
        api._refresh_probe_async = mock.Mock()
        api._get_egress_state = mock.Mock(
            return_value={
                "mode": "warp",
                "warp_scope": "tun",
                "custom_proxy_display": "127.0.0.1:10808",
                "custom_type": "socks5",
                "custom_pool_count": 1,
                "custom_current_node": "127.0.0.1:10808 (#1/1)",
                "tor_active": False,
                "tor_target": "Not running",
                "tor_running": False,
                "clean_endpoints": [],
            }
        )
        patches = {
            "LANE_DIR": base / "lane",
            "OPENCODE_LOG_FILE": base / "opencode.log",
            "GUARD_STATE_FILE": base / "state.json",
            "find_warp_cli": mock.Mock(return_value="warp-cli.exe"),
            "warp_status": mock.Mock(return_value=(True, "warp", "Connected")),
            "get_warp_local_v6": mock.Mock(return_value="2606:4700:110::1"),
            "_edge_health_summary": mock.Mock(
                return_value={"healthy": [], "gate": {"ok": True}}
            ),
            "service_proxy_wired": mock.Mock(return_value=True),
            "find_opencode_cli": mock.Mock(return_value=r"C:\Tools\opencode.exe"),
            "find_opencode_desktop": mock.Mock(return_value=r"C:\Tools\OpenCode.exe"),
            "_tail_lines": mock.Mock(return_value=[]),
            "_recent_network_errors": mock.Mock(return_value=[]),
            "task_exists": mock.Mock(return_value=True),
            "is_killswitch_installed": mock.Mock(return_value=True),
            "_read_db_stats": mock.Mock(return_value={}),
            "_user_path_state": mock.Mock(return_value=(True, True)),
            "is_admin": mock.Mock(return_value=True),
            "is_mutex_held": mock.Mock(return_value=True),
            "_port_open": mock.Mock(return_value=True),
            "_heartbeat_age": mock.Mock(return_value=None),
            "_desktop_brand_state": mock.Mock(return_value={"supported": False}),
        }
        with contextlib.ExitStack() as stack:
            for name, value in patches.items():
                stack.enter_context(mock.patch.object(avatar_ui, name, value))
            stack.enter_context(
                mock.patch("proxy_chain.get_egress_config", return_value=cfg)
            )
            stack.enter_context(mock.patch("zen_proxy.proxy_status", return_value={}))
            first = api.get_state()
            second = api.get_state()

            warp_status = patches["warp_status"]
            tasks = patches["task_exists"]
            firewall = patches["is_killswitch_installed"]
            db_stats = patches["_read_db_stats"]
            edge_summary = patches["_edge_health_summary"]
            cli_scan = patches["find_opencode_cli"]
            service_wired = patches["service_proxy_wired"]
            path_state = patches["_user_path_state"]

            self.assertEqual(warp_status.call_count, 1)
            self.assertEqual(tasks.call_count, 2)
            self.assertEqual(firewall.call_count, 1)
            self.assertEqual(db_stats.call_count, 1)
            self.assertEqual(edge_summary.call_count, 1)
            self.assertEqual(cli_scan.call_count, 1)
            self.assertEqual(service_wired.call_count, 1)
            self.assertEqual(path_state.call_count, 1)
            self.assertEqual(first["egress"]["mode"], "warp")
            self.assertEqual(second["egress"]["mode"], "warp")

            api.get_state(force_egress=True)
            self.assertEqual(warp_status.call_count, 2)
            self.assertEqual(tasks.call_count, 4)
            self.assertEqual(firewall.call_count, 2)
            self.assertEqual(db_stats.call_count, 2)
            self.assertEqual(edge_summary.call_count, 2)
            self.assertEqual(cli_scan.call_count, 2)
            self.assertEqual(service_wired.call_count, 2)
            self.assertEqual(path_state.call_count, 2)


class LogLockTests(unittest.TestCase):
    def test_append_log_is_serialized_across_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "app.log"
            workers = 8
            per_worker = 25
            barrier = threading.Barrier(workers)
            errors: list[BaseException] = []

            def write(worker: int) -> None:
                try:
                    barrier.wait(timeout=10)
                    for index in range(per_worker):
                        ouc_common.append_log(log, f"worker={worker} index={index}")
                except BaseException as exc:  # pragma: no cover - diagnostic path
                    errors.append(exc)

            threads = [
                threading.Thread(target=write, args=(worker,))
                for worker in range(workers)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)

            self.assertEqual(errors, [])
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), workers * per_worker)
            for worker in range(workers):
                for index in range(per_worker):
                    needle = f"worker={worker} index={index}"
                    self.assertTrue(any(needle in line for line in lines), needle)

    def test_append_log_rotates_before_appending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "app.log"
            log.write_text("x" * 200, encoding="utf-8")
            ouc_common.append_log(log, "fresh message", max_bytes=100)
            backup = Path(tmp) / "app.log.1"
            self.assertTrue(backup.is_file())
            self.assertEqual(backup.read_text(encoding="utf-8"), "x" * 200)
            self.assertIn("fresh message", log.read_text(encoding="utf-8"))

    def test_account_pool_uses_clean_child_environment(self) -> None:
        proc = SimpleNamespace(returncode=0, stdout="[]", stderr="")
        polluted = {
            "PATH": os.path.dirname(os.path.abspath(tempfile.gettempdir())),
            "_PYI_ARCHIVE_FILE": r"D:\Project\Switchback.exe",
            "_PYI_APPLICATION_HOME_DIR": "C:/Temp/_MEI00004f942",
            "_MEIPASS2": "C:/Temp/_MEI00004f942",
            "KEEP_ME": "yes",
        }
        with mock.patch.dict(os.environ, polluted, clear=True), mock.patch.object(
            account_pool, "find_opencode_cli", return_value="opencode.exe"
        ), mock.patch.object(
            account_pool.subprocess, "run", return_value=proc
        ) as run:
            result = account_pool._run(["export"], 5.0)

        self.assertIs(result, proc)
        kwargs = run.call_args.kwargs
        env = kwargs["env"]
        self.assertEqual(env["KEEP_ME"], "yes")
        self.assertNotIn("_PYI_ARCHIVE_FILE", env)
        self.assertNotIn("_PYI_APPLICATION_HOME_DIR", env)
        self.assertNotIn("_MEIPASS2", env)
        self.assertEqual(kwargs["creationflags"], ouc_common.CREATE_NO_WINDOW)


if __name__ == "__main__":
    unittest.main()
