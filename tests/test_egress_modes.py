"""Egress modes must leave each other alone.

Two reports drive this: "WARP keeps turning itself off", and "any route other
than WARP does nothing". The first was the lane moving the saved mode to Tor
and never handing it back; the second was a live WARP TUN tunnel swallowing the
Tor and proxy connections underneath it.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import ouc_common
import proxy_chain
import warp_keeper


class WarpOpModeTests(unittest.TestCase):
    def test_tor_and_custom_need_the_proxy_operating_mode(self) -> None:
        for mode in ("tor", "custom"):
            for scope in ("tun", "isolated"):
                self.assertEqual(proxy_chain.warp_op_mode_for(mode, scope), "proxy")

    def test_warp_rides_tun_or_proxy_by_scope(self) -> None:
        self.assertEqual(proxy_chain.warp_op_mode_for("warp", "tun"), "warp")
        self.assertEqual(proxy_chain.warp_op_mode_for("warp", "isolated"), "proxy")
        self.assertEqual(proxy_chain.warp_op_mode_for("clean", "tun"), "warp")


class ApplyWarpTests(unittest.TestCase):
    def test_tor_parks_a_live_tunnel_in_proxy_mode(self) -> None:
        with mock.patch.object(
            ouc_common, "find_warp_cli", return_value="warp-cli"
        ), mock.patch.object(
            ouc_common, "ensure_warp_mode"
        ) as ensure, mock.patch.object(
            ouc_common, "warp_status", return_value=(True, "warp", "")
        ), mock.patch.object(ouc_common, "run_warp") as run:
            status = proxy_chain.apply_warp_for_egress("tor", "tun", warp_bin="warp-cli")

        self.assertEqual(status, "connected")
        ensure.assert_called_once_with("warp-cli", "isolated")
        run.assert_not_called()

    def test_tor_does_not_dial_warp_when_it_is_down(self) -> None:
        with mock.patch.object(
            ouc_common, "ensure_warp_mode"
        ), mock.patch.object(
            ouc_common, "warp_status", return_value=(False, "", "Disconnected")
        ), mock.patch.object(ouc_common, "run_warp") as run:
            status = proxy_chain.apply_warp_for_egress("tor", "tun", warp_bin="warp-cli")

        self.assertEqual(status, "off")
        run.assert_not_called()

    def test_warp_mode_connects_when_the_tunnel_is_down(self) -> None:
        with mock.patch.object(
            ouc_common, "ensure_warp_mode"
        ) as ensure, mock.patch.object(
            ouc_common, "ensure_warp_protocol"
        ), mock.patch.object(
            ouc_common, "warp_status", side_effect=[(False, "", "Disconnected"), (True, "warp", "")]
        ), mock.patch.object(ouc_common, "run_warp") as run:
            status = proxy_chain.apply_warp_for_egress("warp", "tun", warp_bin="warp-cli")

        self.assertEqual(status, "connected")
        ensure.assert_called_once_with("warp-cli", "tun")
        self.assertEqual(run.call_args.args[0], ["connect"])


class AutoTorMarkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.lane = Path(self._tmp.name)
        self._patches = [
            mock.patch.object(proxy_chain, "LANE_DIR", self.lane),
            mock.patch.object(warp_keeper, "KEEPER_LOG_FILE", self.lane / "keeper.log"),
            mock.patch.dict(os.environ, {"OUC_STRICT_PROXY": "0"}),
        ]
        for patch in self._patches:
            patch.start()
        warp_keeper._auto_tor_probe_at = 0.0

    def tearDown(self) -> None:
        for patch in self._patches:
            patch.stop()
        self._tmp.cleanup()

    def _mark(self, source: str) -> None:
        (self.lane / "auto_tor.flag").write_text(
            json.dumps({"at": 1, "by": source}), encoding="utf-8"
        )

    def config(self) -> dict:
        return {
            "mode": "tor",
            "warp_scope": "tun",
            "custom_proxy": "127.0.0.1:10808",
            "custom_type": "socks5",
        }

    def test_the_hand_over_records_that_the_lane_moved_itself(self) -> None:
        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(
            proxy_chain, "get_egress_config", return_value={"mode": "warp"}
        ), mock.patch.object(proxy_chain, "set_egress_config"):
            self.assertTrue(proxy_chain.move_to_tor_if_ready("guard"))

        self.assertTrue(proxy_chain.auto_tor_active())
        self.assertEqual(proxy_chain.auto_tor_source(), "guard")

        proxy_chain.clear_auto_tor()
        self.assertFalse(proxy_chain.auto_tor_active())

    def test_the_keeper_takes_its_own_detour_back_when_warp_returns(self) -> None:
        self._mark("keeper")
        with mock.patch.object(
            warp_keeper, "ensure_connected", return_value=True
        ), mock.patch.object(
            proxy_chain, "get_egress_config", return_value=self.config()
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            mode = warp_keeper._return_to_warp_if_recovered("tor", "warp-cli", "tun")

        self.assertEqual(mode, "warp")
        self.assertEqual(save.call_args.args[0], "warp")
        self.assertFalse(proxy_chain.auto_tor_active())

    def test_the_guards_detour_is_left_for_the_user_to_undo(self) -> None:
        self._mark("guard")
        with mock.patch.object(
            warp_keeper, "ensure_connected", return_value=True
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            mode = warp_keeper._return_to_warp_if_recovered("tor", "warp-cli", "tun")

        self.assertEqual(mode, "tor")
        save.assert_not_called()
        self.assertTrue(proxy_chain.auto_tor_active())

    def test_a_route_the_user_picked_is_never_taken_back(self) -> None:
        with mock.patch.object(
            warp_keeper, "ensure_connected", return_value=True
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            mode = warp_keeper._return_to_warp_if_recovered("tor", "warp-cli", "tun")

        self.assertEqual(mode, "tor")
        save.assert_not_called()

    def test_warp_is_parked_while_a_tor_route_is_live(self) -> None:
        with mock.patch.object(
            proxy_chain, "apply_warp_for_egress", return_value="connected"
        ) as apply:
            warp_keeper._keep_warp_out_of_the_way("tor", "tun", "warp-cli")

        apply.assert_called_once_with("tor", "tun", warp_bin="warp-cli")

    def test_the_keeper_leaves_warp_alone_until_the_probe_window_passes(self) -> None:
        self._mark("keeper")
        with mock.patch.object(
            warp_keeper, "ensure_connected", return_value=True
        ) as connect, mock.patch.object(proxy_chain, "set_egress_config"):
            warp_keeper._return_to_warp_if_recovered("tor", "warp-cli", "tun")
            warp_keeper._return_to_warp_if_recovered("tor", "warp-cli", "tun")

        self.assertEqual(connect.call_count, 1)


if __name__ == "__main__":
    unittest.main()
