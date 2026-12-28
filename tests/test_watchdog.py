"""Watchdog decisions: bring a dead worker back, leave a healthy one alone."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import ouc_watchdog


class WatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.log_file = base / "watchdog.log"
        self.hb = base / "heartbeat.txt"
        self.hb.write_text(str(int(time.time())), encoding="utf-8")
        self.worker = {
            "name": "guard",
            "script": "zen_guard.py",
            "mutex": "OpencodeUnlimitedGuard",
            "task": "OpencodeUnlimited-Guard",
            "heartbeat": self.hb,
        }
        self._patches = [
            mock.patch.object(ouc_watchdog, "WATCHDOG_LOG_FILE", self.log_file),
            mock.patch.object(ouc_watchdog, "task_enabled", return_value=True),
            mock.patch.object(ouc_watchdog, "_start_task", return_value=True),
            mock.patch.object(ouc_watchdog, "_kill_script", return_value=1),
            mock.patch.object(ouc_watchdog, "time"),
        ]
        self.mocks = [p.start() for p in self._patches]
        self.time = self.mocks[4]
        self.time.time.return_value = time.time()
        self.time.sleep.return_value = None

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def test_running_worker_with_a_fresh_heartbeat_is_left_alone(self) -> None:
        with mock.patch.object(ouc_watchdog, "is_mutex_held", return_value=True):
            self.assertEqual(ouc_watchdog.check(self.worker), "")
        ouc_watchdog._start_task.assert_not_called()
        ouc_watchdog._kill_script.assert_not_called()

    def test_dead_worker_is_started(self) -> None:
        with mock.patch.object(ouc_watchdog, "is_mutex_held", return_value=False):
            action = ouc_watchdog.check(self.worker)

        self.assertIn("started guard", action)
        ouc_watchdog._start_task.assert_called_once_with("OpencodeUnlimited-Guard")
        ouc_watchdog._kill_script.assert_not_called()

    def test_wedged_worker_is_killed_then_started(self) -> None:
        stamp = time.time() - ouc_watchdog.STALE_SECONDS - 60
        import os

        os.utime(self.hb, (stamp, stamp))

        with mock.patch.object(ouc_watchdog, "is_mutex_held", return_value=True):
            action = ouc_watchdog.check(self.worker)

        self.assertIn("restarted guard", action)
        ouc_watchdog._kill_script.assert_called_once_with("zen_guard.py")
        ouc_watchdog._start_task.assert_called_once_with("OpencodeUnlimited-Guard")

    def test_disabled_task_is_never_started(self) -> None:
        with mock.patch.object(ouc_watchdog, "task_enabled", return_value=False):
            self.assertEqual(ouc_watchdog.check(self.worker), "")
        ouc_watchdog._start_task.assert_not_called()

    def test_missing_heartbeat_on_a_running_worker_triggers_restart(self) -> None:
        self.hb.unlink()
        with mock.patch.object(ouc_watchdog, "is_mutex_held", return_value=True):
            action = ouc_watchdog.check(self.worker)

        self.assertIn("restarted guard after no heartbeat", action)
        self.assertIn("failed", action)
        ouc_watchdog._kill_script.assert_called_once_with("zen_guard.py")
        ouc_watchdog._start_task.assert_called_once_with("OpencodeUnlimited-Guard")

    def test_a_started_worker_must_prove_mutex_and_heartbeat(self) -> None:
        with mock.patch.object(
            ouc_watchdog, "is_mutex_held", side_effect=[False, True]
        ):
            action = ouc_watchdog.check(self.worker)

        self.assertEqual(action, "started guard (not running): ok")
        ouc_watchdog._start_task.assert_called_once_with("OpencodeUnlimited-Guard")

    def test_a_start_without_mutex_or_fresh_heartbeat_is_reported_as_failed(
        self,
    ) -> None:
        with mock.patch.object(ouc_watchdog, "is_mutex_held", return_value=False):
            action = ouc_watchdog.check(self.worker)

        self.assertEqual(action, "started guard (not running): failed")

    def test_main_writes_one_line_per_action(self) -> None:
        with mock.patch.object(ouc_watchdog, "WORKERS", (self.worker,)), mock.patch.object(
            ouc_watchdog, "is_mutex_held", return_value=False
        ), mock.patch.object(ouc_watchdog, "ensure_dirs"):
            self.assertEqual(ouc_watchdog.main(), 0)

        text = self.log_file.read_text(encoding="utf-8")
        self.assertEqual(text.count("started guard"), 1)


class WatchdogKillScriptTests(unittest.TestCase):
    class _Proc:
        def __init__(self, pid: int, cmdline: list[str], name: str = "pythonw.exe"):
            self.pid = pid
            self.info = {"pid": pid, "name": name, "cmdline": cmdline}
            self.killed = False

        def kill(self) -> None:
            self.killed = True

    def test_only_structured_worker_script_or_flag_matches_are_killed(self) -> None:
        procs = [
            self._Proc(1, ["pythonw.exe", r"C:\tmp\not_zen_guard.py"]),
            self._Proc(2, ["pythonw.exe", r"C:\tmp\opencode-unlimited\scripts\other.py"]),
            self._Proc(3, ["pythonw.exe", r"C:\tmp\opencode-unlimited\scripts\zen_guard.py.bak"]),
            self._Proc(4, ["python.exe", "--worker", "guard-extra"]),
            self._Proc(5, ["python.exe", "--worker", "keeper"]),
            self._Proc(
                6,
                [
                    "python.exe",
                    "-c",
                    r"print('C:\Users\x\AppData\Local\opencode-unlimited\scripts\zen_guard.py --worker guard')",
                ],
            ),
            self._Proc(
                7,
                [r"C:\Users\x\AppData\Local\opencode-unlimited\scripts\zen_guard.py"],
                name="notepad.exe",
            ),
            self._Proc(
                8,
                [
                    "python.exe",
                    r"C:/Users/X/AppData/Local/opencode-unlimited/scripts/ZEN_GUARD.PY",
                ],
            ),
            self._Proc(9, ["python.exe", "--worker", "guard"]),
            self._Proc(10, ["pythonw.exe", "--worker=guard"]),
        ]
        fake_psutil = mock.Mock()
        fake_psutil.process_iter.return_value = procs
        with mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
            killed = ouc_watchdog._kill_script("zen_guard.py")

        self.assertEqual(killed, 3)
        killed_pids = [p.pid for p in procs if p.killed]
        self.assertEqual(killed_pids, [8, 9, 10])


class WatchdogStopFlagTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.flag = base / "workers_off.flag"
        self.log_file = base / "watchdog.log"
        self.hb = base / "heartbeat.txt"
        self.hb.write_text(str(int(time.time())), encoding="utf-8")
        self.worker = {
            "name": "guard",
            "script": "zen_guard.py",
            "mutex": "OpencodeUnlimitedGuard",
            "task": "OpencodeUnlimited-Guard",
            "heartbeat": self.hb,
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_stop_flag_suppresses_recovery_even_for_a_dead_worker(self) -> None:
        self.flag.write_text("1700000000", encoding="ascii")
        with mock.patch.object(
            ouc_watchdog, "WORKERS_OFF_FILE", self.flag
        ), mock.patch.object(
            ouc_watchdog, "task_enabled", return_value=True
        ), mock.patch.object(
            ouc_watchdog, "_start_task", return_value=True
        ) as start, mock.patch.object(
            ouc_watchdog, "is_mutex_held", return_value=False
        ):
            action = ouc_watchdog.check(self.worker)

        self.assertEqual(action, "")
        start.assert_not_called()

    def test_main_writes_nothing_while_lane_is_stopped(self) -> None:
        self.flag.write_text("1700000000", encoding="ascii")
        with mock.patch.object(
            ouc_watchdog, "WORKERS_OFF_FILE", self.flag
        ), mock.patch.object(
            ouc_watchdog, "WATCHDOG_LOG_FILE", self.log_file
        ), mock.patch.object(
            ouc_watchdog, "WORKERS", (self.worker,)
        ), mock.patch.object(
            ouc_watchdog, "ensure_dirs"
        ), mock.patch.object(
            ouc_watchdog, "is_mutex_held", return_value=False
        ), mock.patch.object(
            ouc_watchdog, "_start_task", return_value=True
        ) as start:
            self.assertEqual(ouc_watchdog.main(), 0)

        start.assert_not_called()
        self.assertFalse(self.log_file.exists())

    def test_clearing_the_stop_flag_allows_recovery_again(self) -> None:
        with mock.patch.object(
            ouc_watchdog, "WORKERS_OFF_FILE", self.flag
        ), mock.patch.object(
            ouc_watchdog, "task_enabled", return_value=True
        ), mock.patch.object(
            ouc_watchdog, "_start_task", return_value=True
        ) as start, mock.patch.object(
            ouc_watchdog, "is_mutex_held", return_value=False
        ):
            action = ouc_watchdog.check(self.worker)

        self.assertIn("started guard", action)
        start.assert_called_once_with("OpencodeUnlimited-Guard")


if __name__ == "__main__":
    unittest.main()
