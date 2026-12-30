"""Tests for transactional apply/rollback, workers, health, helper, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import updater_fixtures as fx
from updater_fixtures import TEST_KEYS, TEST_KEY_ID

import ouc_common
import updater
import versioning


class ApplyRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.install = fx.make_install(self.tmp)
        self.paths = self.install.paths
        self.release = fx.make_release(self.tmp, version="6.0.1")
        self.state = fx.stage_from_release(
            self.paths, self.release, installed_version="6.0.0"
        )
        self.manifest = updater.read_apply_manifest(
            self.state, public_keys=TEST_KEYS
        )[0]

    def _apply(self, checker=None, **kwargs):
        kwargs.setdefault("parent_pid", 0)
        kwargs.setdefault("relaunch", False)
        kwargs.setdefault("health_checker", checker or (lambda *args: True))
        kwargs.setdefault("manage_workers", False)
        kwargs.setdefault("public_keys", TEST_KEYS)
        return updater.apply_staged_update(self.paths, **kwargs)

    def test_apply_commits_bundle_and_writes_installed_identity(self) -> None:
        seen: dict[str, object] = {}

        def checker(exe_path, manifest, paths, token):
            seen["exe"] = Path(exe_path)
            seen["version"] = manifest.version_text
            seen["token"] = token
            seen["state_during_check"] = updater.read_update_state(self.paths)["status"]
            seen["health_token_during_check"] = updater.read_update_state(self.paths)[
                "health_token"
            ]
            return True

        result = self._apply(checker)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], "committed")
        self.assertEqual(result["target_version"], "6.0.1")
        self.assertEqual(result["previous_version"], "6.0.0")
        self.assertIn("Updated to Switchback 6.0.1", result["message"])

        self.assertEqual(seen["exe"], self.install.dest / "Switchback.exe")
        self.assertEqual(seen["version"], "6.0.1")
        self.assertEqual(seen["state_during_check"], "pending_health")
        self.assertEqual(seen["token"], seen["health_token_during_check"])
        self.assertRegex(str(seen["token"]), r"^[0-9a-f]{32}$")

        dest = self.install.dest
        self.assertEqual((dest / "Switchback.exe").read_bytes(), fx.NEW_EXE)
        self.assertEqual((dest / "VERSION").read_text(encoding="utf-8"), "6.0.1\n")
        self.assertEqual(
            json.loads((dest / "build_info.json").read_text(encoding="utf-8"))["version"],
            "6.0.1",
        )
        self.assertEqual(
            (dest / "scripts" / "VERSION").read_text(encoding="utf-8"), "6.0.1\n"
        )
        self.assertEqual(
            (dest / "scripts" / "updater.py").read_bytes(), b"# updater\n"
        )
        self.assertEqual(
            (dest / "scripts" / "old_only.py").exists(), False
        )
        installed = versioning.read_installed_info(dest / "installed.json")
        self.assertIsNotNone(installed)
        self.assertEqual(str(installed.version), "6.0.1")
        self.assertEqual(installed.channel, "stable")
        self.assertEqual(installed.state_schema, 1)
        self.assertEqual(installed.source, "updater")
        self.assertEqual(installed.executable, str(dest / "Switchback.exe"))
        self.assertEqual(installed.executable_sha256, fx.sha256_hex(fx.NEW_EXE))
        self.assertGreater(installed.installed_at, 0)

        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "committed")
        self.assertEqual(state["target_version"], "6.0.1")
        self.assertEqual(state["previous_version"], "6.0.0")
        self.assertEqual(state["available_version"], "")
        self.assertIsNone(state["available"])
        self.assertEqual(state["staged_dir"], "")
        self.assertEqual(state["last_error"], "")
        self.assertEqual(state["apply_token"], "")
        self.assertEqual(state["health_token"], "")
        self.assertEqual(state["helper_pid"], 0)
        transitions = [entry["to"] for entry in state["history"]]
        for expected in ("downloading", "staged", "applying", "pending_health", "committed"):
            self.assertIn(expected, transitions)
        self.assertLess(transitions.index("applying"), transitions.index("pending_health"))
        self.assertLess(transitions.index("pending_health"), transitions.index("committed"))
        self.assertEqual(list(self.paths.backup_root.glob("*")), [])
        self.assertEqual(list(self.paths.staging_root.glob("*")), [])
        self.assertEqual(list(self.paths.downloads_dir.glob("*")), [])
        self.assertFalse(paths_has_any(self.paths.health_file))
        log_text = self.paths.log_file.read_text(encoding="utf-8")
        self.assertIn("committed update 6.0.1", log_text)

    def test_apply_without_staged_update_is_rejected(self) -> None:
        fresh = fx.temp_dir(self)
        paths = updater.UpdatePaths(dest_dir=fresh / "dest", lane_dir=fresh / "lane")
        result = updater.apply_staged_update(
            paths, parent_pid=0, relaunch=False, manage_workers=False
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "idle")
        self.assertIn("no staged update to apply", result["message"])
        self.assertEqual(updater.read_update_state(paths)["status"], "idle")

    def test_health_check_failure_rolls_back_the_whole_bundle(self) -> None:
        old_scripts = fx.snapshot_tree(self.install.scripts)
        old_exe = (self.install.dest / "Switchback.exe").read_bytes()

        result = self._apply(lambda *args: False)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["restored"])
        self.assertIn("rolled back", result["message"])
        self.assertIn("health check", result["message"])

        self.assertEqual((self.install.dest / "Switchback.exe").read_bytes(), old_exe)
        self.assertEqual(
            (self.install.dest / "VERSION").read_text(encoding="utf-8"), "6.0.0\n"
        )
        self.assertEqual(
            json.loads((self.install.dest / "build_info.json").read_text(encoding="utf-8"))[
                "version"
            ],
            "6.0.0",
        )
        self.assertEqual(fx.snapshot_tree(self.install.scripts), old_scripts)
        self.assertEqual(
            (self.install.dest / "installed.json").read_bytes(),
            self.install.old_installed_bytes,
        )
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "rolled_back")
        self.assertEqual(state["target_version"], "6.0.1")
        self.assertEqual(state["previous_version"], "6.0.0")
        self.assertIn("health check", state["last_error"])
        self.assertEqual(state["apply_token"], "")
        self.assertEqual(state["health_token"], "")
        self.assertEqual(list(self.paths.backup_root.glob("*")), [])
        self.assertEqual(list(self.paths.staging_root.glob("*")), [])
        transitions = [entry["to"] for entry in state["history"]]
        self.assertIn("pending_health", transitions)
        self.assertIn("rolled_back", transitions)
        self.assertNotIn("committed", transitions)
        self.assertIn(
            "rolled back to 6.0.0",
            self.paths.log_file.read_text(encoding="utf-8"),
        )

    def test_swap_failure_before_health_also_rolls_back(self) -> None:
        with mock.patch.object(
            updater, "_swap_bundle", side_effect=updater.ApplyError("swap boom")
        ):
            result = self._apply(lambda *args: True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["restored"])
        self.assertIn("swap boom", result["message"])
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.OLD_EXE
        )
        self.assertEqual(
            (self.install.dest / "installed.json").read_bytes(),
            self.install.old_installed_bytes,
        )

    def test_failed_rollback_marks_update_failed(self) -> None:
        with mock.patch.object(
            updater, "_restore_backup", side_effect=updater.ApplyError("disk gone")
        ):
            result = self._apply(lambda *args: False)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["restored"])
        self.assertIn("rollback failed", result["message"])
        self.assertIn("disk gone", result["message"])
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertIn("rollback failed", state["last_error"])
        # The swap happened, and the backup could not be restored.
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.NEW_EXE
        )

    def test_tampered_staged_file_blocks_apply(self) -> None:
        staged = Path(self.state["staged_dir"])
        (staged / "scripts" / "updater.py").write_bytes(b"# evil\n")
        result = self._apply()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "failed")
        self.assertIn("failed verification", result["message"])
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.OLD_EXE
        )
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertEqual(state["staged_dir"], "")
        self.assertIsNone(state["manifest"])

    def test_apply_token_mismatch_and_recovery(self) -> None:
        updater.transition_state(
            self.paths, status="applying", apply_token="real-token", log=False
        )
        result = self._apply(token="wrong-token")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "applying")
        self.assertIn("token does not match", result["message"])
        self.assertEqual(
            updater.read_update_state(self.paths)["status"], "applying"
        )
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.OLD_EXE
        )

        result = self._apply(token="real-token")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], "committed")
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.NEW_EXE
        )

    def test_apply_returns_to_staged_when_parent_does_not_exit(self) -> None:
        with mock.patch.object(
            updater, "_wait_for_parent_exit", return_value=False
        ) as wait:
            result = self._apply(parent_pid=999, wait_timeout=0.25)
        wait.assert_called_once_with(999, 0.25)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "staged")
        self.assertIn("Timed out waiting", result["message"])
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "staged")
        self.assertEqual(state["apply_token"], "")
        self.assertEqual(state["helper_pid"], 0)
        self.assertTrue(Path(state["staged_dir"]).is_dir())
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.OLD_EXE
        )

    def test_apply_rejects_incompatible_staged_release(self) -> None:
        updater.transition_state(self.paths, current_version="6.0.1", log=False)
        result = self._apply()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "failed")
        self.assertIn("no longer compatible", result["message"])
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.OLD_EXE
        )
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertIsNone(state["manifest"])
        self.assertEqual(state["manifest_raw"], "")

    def test_apply_manages_workers_only_when_enabled(self) -> None:
        snapshot = {"flag_existed": False, "tasks": {}}
        with mock.patch.object(
            updater, "_snapshot_and_pause_workers", return_value=snapshot
        ) as pause, mock.patch.object(updater, "_restore_workers") as restore:
            result = self._apply(manage_workers=True)
        self.assertTrue(result["ok"], result)
        pause.assert_called_once_with(self.paths)
        restore.assert_called_once_with(self.paths, snapshot)

        # Rollback path restores workers as well.
        second = fx.make_install(self.tmp / "second")
        release = fx.make_release(self.tmp, version="6.0.2")
        fx.stage_from_release(second.paths, release, installed_version="6.0.0")
        with mock.patch.object(
            updater, "_snapshot_and_pause_workers", return_value=snapshot
        ) as pause, mock.patch.object(updater, "_restore_workers") as restore:
            result = updater.apply_staged_update(
                second.paths,
                parent_pid=0,
                relaunch=False,
                health_checker=lambda *args: False,
                manage_workers=True,
                public_keys=TEST_KEYS,
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "rolled_back")
        pause.assert_called_once_with(second.paths)
        restore.assert_called_once_with(second.paths, snapshot)

    def test_apply_runs_filesystem_commit_under_apply_lock(self) -> None:
        # Holding the apply lock must make a second apply report busy instead
        # of racing the swap. The same reentrant lock is used inside apply.
        lock_file = self.paths.apply_lock_file
        with mock.patch.object(
            updater, "file_lock", side_effect=TimeoutError("locked")
        ):
            result = updater.apply_staged_update(
                self.paths, parent_pid=0, relaunch=False, manage_workers=False
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "busy")
        self.assertIn("another update apply is already running", result["message"])
        self.assertFalse(lock_file.exists())
        self.assertEqual(
            (self.install.dest / "Switchback.exe").read_bytes(), fx.OLD_EXE
        )


def paths_has_any(path: Path) -> bool:
    return path.exists()


class WorkerManagementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.paths = updater.UpdatePaths(
            dest_dir=self.tmp / "dest", lane_dir=self.tmp / "lane"
        )
        self.paths.dest_dir.mkdir(parents=True, exist_ok=True)
        self.paths.lane_dir.mkdir(parents=True, exist_ok=True)
        self.tasks = (ouc_common.TASK_KEEPER, ouc_common.TASK_GUARD, ouc_common.TASK_WATCHDOG)

    def test_snapshot_pauses_and_restore_resumes_workers(self) -> None:
        calls: list[list[str]] = []

        def fake_run(args, timeout=15.0):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "task_exists", return_value=True), \
             mock.patch.object(updater, "task_enabled", return_value=True), \
             mock.patch.object(updater, "run_hidden", side_effect=fake_run), \
             mock.patch.object(
                 updater, "_terminate_worker_processes",
                 return_value={"keeper": 1, "guard": 0, "watchdog": 2},
             ):
            snapshot = updater._snapshot_and_pause_workers(self.paths)

        self.assertFalse(snapshot["flag_existed"])
        self.assertTrue(snapshot["flag_created"])
        self.assertEqual(snapshot["running_roles"], ["keeper", "watchdog"])
        self.assertTrue(self.paths.workers_off_file.is_file())
        self.assertEqual(len(calls), 3)
        disabled = set()
        for call in calls:
            self.assertIn("/Change", call)
            self.assertIn("/DISABLE", call)
            disabled.add(call[call.index("/TN") + 1])
        self.assertEqual(disabled, set(self.tasks))

        restore_calls: list[list[str]] = []

        def fake_restore_run(args, timeout=15.0):
            restore_calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "run_hidden", side_effect=fake_restore_run), \
             mock.patch.object(updater, "_start_worker_direct") as direct:
            updater._restore_workers(self.paths, snapshot)

        self.assertFalse(self.paths.workers_off_file.exists())
        enabled = set()
        started = set()
        for call in restore_calls:
            if "/ENABLE" in call:
                enabled.add(call[call.index("/TN") + 1])
            if "/Run" in call:
                started.add(call[call.index("/TN") + 1])
        self.assertEqual(enabled, set(self.tasks))
        self.assertEqual(started, set(self.tasks))
        direct.assert_not_called()

    def test_restore_falls_back_to_direct_worker_start(self) -> None:
        snapshot = {
            "flag_existed": False,
            "flag_created": True,
            "tasks": {
                name: {"exists": True, "enabled": True} for name in self.tasks
            },
            "running_roles": ["keeper"],
        }
        self.paths.workers_off_file.write_text("temp", encoding="ascii")
        calls: list[list[str]] = []

        def fake_run(args, timeout=15.0):
            calls.append(list(args))
            rc = 1 if "/Run" in args else 0
            return SimpleNamespace(returncode=rc, stdout="", stderr="")

        started: list[str] = []
        with mock.patch.object(updater, "run_hidden", side_effect=fake_run), \
             mock.patch.object(
                 updater, "_start_worker_direct",
                 side_effect=lambda paths, role: started.append(role) or True,
             ) as direct:
            updater._restore_workers(self.paths, snapshot)
        self.assertFalse(self.paths.workers_off_file.exists())
        self.assertEqual(sorted(started), ["guard", "keeper", "watchdog"])
        self.assertEqual(direct.call_count, 3)
        self.assertEqual(sum(1 for call in calls if "/ENABLE" in call), 3)
        self.assertEqual(sum(1 for call in calls if "/Run" in call), 3)

    def test_preexisting_workers_off_flag_is_preserved_and_blocks_autostart(self) -> None:
        self.paths.workers_off_file.write_text("manual-stop\n", encoding="utf-8")
        calls: list[list[str]] = []

        def fake_run(args, timeout=15.0):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "task_exists", return_value=True), \
             mock.patch.object(updater, "task_enabled", return_value=True), \
             mock.patch.object(updater, "run_hidden", side_effect=fake_run), \
             mock.patch.object(updater, "_terminate_worker_processes", return_value={}):
            snapshot = updater._snapshot_and_pause_workers(self.paths)

        self.assertTrue(snapshot["flag_existed"])
        self.assertFalse(snapshot["flag_created"])
        self.assertEqual(snapshot["flag_content"], "manual-stop\n")
        self.assertEqual(
            self.paths.workers_off_file.read_text(encoding="utf-8"), "manual-stop\n"
        )
        self.assertEqual(len(calls), 3)

        # Even if something removed the flag during the update, restore puts the
        # user's intentional stop marker back and does not start workers.
        self.paths.workers_off_file.unlink()
        restore_calls: list[list[str]] = []

        def fake_restore_run(args, timeout=15.0):
            restore_calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "run_hidden", side_effect=fake_restore_run), \
             mock.patch.object(updater, "_start_worker_direct") as direct:
            updater._restore_workers(self.paths, snapshot)

        self.assertEqual(
            self.paths.workers_off_file.read_text(encoding="utf-8"), "manual-stop\n"
        )
        self.assertFalse(any("/Run" in call for call in restore_calls))
        direct.assert_not_called()
        enabled = [call for call in restore_calls if "/ENABLE" in call]
        self.assertEqual(len(enabled), 3)

    def test_disabled_task_stays_disabled_and_restore_ignores_missing_snapshot(self) -> None:
        calls: list[list[str]] = []

        def fake_run(args, timeout=15.0):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "task_exists", return_value=True), \
             mock.patch.object(
                 updater, "task_enabled",
                 side_effect=lambda name: name != ouc_common.TASK_GUARD,
             ), \
             mock.patch.object(updater, "run_hidden", side_effect=fake_run), \
             mock.patch.object(updater, "_terminate_worker_processes", return_value={}):
            snapshot = updater._snapshot_and_pause_workers(self.paths)
        self.assertFalse(snapshot["tasks"][ouc_common.TASK_GUARD]["enabled"])
        disabled = {call[call.index("/TN") + 1] for call in calls}
        self.assertEqual(disabled, {ouc_common.TASK_KEEPER, ouc_common.TASK_WATCHDOG})

        restore_calls: list[list[str]] = []

        def fake_restore_run(args, timeout=15.0):
            restore_calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "run_hidden", side_effect=fake_restore_run):
            updater._restore_workers(self.paths, snapshot)
        touched = {call[call.index("/TN") + 1] for call in restore_calls}
        self.assertEqual(touched, {ouc_common.TASK_KEEPER, ouc_common.TASK_WATCHDOG})

        updater._restore_workers(self.paths, None)
        self.paths.workers_off_file.unlink(missing_ok=True)
        self.paths.workers_off_file.write_text("x", encoding="ascii")
        updater._restore_workers(self.paths, None)
        self.assertTrue(self.paths.workers_off_file.is_file())

    def test_worker_snapshot_survives_task_query_errors(self) -> None:
        def fake_run(args, timeout=15.0):
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(updater, "task_exists", side_effect=RuntimeError("no schtasks")), \
             mock.patch.object(updater, "task_enabled", side_effect=RuntimeError("no schtasks")), \
             mock.patch.object(updater, "run_hidden", side_effect=fake_run), \
             mock.patch.object(updater, "_terminate_worker_processes", return_value={}):
            snapshot = updater._snapshot_and_pause_workers(self.paths)
        self.assertTrue(snapshot["flag_created"])
        self.assertEqual(
            snapshot["tasks"][ouc_common.TASK_KEEPER], {"exists": False, "enabled": False}
        )
        with mock.patch.object(updater, "run_hidden", side_effect=fake_run):
            updater._restore_workers(self.paths, snapshot)
        self.assertFalse(self.paths.workers_off_file.exists())

    def test_worker_role_from_cmdline(self) -> None:
        scripts = Path(r"C:\Users\x\AppData\Local\opencode-unlimited\scripts")
        cases = [
            ([sys.executable, str(scripts / "warp_keeper.py")], "keeper"),
            ([sys.executable, str(scripts / "zen_guard.py"), "--loop"], "guard"),
            (["Switchback.exe", "--worker", "keeper"], "keeper"),
            (["Switchback.exe", "--worker=guard"], "guard"),
            (["python.exe", "--worker", "watchdog"], "watchdog"),
            (["python.exe", r"C:\x\opencode-unlimited\scripts\ouc_watchdog.py"], "watchdog"),
            (["python.exe", r"C:\elsewhere\warp_keeper.py"], None),
            (["python.exe", "--worker", "other"], None),
            ([], None),
        ]
        for cmdline, expected in cases:
            with self.subTest(cmdline=cmdline):
                self.assertEqual(
                    updater._worker_role_from_cmdline(cmdline, scripts), expected
                )

    def test_terminate_worker_processes_only_stops_known_workers(self) -> None:
        class FakeProc:
            def __init__(self, pid, cmdline):
                self.info = {"pid": pid, "name": "python.exe", "cmdline": list(cmdline)}
                self.terminated = 0
                self.killed = 0
                self.waited = 0

            def terminate(self):
                self.terminated += 1

            def kill(self):
                self.killed += 1

            def wait(self, timeout=None):
                self.waited += 1

        class StubbornProc(FakeProc):
            def terminate(self):
                self.terminated += 1
                raise RuntimeError("access denied")

        scripts = self.paths.scripts_dir
        me = FakeProc(os.getpid(), [sys.executable, str(scripts / "warp_keeper.py")])
        keeper = FakeProc(101, [sys.executable, "--worker", "keeper"])
        guard = FakeProc(102, ["python.exe", r"C:\x\opencode-unlimited\scripts\zen_guard.py"])
        stubborn = StubbornProc(
            103, ["python.exe", r"C:\x\opencode-unlimited\scripts\ouc_watchdog.py"]
        )
        other = FakeProc(104, ["python.exe", "unrelated.py"])
        fake_psutil = SimpleNamespace(
            process_iter=lambda attrs=None: iter([me, keeper, guard, stubborn, other])
        )
        with mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
            counts = updater._terminate_worker_processes(self.paths)
        self.assertEqual(counts, {"keeper": 1, "guard": 1, "watchdog": 1})
        self.assertEqual(me.terminated, 0)
        self.assertEqual(other.terminated, 0)
        self.assertEqual(keeper.terminated, 1)
        self.assertEqual(guard.terminated, 1)
        self.assertEqual(stubborn.killed, 1)
        self.assertEqual(stubborn.terminated, 1)

        with mock.patch.dict(sys.modules, {"psutil": None}):
            counts = updater._terminate_worker_processes(self.paths)
        self.assertEqual(counts, {"keeper": 0, "guard": 0, "watchdog": 0})


class HealthCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.paths = updater.UpdatePaths(
            dest_dir=self.tmp / "dest", lane_dir=self.tmp / "lane"
        )
        build = versioning.current_build_info().to_dict()
        self.paths.scripts_dir.mkdir(parents=True, exist_ok=True)
        (self.paths.scripts_dir / "build_info.json").write_text(
            json.dumps(build, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    def _read_health(self) -> dict:
        return json.loads(self.paths.health_file.read_text(encoding="utf-8"))

    def test_run_health_stamp_ok_and_error_paths(self) -> None:
        version = versioning.APP_VERSION
        rc = updater.run_health_stamp(version, "Tok_123-abc", self.paths)
        self.assertEqual(rc, 0)
        payload = self._read_health()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["version"], version)
        self.assertEqual(payload["expected_version"], version)
        self.assertEqual(payload["token"], "Tok_123-abc")
        self.assertEqual(payload["scripts_version"], version)
        self.assertEqual(payload["channel"], versioning.APP_CHANNEL)
        self.assertEqual(payload["state_schema"], versioning.APP_STATE_SCHEMA)
        self.assertEqual(payload["pid"], os.getpid())
        self.assertEqual(payload["error"], "")

        rc = updater.run_health_stamp("9.9.9", "Tok_456-xyz", self.paths)
        self.assertEqual(rc, 1)
        payload = self._read_health()
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["expected_version"], "9.9.9")
        self.assertEqual(payload["token"], "Tok_456-xyz")
        self.assertIn("running version", payload["error"])

        rc = updater.run_health_stamp(version, "bad token!", self.paths)
        self.assertEqual(rc, 1)
        payload = self._read_health()
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["token"], "")
        self.assertIn("invalid health token", payload["error"])

        # Deployed scripts metadata must agree with the running build.
        script_build = versioning.current_build_info().to_dict()
        script_build["version"] = "9.9.9"
        (self.paths.scripts_dir / "build_info.json").write_text(
            json.dumps(script_build) + "\n", encoding="utf-8"
        )
        rc = updater.run_health_stamp(version, "Tok_valid", self.paths)
        self.assertEqual(rc, 1)
        payload = self._read_health()
        self.assertEqual(payload["status"], "failed")
        self.assertIn("deployed scripts build metadata does not match", payload["error"])

    def test_default_health_check_invokes_new_exe_and_validates_result(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        manifest, _key = updater.verify_and_parse_manifest(
            release.raw, release.sig, public_keys=TEST_KEYS
        )
        exe = self.paths.dest_dir / "Switchback.exe"
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_bytes(fx.NEW_EXE)

        captured: list[list[str]] = []

        def responder(cmd, **kwargs):
            captured.append(list(cmd))
            expected_version = cmd[cmd.index("--expected-version") + 1]
            token = cmd[cmd.index("--token") + 1]
            dest_dir = Path(cmd[cmd.index("--dest-dir") + 1])
            lane_dir = Path(cmd[cmd.index("--lane-dir") + 1])
            health = updater.UpdatePaths(dest_dir, lane_dir).health_file
            health.parent.mkdir(parents=True, exist_ok=True)
            health.write_text(
                json.dumps(
                    {
                        "status": "ok",
                        "version": expected_version,
                        "token": token,
                        "expected_version": expected_version,
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(updater.subprocess, "run", side_effect=responder) as run:
            ok = updater._default_health_check(exe, manifest, self.paths, "tok123")
        self.assertTrue(ok)
        self.assertEqual(run.call_count, 1)
        cmd = captured[0]
        self.assertEqual(cmd[0], str(exe))
        self.assertIn("--update-health", cmd)
        self.assertEqual(cmd[cmd.index("--expected-version") + 1], "6.0.1")
        self.assertEqual(cmd[cmd.index("--token") + 1], "tok123")
        self.assertEqual(cmd[cmd.index("--dest-dir") + 1], str(self.paths.dest_dir))
        self.assertEqual(cmd[cmd.index("--lane-dir") + 1], str(self.paths.lane_dir))

        # Non-zero exit code, missing result, mismatched token/version, timeout.
        with mock.patch.object(
            updater.subprocess, "run",
            return_value=subprocess.CompletedProcess(["x"], 1, "", "boom"),
        ):
            self.assertFalse(
                updater._default_health_check(exe, manifest, self.paths, "tok")
            )

        with mock.patch.object(
            updater.subprocess, "run",
            return_value=subprocess.CompletedProcess(["x"], 0, "", ""),
        ):
            self.assertFalse(
                updater._default_health_check(exe, manifest, self.paths, "tok")
            )

        def wrong_token(cmd, **kwargs):
            self.paths.health_file.write_text(
                json.dumps({"status": "ok", "version": "6.0.1", "token": "other"}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(updater.subprocess, "run", side_effect=wrong_token):
            self.assertFalse(
                updater._default_health_check(exe, manifest, self.paths, "tok")
            )

        def wrong_version(cmd, **kwargs):
            self.paths.health_file.write_text(
                json.dumps({"status": "ok", "version": "9.9.9", "token": "tok"}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(updater.subprocess, "run", side_effect=wrong_version):
            self.assertFalse(
                updater._default_health_check(exe, manifest, self.paths, "tok")
            )

        with mock.patch.object(
            updater.subprocess, "run",
            side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1),
        ):
            self.assertFalse(
                updater._default_health_check(exe, manifest, self.paths, "tok")
            )

        with mock.patch.object(updater.subprocess, "run") as run:
            self.assertFalse(
                updater._default_health_check(
                    self.paths.dest_dir / "missing.exe", manifest, self.paths, "tok"
                )
            )
            run.assert_not_called()

    def test_launch_executable_reports_failures(self) -> None:
        exe = self.tmp / "Switchback.exe"
        self.assertFalse(updater._launch_executable(exe, self.paths))
        exe.write_bytes(fx.NEW_EXE)
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            updater.os, "startfile", create=True
        ) as startfile:
            self.assertTrue(updater._launch_executable(exe, self.paths))
            startfile.assert_called_once_with(str(exe))
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            updater.os, "startfile", create=True, side_effect=OSError("no shell")
        ):
            self.assertFalse(updater._launch_executable(exe, self.paths))


class HelperSpawnAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.install = fx.make_install(self.tmp)
        self.paths = self.install.paths
        self.release = fx.make_release(self.tmp, version="6.0.1")
        self.state = fx.stage_from_release(
            self.paths, self.release, installed_version="6.0.0"
        )

    def test_spawn_apply_helper_dev_mode_hands_off_state(self) -> None:
        recorded: dict[str, object] = {}

        class FakeProc:
            pid = 4321

        def fake_popen(cmd, **kwargs):
            recorded["cmd"] = list(cmd)
            recorded["kwargs"] = kwargs
            return FakeProc()

        result = updater.spawn_apply_helper(
            self.paths,
            parent_pid=777,
            relaunch=False,
            public_keys=TEST_KEYS,
            popen=fake_popen,
        )
        self.assertTrue(result["ok"], result)
        self.assertRegex(result["token"], r"^[0-9a-f]{32}$")
        self.assertEqual(result["pid"], 4321)
        self.assertIn("Update helper started", result["message"])
        cmd = recorded["cmd"]
        self.assertEqual(cmd[0], sys.executable)
        self.assertEqual(cmd[1], str(Path(updater.__file__).resolve()))
        self.assertEqual(cmd[2], "--apply-update")
        self.assertEqual(cmd[cmd.index("--token") + 1], result["token"])
        self.assertEqual(cmd[cmd.index("--parent-pid") + 1], "777")
        self.assertEqual(cmd[cmd.index("--dest-dir") + 1], str(self.paths.dest_dir))
        self.assertEqual(cmd[cmd.index("--lane-dir") + 1], str(self.paths.lane_dir))
        self.assertIn("--no-relaunch", cmd)
        self.assertEqual(recorded["kwargs"]["cwd"], str(self.paths.updates_dir))
        self.assertIn("env", recorded["kwargs"])
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "applying")
        self.assertEqual(state["apply_token"], result["token"])
        self.assertEqual(state["message"], "Waiting for Switchback to close...")
        self.assertEqual(state["last_error"], "")
        self.assertTrue(self.paths.helper_dir.is_dir())
        self.assertEqual(list(self.paths.helper_dir.iterdir()), [])

    def test_spawn_apply_helper_frozen_copies_helper_exe(self) -> None:
        fake_exe = self.tmp / "downloaded-switchback.exe"
        fake_exe.write_bytes(b"FROZEN-EXE")
        recorded: dict[str, object] = {}

        class FakeProc:
            pid = 99

        def fake_popen(cmd, **kwargs):
            recorded["cmd"] = list(cmd)
            recorded["kwargs"] = kwargs
            return FakeProc()

        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch.object(sys, "executable", str(fake_exe)):
            result = updater.spawn_apply_helper(
                self.paths,
                parent_pid=5,
                relaunch=True,
                public_keys=TEST_KEYS,
                popen=fake_popen,
            )
        self.assertTrue(result["ok"], result)
        helper = self.paths.helper_dir / f"switchback-helper-{result['token'][:12]}.exe"
        self.assertTrue(helper.is_file())
        self.assertEqual(helper.read_bytes(), b"FROZEN-EXE")
        self.assertEqual(recorded["cmd"][0], str(helper))
        self.assertNotIn("--no-relaunch", recorded["cmd"])
        self.assertEqual(
            updater.read_update_state(self.paths)["status"], "applying"
        )

    def test_spawn_apply_helper_requirements_and_launch_failure(self) -> None:
        fresh = fx.temp_dir(self)
        fresh_paths = updater.UpdatePaths(
            dest_dir=fresh / "dest", lane_dir=fresh / "lane"
        )
        fresh_paths.dest_dir.mkdir(parents=True)
        result = updater.spawn_apply_helper(fresh_paths, relaunch=False)
        self.assertFalse(result["ok"])
        self.assertIn("No staged update is ready", result["message"])

        # Remove installed.json: the helper refuses to apply without a recorded install.
        installed_file = self.paths.installed_info_file
        installed_file.unlink()
        result = updater.spawn_apply_helper(
            self.paths, parent_pid=0, relaunch=False, public_keys=TEST_KEYS
        )
        self.assertFalse(result["ok"])
        self.assertIn("Install / repair", result["message"])
        self.assertEqual(updater.read_update_state(self.paths)["status"], "staged")
        installed_file.write_bytes(self.install.old_installed_bytes)

        with mock.patch.object(
            updater.subprocess, "Popen", side_effect=OSError("denied")
        ):
            result = updater.spawn_apply_helper(
                self.paths, parent_pid=0, relaunch=False, public_keys=TEST_KEYS
            )
        self.assertFalse(result["ok"])
        self.assertIn("Could not start the update helper", result["message"])
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "staged")
        self.assertEqual(state["apply_token"], "")
        self.assertEqual(state["last_error"], "denied")

        staged = Path(state["staged_dir"])
        (staged / "scripts" / "updater.py").write_bytes(b"# tampered\n")
        result = updater.spawn_apply_helper(
            self.paths, parent_pid=0, relaunch=False, public_keys=TEST_KEYS
        )
        self.assertFalse(result["ok"])
        self.assertIn("no longer valid", result["message"])
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertEqual(state["staged_dir"], "")
        self.assertIsNone(state["manifest"])

    def test_check_update_cli_outputs_json_and_errors(self) -> None:
        manifest = SimpleNamespace(version_text="6.0.1")
        check = SimpleNamespace(
            available=True,
            current_version="6.0.0",
            channel="stable",
            reason="Update 6.0.1 is available.",
            manifest=manifest,
        )
        with mock.patch.object(updater, "check_for_update", return_value=check) as fn:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.check_update_cli(["--channel", "stable", "--json"])
        self.assertEqual(rc, 0)
        fn.assert_called_once_with(channel="stable", base_url=None)
        payload = json.loads(out.getvalue())
        self.assertEqual(
            payload,
            {
                "ok": True,
                "available": True,
                "current_version": "6.0.0",
                "channel": "stable",
                "version": "6.0.1",
                "reason": "Update 6.0.1 is available.",
            },
        )

        with mock.patch.object(updater, "check_for_update", return_value=check):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.check_update_cli([])
        self.assertEqual(rc, 0)
        self.assertIn("Update available: 6.0.1 (stable)", out.getvalue())

        up_to_date = SimpleNamespace(
            available=False,
            current_version="6.0.0",
            channel="stable",
            reason="Switchback 6.0.0 is up to date.",
            manifest=None,
        )
        with mock.patch.object(updater, "check_for_update", return_value=up_to_date):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.check_update_cli([])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().strip(), "Switchback 6.0.0 is up to date.")

        with mock.patch.object(
            updater, "check_for_update", side_effect=updater.UpdateError("boom")
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.check_update_cli(["--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out.getvalue()), {"ok": False, "error": "boom"})
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.check_update_cli([])
            self.assertEqual(rc, 1)
            self.assertIn("Update check failed: boom", out.getvalue())

        with contextlib.redirect_stderr(io.StringIO()):
            rc = updater.check_update_cli(["--channel", "nightly"])
        self.assertEqual(rc, 2)

    def test_apply_cli_and_health_cli_dispatch(self) -> None:
        dest = self.tmp / "cli-dest"
        lane = self.tmp / "cli-lane"
        expected_paths = updater.UpdatePaths(dest_dir=dest, lane_dir=lane)
        with mock.patch.object(
            updater, "apply_staged_update",
            return_value={"ok": True, "message": "Updated."},
        ) as apply:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.apply_cli(
                    [
                        "--token", "tok",
                        "--parent-pid", "42",
                        "--dest-dir", str(dest),
                        "--lane-dir", str(lane),
                        "--no-relaunch",
                    ]
                )
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().strip(), "Updated.")
        apply.assert_called_once_with(
            expected_paths,
            parent_pid=42,
            token="tok",
            relaunch=False,
            wait_timeout=updater.APPLY_WAIT_TIMEOUT,
            manage_workers=True,
        )
        with mock.patch.object(
            updater, "apply_staged_update",
            return_value={"ok": False, "message": "nope"},
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = updater.apply_cli(["--dest-dir", str(dest), "--lane-dir", str(lane)])
        self.assertEqual(rc, 1)
        self.assertEqual(out.getvalue().strip(), "nope")

        with mock.patch.object(updater, "run_health_stamp", return_value=0) as stamp:
            rc = updater.health_cli(
                [
                    "--expected-version", "6.0.0",
                    "--token", "tok",
                    "--dest-dir", str(dest),
                    "--lane-dir", str(lane),
                ]
            )
        self.assertEqual(rc, 0)
        stamp.assert_called_once_with("6.0.0", "tok", expected_paths)
        with mock.patch.object(updater, "run_health_stamp", return_value=1):
            rc = updater.health_cli(
                ["--expected-version", "6.0.0", "--token", "tok"]
            )
        self.assertEqual(rc, 1)
        with contextlib.redirect_stderr(io.StringIO()):
            rc = updater.health_cli(["--token", "tok"])
        self.assertEqual(rc, 2)

    def test_updater_cli_dispatch_and_help(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(updater._cli([]), 0)
        self.assertIn("--check-update", out.getvalue())
        with mock.patch.object(updater, "check_update_cli", return_value=7) as check:
            self.assertEqual(updater._cli(["--check-update", "--json"]), 7)
            check.assert_called_once_with(["--json"])
        with mock.patch.object(updater, "apply_cli", return_value=3) as apply:
            self.assertEqual(updater._cli(["apply", "--no-relaunch"]), 3)
            apply.assert_called_once_with(["--no-relaunch"])
        with mock.patch.object(updater, "health_cli", return_value=0) as health:
            self.assertEqual(updater._cli(["--update-health", "--token", "t"]), 0)
            health.assert_called_once_with(["--token", "t"])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(updater._cli(["unknown-flag"]), 2)
        self.assertIn("unknown updater command", err.getvalue())


if __name__ == "__main__":
    unittest.main()
