"""Stage 3 tests: dashboard API, CLI routing, scheduler, installer, uninstall."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import updater_fixtures as fx

import avatar_ui
import updater
import versioning


class _UpdateApiMixin:
    def _make_api(self, paths: updater.UpdatePaths) -> avatar_ui.AvatarControlApi:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._update_paths = paths
        api._update_lock = threading.Lock()
        api._update_job_lock = threading.Lock()
        api._update_job_thread = None
        api._update_job_running = False
        api._update_job_kind = ""
        api._update_job_message = ""
        api._update_job_ok = None
        api._update_job_result = None
        api._update_job_started_at = 0
        api._update_job_finished_at = 0
        api._update_check = None
        api._update_close_delay = 0.0
        return api

    def _wait_job(
        self, api: avatar_ui.AvatarControlApi, timeout: float = 5.0
    ) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            snap = api._update_job_snapshot()
            if not snap["running"] and snap["ok"] is not None:
                return snap
            time.sleep(0.01)
        self.fail("update job did not finish in time")


class UpdateApiStateTests(unittest.TestCase, _UpdateApiMixin):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)

    def test_get_update_state_is_read_only_and_does_not_create_files(self) -> None:
        dest = self.tmp / "dest"
        lane = self.tmp / "lane"
        dest.mkdir()
        lane.mkdir()
        paths = updater.UpdatePaths(dest_dir=dest, lane_dir=lane)
        api = self._make_api(paths)
        state = api.get_update_state()
        self.assertEqual(state["current_version"], versioning.APP_VERSION)
        self.assertEqual(state["status"], "idle")
        self.assertFalse(state["update_available"])
        self.assertFalse(state["staged"])
        self.assertEqual(state["job"]["running"], False)
        self.assertEqual(state["startup_check"], {"state": "skipped"})
        self.assertEqual(
            sorted(p.relative_to(self.tmp).as_posix() for p in self.tmp.rglob("*")),
            ["dest", "lane"],
        )

    def test_display_snapshot_without_explicit_paths_never_touches_disk(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        dest = self.tmp / "dest"
        lane = self.tmp / "lane"
        with mock.patch.object(avatar_ui, "DEST_DIR", dest), mock.patch.object(
            avatar_ui, "LANE_DIR", lane
        ):
            snap = api._update_state_for_display()
        self.assertEqual(snap["current_version"], versioning.APP_VERSION)
        self.assertEqual(snap["status"], "idle")
        self.assertEqual(snap["job"]["running"], False)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_set_update_channel_persists_and_invalidates_staged_update(self) -> None:
        install = fx.make_install(self.tmp)
        paths = install.paths
        release = fx.make_release(self.tmp, version="6.0.1", channel="stable")
        staged = fx.stage_from_release(paths, release)
        self.assertEqual(staged["status"], updater.STAGED_STATUS)
        self.assertTrue(Path(staged["staged_dir"]).is_dir())
        api = self._make_api(paths)
        self.assertTrue(api.get_update_state()["can_install"])

        result = api.set_update_channel("beta")

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["channel"], "beta")
        self.assertIn("Discarded", result["message"])
        self.assertEqual(updater.read_settings(paths)["channel"], "beta")
        state = updater.read_update_state(paths)
        self.assertEqual(state["status"], "idle")
        self.assertEqual(state["available_version"], "")
        self.assertIsNone(state["available"])
        self.assertEqual(state["staged_dir"], "")
        self.assertEqual(state["target_version"], "")
        self.assertFalse(paths.staging_root.exists() and any(paths.staging_root.iterdir()))
        public = api.get_update_state()
        self.assertEqual(public["channel"], "beta")
        self.assertFalse(public["update_available"])
        self.assertFalse(public["can_install"])

    def test_set_update_channel_rejects_invalid_and_active_jobs(self) -> None:
        install = fx.make_install(self.tmp)
        paths = install.paths
        api = self._make_api(paths)
        bad = api.set_update_channel("nightly")
        self.assertFalse(bad["ok"])
        self.assertFalse(paths.settings_file.exists())

        api._update_job_running = True
        blocked = api.set_update_channel("beta")
        self.assertFalse(blocked["ok"])
        self.assertIn("Wait for the current update task", blocked["message"])
        self.assertFalse(paths.settings_file.exists())

    def test_set_update_channel_refuses_while_apply_is_active(self) -> None:
        install = fx.make_install(self.tmp)
        paths = install.paths
        updater.transition_state(paths, status="applying", message="installing")
        api = self._make_api(paths)
        result = api.set_update_channel("beta")
        self.assertFalse(result["ok"])
        self.assertIn("currently being installed", result["message"])
        self.assertFalse(paths.settings_file.exists())


class UpdateApiJobTests(unittest.TestCase, _UpdateApiMixin):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.install = fx.make_install(self.tmp)
        self.paths = self.install.paths
        self.release = fx.make_release(self.tmp, version="6.0.1")

    def _fake_check(self, **kwargs):
        channel = kwargs.get("channel") or self.release.channel
        kwargs.setdefault("fetch", fx.make_fetch(self.release, channel=channel))
        kwargs.setdefault("base_url", "https://updates.example.test/rel")
        kwargs.setdefault("public_keys", fx.TEST_KEYS)
        kwargs.setdefault("installed_version", "6.0.0")
        return _REAL_CHECK_FOR_UPDATE(**kwargs)

    def test_check_update_job_records_available_release(self) -> None:
        api = self._make_api(self.paths)
        with mock.patch.object(
            updater, "check_for_update", side_effect=self._fake_check
        ):
            started = api.check_update()
            self.assertTrue(started["ok"])
            self.assertTrue(started["started"])
            self.assertEqual(started["kind"], "check")
            self.assertGreater(started["started_at"], 0)
            snap = self._wait_job(api)

        self.assertTrue(snap["ok"])
        self.assertIn("6.0.1 is available", snap["message"])
        state = api.get_update_state()
        self.assertEqual(state["available_version"], "6.0.1")
        self.assertTrue(state["update_available"])
        self.assertEqual(state["available"]["notes"], "Test release notes")
        self.assertEqual(state["job"]["kind"], "check")

    def test_manual_check_update_job_still_works_for_dev_builds(self) -> None:
        api = self._make_api(self.paths)
        with mock.patch.object(
            versioning, "APP_BUILD_KIND", "dev"
        ), mock.patch.object(
            updater, "check_for_update", side_effect=self._fake_check
        ):
            self.assertFalse(avatar_ui._update_check_enabled())
            started = api.check_update()
            self.assertTrue(started["ok"])
            snap = self._wait_job(api)

        self.assertTrue(snap["ok"])
        self.assertIn("6.0.1 is available", snap["message"])
        self.assertEqual(api.get_update_state()["available_version"], "6.0.1")

    def test_download_update_job_uses_cached_check_and_stages(self) -> None:
        check = fx.check_from_release(
            self.paths, self.release, installed_version="6.0.0"
        )
        api = self._make_api(self.paths)
        api._update_check = check
        self.assertFalse(api._update_job_active())

        stage_calls: list[dict] = []

        def fake_stage(check_arg, *, paths=None, channel=None, **kwargs):
            stage_calls.append(
                {"check": check_arg, "paths": paths, "channel": channel}
            )
            return updater.transition_state(
                paths,
                status=updater.STAGED_STATUS,
                message=f"Update {check_arg.manifest.version_text} downloaded and verified.",
                available_version=check_arg.manifest.version_text,
                available=check_arg.available_info(),
                target_version=check_arg.manifest.version_text,
                staged_dir=str(paths.staging_root / check_arg.manifest.version_text),
                bundle_size=check_arg.manifest.bundle.size,
                downloaded_bytes=check_arg.manifest.bundle.size,
            )

        with mock.patch.object(updater, "stage_update", side_effect=fake_stage), mock.patch.object(
            updater, "check_for_update", side_effect=AssertionError("should reuse check")
        ):
            started = api.download_update()
            self.assertTrue(started["ok"])
            snap = self._wait_job(api)

        self.assertTrue(snap["ok"])
        self.assertIn("6.0.1 downloaded and verified", snap["message"])
        self.assertEqual(len(stage_calls), 1)
        self.assertIs(stage_calls[0]["check"], check)
        self.assertEqual(stage_calls[0]["paths"], self.paths)
        self.assertEqual(stage_calls[0]["channel"], "stable")
        state = api.get_update_state()
        self.assertEqual(state["status"], updater.STAGED_STATUS)
        self.assertTrue(state["can_install"])
        self.assertTrue(state["staged"])

    def test_download_update_job_reruns_check_when_cache_is_other_channel(self) -> None:
        other = fx.make_release(
            self.tmp / "other", version="6.0.1-beta.1", channel="beta"
        )
        api = self._make_api(self.paths)
        api._update_check = fx.check_from_release(
            self.paths, other, channel="beta", installed_version="6.0.0"
        )
        updater.write_settings("stable", self.paths)
        check = fx.check_from_release(
            self.paths, self.release, channel="stable", installed_version="6.0.0"
        )
        calls: list[dict] = []

        def fake_check(**kwargs):
            calls.append(kwargs)
            return check

        with mock.patch.object(updater, "check_for_update", side_effect=fake_check), mock.patch.object(
            updater, "stage_update", return_value={"status": "staged"}
        ):
            api.download_update()
            snap = self._wait_job(api)

        self.assertTrue(snap["ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["channel"], "stable")
        self.assertIs(api._update_check, check)

    def test_download_update_job_reports_no_update(self) -> None:
        api = self._make_api(self.paths)
        check = updater.UpdateCheck(
            available=False,
            reason="Switchback is up to date.",
            current_version="6.0.0",
            channel="stable",
            checked_at=1,
        )
        with mock.patch.object(
            updater, "check_for_update", return_value=check
        ), mock.patch.object(
            updater, "stage_update", side_effect=AssertionError("should not stage")
        ):
            api.download_update()
            snap = self._wait_job(api)

        self.assertFalse(snap["ok"])
        self.assertIn("up to date", snap["message"])

    def test_install_update_job_spawns_helper_and_schedules_close(self) -> None:
        api = self._make_api(self.paths)
        api._schedule_dashboard_close = mock.Mock()
        calls: list[tuple] = []

        def fake_spawn(paths, *, relaunch=True, **kwargs):
            calls.append((paths, relaunch))
            return {
                "ok": True,
                "pid": 4242,
                "token": "secret-helper-token",
                "message": "Update helper started. Switchback will close and restart.",
            }

        with mock.patch.object(updater, "spawn_apply_helper", side_effect=fake_spawn):
            started = api.install_update()
            self.assertTrue(started["ok"])
            snap = self._wait_job(api)

        self.assertTrue(snap["ok"])
        self.assertEqual(calls, [(self.paths, True)])
        self.assertEqual(snap["kind"], "install")
        self.assertNotIn("token", snap["result"])
        self.assertEqual(snap["result"]["pid"], 4242)
        api._schedule_dashboard_close.assert_called_once_with()

    def test_install_update_failure_does_not_close_dashboard(self) -> None:
        api = self._make_api(self.paths)
        api._schedule_dashboard_close = mock.Mock()
        with mock.patch.object(
            updater,
            "spawn_apply_helper",
            return_value={"ok": False, "message": "No staged update is ready."},
        ):
            api.install_update()
            snap = self._wait_job(api)
        self.assertFalse(snap["ok"])
        self.assertIn("No staged update is ready", snap["message"])
        api._schedule_dashboard_close.assert_not_called()

    def test_second_update_job_is_rejected_while_one_is_running(self) -> None:
        gate = threading.Event()
        api = self._make_api(self.paths)

        def slow_check(**kwargs):
            gate.wait(2.0)
            return updater.UpdateCheck(
                available=False,
                reason="up to date",
                current_version="6.0.0",
                channel="stable",
                checked_at=1,
            )

        with mock.patch.object(updater, "check_for_update", side_effect=slow_check):
            first = api.check_update()
            second = api.check_update()
            self.assertTrue(first["ok"])
            self.assertFalse(second["ok"])
            self.assertIn("already running", second["message"])
            gate.set()
            self._wait_job(api)


_REAL_CHECK_FOR_UPDATE = updater.check_for_update


class UpdateSchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.install = fx.make_install(self.tmp)
        self.paths = self.install.paths

    def test_disable_env_skips_scheduler_without_resolving_paths(self) -> None:
        api = SimpleNamespace(_get_update_paths=mock.Mock(side_effect=AssertionError))
        with mock.patch.dict(os.environ, {"OUC_DISABLE_UPDATE_CHECK": "1"}):
            self.assertIsNone(avatar_ui._start_update_scheduler(api))
        api._get_update_paths.assert_not_called()

    def test_dev_build_skips_automatic_scheduler_without_resolving_paths(self) -> None:
        api = SimpleNamespace(_get_update_paths=mock.Mock(side_effect=AssertionError))
        with mock.patch.object(versioning, "APP_BUILD_KIND", "dev"), \
                mock.patch.dict(os.environ, {"OUC_DISABLE_UPDATE_CHECK": "0"}):
            self.assertFalse(avatar_ui._update_check_enabled())
            self.assertIsNone(avatar_ui._start_update_scheduler(api))
        api._get_update_paths.assert_not_called()
        self.assertEqual(api._startup_update_check, {"state": "disabled"})

    def test_start_scheduler_runs_loop_and_stops(self) -> None:
        api = SimpleNamespace(
            _update_paths=self.paths,
            _update_lock=threading.Lock(),
            _update_job_lock=threading.Lock(),
            _update_job_running=False,
            _update_job_thread=None,
            _update_job_active=lambda: False,
            _get_update_paths=lambda: self.paths,
            _ensure_update_locks=lambda: (api._update_lock, api._update_job_lock),
        )
        with mock.patch.dict(os.environ, {"OUC_DISABLE_UPDATE_CHECK": "0"}), mock.patch.object(
            avatar_ui, "_scheduled_update_check_once", return_value=None
        ) as once:
            thread = avatar_ui._start_update_scheduler(api, wake_interval=5.0)
            self.assertIsNotNone(thread)
            self.assertIs(api._update_scheduler_thread, thread)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not once.called:
                time.sleep(0.01)
            self.assertTrue(once.called)
            self.assertIs(once.call_args.kwargs.get("force"), True)
            self.assertEqual(api._startup_update_check, {"state": "skipped"})
            api._update_scheduler_stop.set()
            thread.join(2.0)
            self.assertFalse(thread.is_alive())

    def test_start_scheduler_records_startup_summary_for_prompt(self) -> None:
        api = SimpleNamespace(
            _update_paths=self.paths,
            _update_lock=threading.Lock(),
            _update_job_lock=threading.Lock(),
            _update_job_running=False,
            _update_job_thread=None,
            _update_job_active=lambda: False,
            _get_update_paths=lambda: self.paths,
            _ensure_update_locks=lambda: (api._update_lock, api._update_job_lock),
        )
        summary = {
            "ok": True,
            "available": True,
            "version": "6.0.1",
            "channel": "stable",
            "reason": "Update 6.0.1 is available.",
            "current_version": "6.0.0",
            "checked_at": 1234567890,
            "notes": "Test release notes",
            "bundle_size": 4096,
            "requires_admin": True,
        }
        with mock.patch.dict(os.environ, {"OUC_DISABLE_UPDATE_CHECK": "0"}), mock.patch.object(
            avatar_ui, "_scheduled_update_check_once", return_value=summary
        ) as once:
            thread = avatar_ui._start_update_scheduler(api, wake_interval=5.0)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                data = getattr(api, "_startup_update_check", {})
                if data.get("state") == "done":
                    break
                time.sleep(0.01)
            self.assertEqual(api._startup_update_check["state"], "done")
            self.assertTrue(api._startup_update_check["available"])
            self.assertEqual(api._startup_update_check["version"], "6.0.1")
            self.assertEqual(api._startup_update_check["current_version"], "6.0.0")
            self.assertEqual(api._startup_update_check["notes"], "Test release notes")
            self.assertEqual(api._startup_update_check["bundle_size"], 4096)
            self.assertTrue(api._startup_update_check["requires_admin"])
            self.assertIs(once.call_args.kwargs.get("force"), True)
            api._update_scheduler_stop.set()
            thread.join(2.0)
            self.assertFalse(thread.is_alive())

    def test_forced_check_bypasses_interval_gate(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1", notes="Launch fixes")
        check = fx.check_from_release(
            self.paths, release, persist=False, installed_version="6.0.0"
        )
        with mock.patch.object(
            updater, "read_update_state", return_value={"status": "idle"}
        ), mock.patch.object(
            updater, "update_check_due", return_value=False
        ) as due, mock.patch.object(
            updater, "read_settings", return_value={"channel": "stable"}
        ), mock.patch.object(
            updater, "check_for_update", return_value=check
        ) as check_mock:
            result = avatar_ui._scheduled_update_check_once(self.paths, force=True)
        due.assert_not_called()
        check_mock.assert_called_once_with(paths=self.paths, channel="stable")
        self.assertTrue(result["ok"])
        self.assertTrue(result["available"])
        self.assertEqual(result["version"], "6.0.1")
        self.assertEqual(result["current_version"], "6.0.0")
        self.assertEqual(result["notes"], "Launch fixes")
        self.assertEqual(result["bundle_size"], len(release.zip_bytes))
        self.assertFalse(result["requires_admin"])

        summary = avatar_ui._startup_update_summary(result)
        self.assertEqual(summary["state"], "done")
        self.assertTrue(summary["available"])
        self.assertEqual(summary["notes"], "Launch fixes")
        self.assertEqual(summary["bundle_size"], len(release.zip_bytes))
        self.assertEqual(avatar_ui._startup_update_summary(None), {"state": "skipped"})

    def test_scheduled_check_skips_active_status_and_not_due(self) -> None:
        with mock.patch.object(
            updater, "read_update_state", return_value={"status": "applying"}
        ), mock.patch.object(
            updater, "check_for_update", side_effect=AssertionError("must skip")
        ):
            self.assertIsNone(avatar_ui._scheduled_update_check_once(self.paths))

        with mock.patch.object(
            updater, "read_update_state", return_value={"status": "idle"}
        ), mock.patch.object(
            updater, "update_check_due", return_value=False
        ), mock.patch.object(
            updater, "check_for_update", side_effect=AssertionError("must skip")
        ):
            self.assertIsNone(avatar_ui._scheduled_update_check_once(self.paths))

    def test_scheduled_check_returns_summary_and_swallows_errors(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        check = fx.check_from_release(
            self.paths, release, persist=False, installed_version="6.0.0"
        )
        with mock.patch.object(
            updater, "read_update_state", return_value={"status": "idle"}
        ), mock.patch.object(
            updater, "update_check_due", return_value=True
        ), mock.patch.object(
            updater, "read_settings", return_value={"channel": "stable"}
        ), mock.patch.object(
            updater, "check_for_update", return_value=check
        ) as check_mock:
            result = avatar_ui._scheduled_update_check_once(self.paths)
        self.assertEqual(result["ok"], True)
        self.assertEqual(result["available"], True)
        self.assertEqual(result["version"], "6.0.1")
        check_mock.assert_called_once_with(paths=self.paths, channel="stable")

        with mock.patch.object(
            updater, "read_update_state", return_value={"status": "idle"}
        ), mock.patch.object(
            updater, "update_check_due", return_value=True
        ), mock.patch.object(
            updater, "read_settings", return_value={"channel": "stable"}
        ), mock.patch.object(
            updater, "check_for_update", side_effect=updater.UpdateError("offline")
        ):
            result = avatar_ui._scheduled_update_check_once(self.paths)
        self.assertFalse(result["ok"])
        self.assertIn("offline", result["error"])


class CliRoutingTests(unittest.TestCase):
    def test_update_cli_flags_delegate_with_full_argv(self) -> None:
        for flag in ("--check-update", "--apply-update", "--update-health"):
            with self.subTest(flag=flag):
                argv = [flag, "--json"]
                with mock.patch.object(
                    avatar_ui, "_attach_parent_console"
                ) as attach, mock.patch.object(
                    avatar_ui, "_ensure_std_streams"
                ) as streams, mock.patch.object(
                    updater, "_cli", return_value=7
                ) as cli:
                    rc = avatar_ui._run_cli_mode(argv)
                self.assertEqual(rc, 7)
                attach.assert_called_once_with()
                streams.assert_called_once_with()
                cli.assert_called_once_with(argv)

    def test_attach_parent_console_preserves_redirected_streams(self) -> None:
        fake_in = io.StringIO()
        fake_out = io.StringIO()
        fake_err = io.StringIO()
        kernel32 = mock.Mock()
        kernel32.AttachConsole.return_value = 1
        with mock.patch.object(avatar_ui.sys, "stdin", fake_in), \
                mock.patch.object(avatar_ui.sys, "stdout", fake_out), \
                mock.patch.object(avatar_ui.sys, "stderr", fake_err), \
                mock.patch.object(
                    avatar_ui.ctypes,
                    "windll",
                    SimpleNamespace(kernel32=kernel32),
                    create=True,
                ):
            avatar_ui._attach_parent_console()
            self.assertIs(avatar_ui.sys.stdout, fake_out)
            self.assertIs(avatar_ui.sys.stderr, fake_err)
        kernel32.AttachConsole.assert_not_called()

    def test_attach_parent_console_fills_only_missing_streams(self) -> None:
        opened: list[tuple[str, object]] = []

        def fake_open(path, *args, **kwargs):
            handle = io.StringIO()
            opened.append((path, handle))
            return handle

        kernel32 = mock.Mock()
        kernel32.AttachConsole.return_value = 1
        with mock.patch.object(avatar_ui.sys, "stdin", None), \
                mock.patch.object(avatar_ui.sys, "stdout", None), \
                mock.patch.object(avatar_ui.sys, "stderr", None), \
                mock.patch.object(
                    avatar_ui.ctypes,
                    "windll",
                    SimpleNamespace(kernel32=kernel32),
                    create=True,
                ), mock.patch("builtins.open", side_effect=fake_open):
            avatar_ui._attach_parent_console()
            self.assertEqual(
                [path for path, _ in opened], ["CONIN$", "CONOUT$", "CONOUT$"]
            )
            self.assertIs(avatar_ui.sys.stdin, opened[0][1])
            self.assertIs(avatar_ui.sys.stdout, opened[1][1])
            self.assertIs(avatar_ui.sys.stderr, opened[2][1])
        kernel32.AttachConsole.assert_called_once_with(-1)

    def test_ensure_std_streams_replaces_none_with_devnull(self) -> None:
        created: list[object] = []
        real_open = open

        def tracking_open(*args, **kwargs):
            handle = real_open(*args, **kwargs)
            created.append(handle)
            return handle

        try:
            with mock.patch.object(avatar_ui.sys, "stdout", None), mock.patch.object(
                avatar_ui.sys, "stderr", None
            ), mock.patch("builtins.open", side_effect=tracking_open):
                avatar_ui._ensure_std_streams()
                self.assertIsNotNone(avatar_ui.sys.stdout)
                self.assertIsNotNone(avatar_ui.sys.stderr)
                self.assertEqual(len(created), 2)
        finally:
            for handle in created:
                try:
                    handle.close()
                except Exception:
                    pass


class FrozenInstallIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.dest = self.tmp / "dest"
        self.scripts = self.dest / "scripts"
        self.bin_dir = self.dest / "bin"
        for p in (self.dest, self.scripts, self.bin_dir):
            p.mkdir(parents=True)
        self.source = self.tmp / "Downloads" / "Switchback.exe"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"MZ-fake-portable-exe")

    def test_non_frozen_install_integration_is_noop(self) -> None:
        with mock.patch.object(avatar_ui, "DEST_DIR", self.dest), mock.patch.object(
            avatar_ui, "SCRIPTS_DIR", self.scripts
        ), mock.patch.object(avatar_ui.sys, "frozen", False, create=True):
            self.assertEqual(avatar_ui._ensure_frozen_install_integration(), [])
        self.assertEqual(list(self.dest.iterdir()), [self.bin_dir, self.scripts])

    def test_frozen_integration_migrates_exe_and_creates_shortcuts(self) -> None:
        links = [self.tmp / "Desktop" / "Switchback.lnk", self.tmp / "Programs" / "Switchback.lnk"]
        calls: list[tuple[Path, Path]] = []

        def fake_shortcut(link: Path, target: Path) -> bool:
            calls.append((link, target))
            link.parent.mkdir(parents=True, exist_ok=True)
            link.write_text(str(target), encoding="utf-8")
            return True

        with mock.patch.object(avatar_ui, "DEST_DIR", self.dest), mock.patch.object(
            avatar_ui, "SCRIPTS_DIR", self.scripts
        ), mock.patch.object(avatar_ui, "BIN_DIR", self.bin_dir), mock.patch.object(
            avatar_ui.sys, "frozen", True, create=True
        ), mock.patch.object(
            avatar_ui.sys, "executable", str(self.source)
        ), mock.patch.object(
            avatar_ui, "_switchback_shortcut_paths", return_value=links
        ), mock.patch.object(
            avatar_ui, "_create_switchback_shortcut", side_effect=fake_shortcut
        ):
            failures = avatar_ui._ensure_frozen_install_integration()

        self.assertEqual(failures, [])
        canonical = self.dest / "Switchback.exe"
        self.assertEqual(canonical.read_bytes(), b"MZ-fake-portable-exe")
        self.assertEqual(calls, [(links[0], canonical), (links[1], canonical)])
        installed = versioning.read_installed_info(self.dest / "installed.json")
        self.assertIsNotNone(installed)
        self.assertEqual(str(installed.version), versioning.APP_VERSION)
        # Original portable exe is copied, never deleted.
        self.assertTrue(self.source.is_file())

    def test_frozen_integration_reports_shortcut_failure(self) -> None:
        links = [self.tmp / "Desktop" / "Switchback.lnk"]
        with mock.patch.object(avatar_ui, "DEST_DIR", self.dest), mock.patch.object(
            avatar_ui, "SCRIPTS_DIR", self.scripts
        ), mock.patch.object(avatar_ui, "BIN_DIR", self.bin_dir), mock.patch.object(
            avatar_ui.sys, "frozen", True, create=True
        ), mock.patch.object(
            avatar_ui.sys, "executable", str(self.source)
        ), mock.patch.object(
            avatar_ui, "_switchback_shortcut_paths", return_value=links
        ), mock.patch.object(
            avatar_ui, "_create_switchback_shortcut", return_value=False
        ):
            failures = avatar_ui._ensure_frozen_install_integration()
        self.assertTrue(any("shortcut: could not create" in item for item in failures))

    def test_install_or_repair_surfaces_integration_failure_and_continues(self) -> None:
        api = object.__new__(avatar_ui.AvatarControlApi)
        api._action_lock = threading.Lock()
        calls: list[str] = []
        api.toggle_autostart = lambda enable: {"ok": True, "message": "ok"}
        api.toggle_worker = lambda name, enable: {"ok": True, "message": "ok"}
        api.warp_connect = lambda: {"ok": True, "message": "ok"}
        api.toggle_desktop_service_proxy = lambda enable: {"ok": True, "message": "ok"}
        api._refresh_egress_async = lambda force=False: None

        with mock.patch.object(
            avatar_ui, "find_warp_cli", return_value="warp-cli"
        ), mock.patch.object(
            avatar_ui, "find_opencode_cli", return_value="opencode"
        ), mock.patch.object(
            avatar_ui,
            "_deploy_scripts_and_shims",
            side_effect=lambda: calls.append("deploy") or {"bin_dir": "bin"},
        ), mock.patch.object(
            avatar_ui,
            "_ensure_frozen_install_integration",
            side_effect=lambda: calls.append("integration")
            or ["shortcut: could not create x"],
        ), mock.patch.object(avatar_ui, "_update_user_path", return_value=True):
            result = api.install_or_repair()

        self.assertFalse(result["ok"])
        self.assertIn("shortcut: could not create x", result["failed"])
        self.assertEqual(calls[:2], ["integration", "deploy"])
        self.assertFalse(api._action_lock.locked())

    def test_deploy_mirrors_root_identity_files_under_dest_only(self) -> None:
        (self.dest / "Switchback.exe").write_bytes(b"MZ-installed")
        with mock.patch.object(avatar_ui, "DEST_DIR", self.dest), mock.patch.object(
            avatar_ui, "SCRIPTS_DIR", self.scripts
        ), mock.patch.object(avatar_ui, "BIN_DIR", self.bin_dir), mock.patch.object(
            avatar_ui, "ensure_dirs"
        ), mock.patch.object(
            avatar_ui.sys, "frozen", True, create=True
        ), mock.patch.object(
            avatar_ui.sys, "executable", str(self.source)
        ), mock.patch.object(
            avatar_ui.shutil, "which", return_value=None
        ):
            avatar_ui._deploy_scripts_and_shims()
        self.assertEqual((self.dest / "VERSION").read_text(encoding="utf-8").strip(), versioning.APP_VERSION)
        self.assertTrue((self.dest / "build_info.json").is_file())
        self.assertEqual((self.scripts / "VERSION").read_text(encoding="utf-8").strip(), versioning.APP_VERSION)
        self.assertTrue((self.scripts / "build_info.json").is_file())
        # Frozen wrappers target the canonical exe when it exists.
        wrapper = (self.bin_dir / "opencode.cmd").read_text(encoding="ascii")
        self.assertIn(str(self.dest / "Switchback.exe"), wrapper)


class FrozenUninstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.dest = self.tmp / "dest"
        self.lane = self.tmp / "lane"
        self.off_file = self.lane / "workers_off.flag"
        (self.dest / "updates" / "staging").mkdir(parents=True)
        (self.dest / "updates" / "state.json").write_text("{}", encoding="utf-8")
        (self.dest / "updates" / "staging" / "file.bin").write_bytes(b"x")
        (self.dest / "scripts").mkdir()
        (self.dest / "scripts" / "old.py").write_text("x", encoding="ascii")
        self.exe = self.dest / "Switchback.exe"
        self.exe.write_bytes(b"running-exe")
        self.lane.mkdir(parents=True)
        self.home = self.tmp / "home"
        self.desktop_link = self.home / "Desktop" / "Switchback.lnk"
        self.programs_link = (
            self.home
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Switchback.lnk"
        )
        for link in (self.desktop_link, self.programs_link):
            link.parent.mkdir(parents=True)
            link.write_text("shortcut", encoding="ascii")
        self.api = object.__new__(avatar_ui.AvatarControlApi)
        self.api._action_lock = threading.Lock()
        self.api._egress_lock = threading.Lock()
        self.api._egress_v6 = "2606:4700:1::"

    def _run_uninstall(self):
        patches = [
            mock.patch.object(avatar_ui, "WORKERS_OFF_FILE", self.off_file),
            mock.patch.object(avatar_ui, "DEST_DIR", self.dest),
            mock.patch.object(avatar_ui.sys, "frozen", True, create=True),
            mock.patch.object(avatar_ui.sys, "executable", str(self.exe)),
            mock.patch.dict(os.environ, {"USERPROFILE": str(self.home), "APPDATA": str(self.home / "AppData" / "Roaming")}),
            mock.patch.object(avatar_ui, "is_killswitch_installed", return_value=False),
            mock.patch.object(avatar_ui, "find_warp_cli", return_value=None),
            mock.patch.object(avatar_ui, "_update_user_path", return_value=True),
            mock.patch.object(
                avatar_ui, "_unwire_client_provider", return_value=(True, "restored")
            ),
            mock.patch.object(
                avatar_ui, "_stop_worker_processes", return_value=(0, "")
            ),
            mock.patch.object(
                avatar_ui.AvatarControlApi,
                "toggle_autostart",
                return_value={"ok": True, "message": ""},
            ),
            mock.patch.object(
                avatar_ui.AvatarControlApi,
                "toggle_worker",
                return_value={"ok": True, "message": ""},
            ),
            mock.patch.object(
                avatar_ui.AvatarControlApi,
                "toggle_desktop_service_proxy",
                return_value={"ok": True, "message": ""},
            ),
        ]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            return self.api.uninstall_all()

    def test_uninstall_preserves_running_frozen_exe_and_cleans_rest(self) -> None:
        result = self._run_uninstall()
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.exe.is_file())
        self.assertFalse((self.dest / "updates").exists())
        self.assertFalse((self.dest / "scripts").exists())
        self.assertFalse(self.desktop_link.exists())
        self.assertFalse(self.programs_link.exists())
        self.assertEqual(self.api._egress_v6, "")


class Stage3AssetTests(unittest.TestCase):
    def test_dashboard_has_update_controls_and_handlers(self) -> None:
        html = (ROOT / "src" / "ui" / "index.html").read_text(encoding="utf-8")
        for element_id in (
            "updateCard",
            "updateTag",
            "selUpdateChannel",
            "updateStatus",
            "updateMeta",
            "updateNotes",
            "btnCheckUpdate",
            "btnDownloadUpdate",
            "btnInstallUpdate",
        ):
            self.assertIn(f'id="{element_id}"', html)
        self.assertIn("function renderUpdate(u)", html)
        self.assertIn("renderUpdate(s.update || {});", html)
        self.assertIn("function openUpdateModal()", html)
        self.assertIn("function closeUpdateModal()", html)
        self.assertIn('id="btnOpenUpdate"', html)
        self.assertIn("<span data-label>Check Update</span>", html)
        self.assertIn('id="updateModal"', html)
        self.assertIn('id="btnCloseUpdate"', html)
        self.assertIn('$("btnOpenUpdate").onclick', html)
        self.assertIn('$("btnCloseUpdate").onclick', html)
        self.assertIn('window.pywebview.api.set_update_channel(e.target.value)', html)
        self.assertIn("window.pywebview.api.check_update()", html)
        self.assertIn("window.pywebview.api.download_update()", html)
        self.assertIn("window.pywebview.api.install_update()", html)
        self.assertIn('<option value="stable">Stable</option>', html)
        self.assertIn('<option value="beta">Beta</option>', html)
        modal_at = html.index('id="updateModal"')
        trigger_at = html.index('id="btnOpenUpdate"')
        actionbar_at = html.index('class="actionbar"')
        actionbar_end = html.index("</section>", actionbar_at)
        self.assertGreater(trigger_at, actionbar_at)
        self.assertLess(trigger_at, actionbar_end)
        self.assertLess(trigger_at, modal_at)
        self.assertNotIn('class="update-entry"', html)
        self.assertIn("function syncControlListScroll()", html)
        self.assertIn("has-overflow", html)
        self.assertIn("can-scroll-down", html)
        for element_id in (
            "updateCard",
            "updateTag",
            "selUpdateChannel",
            "updateStatus",
            "updateMeta",
            "updateNotes",
            "btnCheckUpdate",
            "btnDownloadUpdate",
            "btnInstallUpdate",
            "btnCloseUpdate",
        ):
            self.assertGreater(html.index(f'id="{element_id}"'), modal_at)

    def test_dashboard_has_startup_update_prompt(self) -> None:
        html = (ROOT / "src" / "ui" / "index.html").read_text(encoding="utf-8")
        modal_at = html.index('id="startupUpdateModal"')
        for element_id in (
            "startupUpdateModal",
            "startupUpdateTitle",
            "startupUpdateSub",
            "startupUpdateTag",
            "startupUpdateStatus",
            "startupUpdateMeta",
            "startupUpdateNotes",
            "btnStartupUpdateLater",
            "btnStartupUpdateDetails",
            "btnStartupUpdateNow",
        ):
            self.assertIn(f'id="{element_id}"', html)
            self.assertGreaterEqual(html.index(f'id="{element_id}"'), modal_at)
        self.assertIn(">Later</button>", html)
        self.assertIn(">Details</button>", html)
        self.assertIn(">Update now</button>", html)
        for needle in (
            "function renderStartupUpdate(u)",
            "function dismissStartupUpdatePrompt()",
            "function openStartupUpdateModal()",
            "function closeStartupUpdateModal()",
            "renderStartupUpdate(u);",
            "startupPromptHandled",
            '$("btnStartupUpdateLater").onclick = dismissStartupUpdatePrompt;',
            '$("btnStartupUpdateNow").onclick',
            '$("btnStartupUpdateDetails").onclick',
            "async function startDownloadAndInstall()",
            "window.pywebview.api.download_update()",
            "res.started_at",
            "Switchback is up to date",
            "Update available",
            "Couldn't check for updates",
        ):
            self.assertIn(needle, html)

    def test_build_scripts_share_engine_and_bundle_updater_modules(self) -> None:
        common = (ROOT / "scripts" / "build_common.ps1").read_text(encoding="utf-8")
        for needle in (
            "function Build-OucExecutable",
            "function Get-OucDevVersion",
            "function New-OucBuildInfoFile",
            "function New-OucVersionFile",
            '"--onefile"',
            '"--windowed"',
            '"--hidden-import", "updater"',
            '"--hidden-import", "versioning"',
            '"--hidden-import", "update_trust"',
            '$versionFilePath = Join-Path $specWork "VERSION"',
            '$buildInfoFile = Join-Path $specWork "build_info.json"',
            # All-digit git short SHAs get a non-numeric prefix so the dev
            # prerelease identifier stays valid SemVer.
            '$commit = "g$commit"',
            # Build-OucExecutable must keep built_at as an ISO-8601 UTC string
            # (PowerShell 5.1 ConvertFrom-Json would turn it into DateTime).
            '$builtAt = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss") + "Z"',
            "$buildInfo = [pscustomobject]@{",
        ):
            self.assertIn(needle, common)
        self.assertNotIn(
            "$buildInfo = Get-Content -LiteralPath $buildInfoFile", common
        )

        for name in ("build_exe.ps1", "build_multi_exe.ps1"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn(
                '. (Join-Path $Root "scripts\\build_common.ps1")', text
            )
            self.assertIn("Get-OucDevVersion -Root $Root", text)
            self.assertIn("Build-OucExecutable", text)
            self.assertIn('-BuildKind "dev"', text)
            self.assertNotIn("Get-OucProjectVersion", text)
            self.assertNotIn("release_tool.py", text)

        multi = (ROOT / "build_multi_exe.ps1").read_text(encoding="utf-8")
        self.assertIn("$OutExe = Join-Path $Root \"Switchback.exe\"", multi)
        self.assertIn("-SkipTests", multi)
        self.assertNotIn('Join-Path $Root "VERSION"', multi)
        self.assertNotIn('Join-Path $Root "build_info.json"', multi)

        legacy = (ROOT / "build_exe.ps1").read_text(encoding="utf-8")
        self.assertIn(
            "$OutExe = Join-Path $Root \"Switchback-Avatar.exe\"", legacy
        )
        self.assertIn("Publish-OucExe", legacy)

    def test_release_wizard_contract(self) -> None:
        text = (ROOT / "scripts" / "release.ps1").read_text(encoding="utf-8")
        for needle in (
            '. (Join-Path $Root "scripts\\build_common.ps1")',
            "Build-OucExecutable",
            '-BuildKind "release"',
            'Join-Path $Root "dist\\release"',
            "stable.json",
            "SHA256SUMS",
            '$releaseTool, "bundle"',
            '$releaseTool, "manifest"',
            '$releaseTool, "sign"',
            '$releaseTool, "verify"',
            '$releaseTool, "checksums"',
            '"status", "--porcelain"',
            '"tag", "--list", $tag',
            '"openssl"',
            ".switchback-signing",
            '"auth", "status"',
            "[y/N]",
            '"release", "create"',
            '"release", "edit"',
            '"--draft"',
            "Get-GitHubReleaseInfo",
            "Invoke-GitHubUploadWithRetry",
            "isDraft",
            "targetCommitish",
            '"repo", "view"',
            "isPrivate",
            "is private",
            "releases/latest/download/stable.json",
            "-OutFile",
            "-PublishOnly",
            "gh release upload",
            "--use-embedded-key",
            "ISO-8601 UTC timestamp",
        ):
            self.assertIn(needle, text)
        # The wizard must never overwrite the root baseline or change git history.
        self.assertNotIn('Join-Path $Root "Switchback.exe"', text)
        self.assertNotIn('"commit"', text)
        self.assertNotIn('"push"', text)

    @unittest.skipUnless(
        sys.platform == "win32" and shutil.which("powershell"),
        "requires Windows PowerShell 5.1",
    )
    def test_powershell_build_scripts_parse(self) -> None:
        command = (
            "$files = @('build_multi_exe.ps1','build_exe.ps1',"
            "'scripts\\build_common.ps1','scripts\\release.ps1'); "
            "foreach ($f in $files) { $tokens = $null; $errors = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            "(Join-Path $PWD $f), [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { "
            "$errors | ForEach-Object { Write-Output ($f + ': ' + $_.Message) }; "
            "exit 1 } }; exit 0"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_installer_migrates_portable_exe_and_creates_shortcuts(self) -> None:
        text = (ROOT / "install.ps1").read_text(encoding="utf-8")
        self.assertIn('Downloads\\Switchback.exe', text)
        self.assertIn("migrated portable Switchback.exe", text)
        self.assertIn("Switchback.lnk", text)
        self.assertIn("New-SwitchbackShortcut", text)
        self.assertIn("state.json", text)
        self.assertIn('Join-Path $Dest "VERSION"', text)
        self.assertIn('Join-Path $Dest "build_info.json"', text)

    def test_uninstaller_removes_shortcuts_and_updates(self) -> None:
        text = (ROOT / "uninstall.ps1").read_text(encoding="utf-8")
        self.assertIn("Switchback.lnk", text)
        self.assertIn('Join-Path $Dest "updates"', text)
        self.assertIn("removed staged updates", text)


if __name__ == "__main__":
    unittest.main()
