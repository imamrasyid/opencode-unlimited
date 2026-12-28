"""Auto-resume targeting: only chats still stuck on the wall may get 'continue'."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import auto_resume
import zen_guard


NOW = 1_800_000_000


def wall_error() -> dict:
    return {
        "type": "provider.free-limit",
        "message": "Free usage limit reached. Connect a provider or subscribe to OpenCode Go.",
        "status": 429,
        "response": {
            "body": json.dumps(
                {
                    "type": "error",
                    "error": {
                        "type": "FreeUsageLimitError",
                        "message": "Free usage limit reached.",
                    },
                }
            )
        },
    }


def aborted_error() -> dict:
    return {"type": "aborted", "message": "Step was aborted"}


class AutoResumeTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.db = self.base / "opencode.db"
        self.lane = self.base / "lane"
        self.lane.mkdir()
        self.state_file = self.base / "state.json"
        self.log_file = self.base / "guard.log"
        self.now = NOW
        self.con = self.make_db(typed=True)

    def tearDown(self) -> None:
        try:
            self.con.close()
        except Exception:
            pass
        self._tmp.cleanup()

    def make_db(self, typed: bool = True) -> sqlite3.Connection:
        con = sqlite3.connect(self.db)
        con.execute(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, time_archived INTEGER)"
        )
        if typed:
            con.execute(
                "CREATE TABLE session_message ("
                "id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, "
                "time_created INTEGER, data TEXT)"
            )
        else:
            con.execute(
                "CREATE TABLE session_message (session_id TEXT, time_created INTEGER, data TEXT)"
            )
        return con

    def add_session(self, sid: str, archived: int | None = None, directory: str = "") -> None:
        self.con.execute(
            "INSERT OR IGNORE INTO session_v2 VALUES (?, ?, ?)",
            (sid, directory, archived),
        )

    def add_row(
        self,
        sid: str,
        kind: str,
        seq: int,
        ts_ms: int,
        data: dict,
    ) -> None:
        self.con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)",
            (f"{sid}-{seq}", sid, kind, seq, ts_ms, json.dumps(data)),
        )

    def add_wall_turn(self, sid: str, start_seq: int, ts_ms: int) -> int:
        self.add_session(sid)
        self.add_row(sid, "assistant", start_seq, ts_ms, {"finish": "error", "error": wall_error()})
        self.add_row(sid, "idle", start_seq + 1, ts_ms + 10, {"outcome": "failed", "error": wall_error()})
        return start_seq + 2

    def build_sessions(self) -> None:
        t = self.now * 1000
        # Newest turn is the wall: must be resumed.
        self.add_wall_turn("ses_idle_wall", 1, t - 10_000)

        # Hit the wall once, then the user retried and it finished normally.
        seq = self.add_wall_turn("ses_finished", 1, t - 10_000)
        self.add_row("ses_finished", "user", seq, t - 5_000, {"text": "continue"})
        self.add_row("ses_finished", "assistant", seq + 1, t - 4_000, {"finish": "stop"})
        self.add_row("ses_finished", "idle", seq + 2, t - 3_000, {"outcome": "succeeded"})

        # User sent a new message after the wall: chat is active, not stuck.
        seq = self.add_wall_turn("ses_user_after", 1, t - 10_000)
        self.add_row("ses_user_after", "user", seq, t - 4_000, {"text": "something new"})

        # Wall turned into a different error (aborted), not the quota wall.
        seq = self.add_wall_turn("ses_aborted", 1, t - 10_000)
        self.add_row("ses_aborted", "user", seq, t - 5_000, {"text": "continue"})
        self.add_row("ses_aborted", "assistant", seq + 1, t - 4_000, {"finish": "error", "error": aborted_error()})
        self.add_row("ses_aborted", "idle", seq + 2, t - 3_000, {"outcome": "failed", "error": aborted_error()})

        # Archived chats are never touched.
        self.add_wall_turn("ses_archived", 1, t - 10_000)
        self.con.execute("UPDATE session_v2 SET time_archived = ? WHERE id = 'ses_archived'", (t,))
        self.con.commit()

    def test_only_the_chat_whose_newest_turn_is_the_wall_is_stuck(self) -> None:
        self.build_sessions()

        self.assertEqual(auto_resume.session_wall_status("ses_idle_wall", self.db), "stuck")
        self.assertEqual(auto_resume.session_wall_status("ses_finished", self.db), "not_stuck")
        self.assertEqual(auto_resume.session_wall_status("ses_user_after", self.db), "not_stuck")
        self.assertEqual(auto_resume.session_wall_status("ses_aborted", self.db), "not_stuck")
        self.assertEqual(auto_resume.session_wall_status("ses_archived", self.db), "archived")
        self.assertEqual(auto_resume.session_wall_status("ses_missing", self.db), "missing")
        self.assertEqual(auto_resume.stuck_sessions_since(self.now - 3600, self.db), ["ses_idle_wall"])

    def test_old_style_error_row_still_requires_the_newest_row_to_be_the_error(self) -> None:
        self.con.close()
        self.db.unlink()
        self.con = self.make_db(typed=False)
        t = self.now * 1000
        legacy_error = {"finish": "error", "text": "FreeUsageLimitError"}
        self.add_session("ses_legacy_stuck")
        self.con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?)",
            ("ses_legacy_stuck", t - 1000, json.dumps(legacy_error)),
        )
        self.add_session("ses_legacy_done")
        self.con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?)",
            ("ses_legacy_done", t - 2000, json.dumps(legacy_error)),
        )
        self.con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?)",
            ("ses_legacy_done", t - 1000, json.dumps({"finish": "stop", "text": "FreeUsageLimitError"})),
        )
        self.con.commit()

        self.assertEqual(auto_resume.session_wall_status("ses_legacy_stuck", self.db), "stuck")
        self.assertEqual(auto_resume.session_wall_status("ses_legacy_done", self.db), "not_stuck")
        self.assertEqual(
            auto_resume.stuck_sessions_since(self.now - 3600, self.db),
            ["ses_legacy_stuck"],
        )

    def test_generic_429_without_a_quota_marker_is_not_a_wall(self) -> None:
        self.add_session("ses_throttled")
        t = self.now * 1000
        error = {"status": 429, "message": "temporarily throttled"}
        self.add_row("ses_throttled", "assistant", 1, t - 2000, {"finish": "error", "error": error})
        self.add_row("ses_throttled", "idle", 2, t - 1000, {"outcome": "failed", "error": error})
        self.con.commit()

        self.assertEqual(auto_resume.session_wall_status("ses_throttled", self.db), "not_stuck")
        self.assertEqual(auto_resume.stuck_sessions_since(self.now - 3600, self.db), [])

    def test_startup_prefilter_sees_every_wall_marker(self) -> None:
        self.add_session("ses_insufficient")
        t = self.now * 1000
        error = {"type": "error", "code": "insufficient_quota", "message": "out of credits"}
        self.add_row("ses_insufficient", "assistant", 1, t - 2000, {"finish": "error", "error": error})
        self.add_row("ses_insufficient", "idle", 2, t - 1000, {"outcome": "failed", "error": error})
        self.con.commit()

        self.assertEqual(
            auto_resume.stuck_sessions_since(self.now - 3600, self.db),
            ["ses_insufficient"],
        )

    def test_resume_sessions_reports_only_spawned_sessions(self) -> None:
        self.build_sessions()
        seen: list[str] = []
        with mock.patch.object(
            auto_resume, "find_opencode_cli", return_value=r"C:\fake\opencode-cli.exe"
        ), mock.patch.object(auto_resume, "_continue_in_flight", return_value=False), \
                mock.patch.object(auto_resume.subprocess, "Popen") as popen:
            sent, _notes = auto_resume.resume_sessions(
                ["ses_idle_wall", "ses_finished"],
                db_path=self.db,
                on_sent=seen.append,
            )

        self.assertEqual(sent, 1)
        self.assertEqual(seen, ["ses_idle_wall"])
        popen.assert_called_once()

    def test_resume_sessions_skips_finished_and_active_chats(self) -> None:
        self.build_sessions()
        with mock.patch.object(
            auto_resume, "find_opencode_cli", return_value=r"C:\fake\opencode-cli.exe"
        ), mock.patch.object(auto_resume, "_continue_in_flight", return_value=False), \
                mock.patch.object(auto_resume.subprocess, "Popen") as popen:
            sent, notes = auto_resume.resume_sessions(
                ["ses_idle_wall", "ses_finished", "ses_user_after", "ses_aborted"],
                db_path=self.db,
            )

        self.assertEqual(sent, 1)
        popen.assert_called_once()
        cmd = popen.call_args[0][0]
        self.assertIn("--session", cmd)
        self.assertIn("ses_idle_wall", cmd)
        self.assertEqual(cmd[-1], "continue")
        self.assertTrue(any("ses_finished" in note and "skipped (not_stuck)" in note for note in notes))
        self.assertTrue(any("ses_user_aft" in note and "skipped (not_stuck)" in note for note in notes))
        self.assertTrue(any("ses_aborted" in note and "skipped (not_stuck)" in note for note in notes))

    def test_resume_active_session_never_guesses_when_no_verified_target(self) -> None:
        self.build_sessions()
        with mock.patch.object(auto_resume, "is_auto_resume_enabled", return_value=True), \
                mock.patch.object(auto_resume, "clear_opencode_free_limit", return_value=1), \
                mock.patch.object(
                    auto_resume, "find_opencode_cli", return_value=r"C:\fake\opencode-cli.exe"
                ), mock.patch.object(auto_resume, "_continue_in_flight", return_value=False), \
                mock.patch.object(auto_resume.subprocess, "Popen") as popen, \
                mock.patch.object(auto_resume.subprocess, "run") as run:
            ok_empty, msg_empty = auto_resume.resume_active_session(None, db_path=self.db)
            ok_done, msg_done = auto_resume.resume_active_session(["ses_finished"], db_path=self.db)

        self.assertFalse(ok_empty)
        self.assertIn("no chat verified", msg_empty)
        self.assertFalse(ok_done)
        self.assertIn("skipped (not_stuck)", msg_done)
        popen.assert_not_called()
        run.assert_not_called()

    def test_an_in_flight_continue_is_not_duplicated(self) -> None:
        self.build_sessions()
        with mock.patch.object(
            auto_resume, "find_opencode_cli", return_value=r"C:\fake\opencode-cli.exe"
        ), mock.patch.object(auto_resume, "_continue_in_flight", return_value=True), \
                mock.patch.object(auto_resume.subprocess, "Popen") as popen:
            sent, notes = auto_resume.resume_sessions(["ses_idle_wall"], db_path=self.db)

        self.assertEqual(sent, 0)
        self.assertTrue(any("continue already running" in note for note in notes))
        popen.assert_not_called()

    def test_guard_rescue_uses_the_same_stuck_rule(self) -> None:
        self.build_sessions()
        with mock.patch.object(zen_guard, "OPENCODE_DB_FILE", self.db):
            self.assertEqual(zen_guard._sessions_stuck_on_wall(self.now), ["ses_idle_wall"])


class GuardDispatchTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.db = self.base / "opencode.db"
        self.state_file = self.base / "state.json"
        self.log_file = self.base / "guard.log"
        self.now = NOW
        con = sqlite3.connect(self.db)
        con.execute(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, time_archived INTEGER)"
        )
        con.execute(
            "CREATE TABLE session_message ("
            "id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, "
            "time_created INTEGER, data TEXT)"
        )
        t = self.now * 1000
        for sid in ("ses_stuck", "ses_done"):
            con.execute("INSERT INTO session_v2 VALUES (?, ?, NULL)", (sid, "", ))
            con.execute(
                "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)",
                (f"{sid}-1", sid, "assistant", 1, t - 2000, json.dumps({"finish": "error", "error": wall_error()})),
            )
            con.execute(
                "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)",
                (f"{sid}-2", sid, "idle", 2, t - 1000, json.dumps({"outcome": "failed", "error": wall_error()})),
            )
        # ses_done was retried and finished after its wall.
        con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)",
            ("ses_done-3", "ses_done", "user", 3, t - 500, json.dumps({"text": "continue"})),
        )
        con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)",
            ("ses_done-4", "ses_done", "assistant", 4, t - 400, json.dumps({"finish": "stop"})),
        )
        con.execute(
            "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)",
            ("ses_done-5", "ses_done", "idle", 5, t - 300, json.dumps({"outcome": "succeeded"})),
        )
        con.commit()
        con.close()
        self.state_patch = mock.patch.object(zen_guard, "GUARD_STATE_FILE", self.state_file)
        self.log_patch = mock.patch.object(zen_guard, "GUARD_LOG_FILE", self.log_file)
        self.db_patch = mock.patch.object(zen_guard, "OPENCODE_DB_FILE", self.db)
        self.lane_patch = mock.patch.object(zen_guard, "LANE_DIR", self.base / "lane")
        self.lane_patch.start()
        self.state_patch.start()
        self.log_patch.start()
        self.db_patch.start()

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.log_patch.stop()
        self.state_patch.stop()
        self.lane_patch.stop()
        self._tmp.cleanup()

    def run_dispatch(self, pending: dict[str, int]):
        state = dict(zen_guard._default_state())
        state["pending"] = pending
        self.state_file.write_text(json.dumps(state), encoding="utf-8")
        with mock.patch.object(auto_resume, "is_auto_resume_enabled", return_value=True), \
                mock.patch.object(auto_resume, "clear_opencode_free_limit", return_value=0), \
                mock.patch.object(
                    auto_resume, "find_opencode_cli", return_value=r"C:\fake\opencode-cli.exe"
                ), mock.patch.object(auto_resume, "_continue_in_flight", return_value=False), \
                mock.patch.object(auto_resume.subprocess, "Popen") as popen, \
                mock.patch.object(zen_guard.time, "sleep"):
            zen_guard._dispatch_auto_resume(state)
        return popen, json.loads(self.state_file.read_text(encoding="utf-8"))

    def test_finished_chat_is_not_sent_continue_and_is_cleared_from_pending(self) -> None:
        popen, saved = self.run_dispatch({"ses_done": self.now - 60})
        popen.assert_not_called()
        self.assertEqual(saved["pending"], {})
        self.assertNotIn("ses_done", saved["resumed"])
        log = self.log_file.read_text(encoding="utf-8")
        self.assertIn("[auto-resume] not sent", log)
        self.assertIn("skipped (not_stuck)", log)

    def test_stuck_chat_is_sent_continue_once(self) -> None:
        popen, saved = self.run_dispatch({"ses_stuck": self.now - 60})
        popen.assert_called_once()
        cmd = popen.call_args[0][0]
        self.assertIn("ses_stuck", cmd)
        self.assertEqual(cmd[-1], "continue")
        self.assertEqual(saved["pending"], {})
        self.assertIn("ses_stuck", saved["resumed"])
        self.assertIn("[auto-resume] sent ->", self.log_file.read_text(encoding="utf-8"))

    def test_failed_spawn_does_not_mark_the_chat_resumed(self) -> None:
        state = dict(zen_guard._default_state())
        state["pending"] = {"ses_stuck": self.now - 60}
        self.state_file.write_text(json.dumps(state), encoding="utf-8")
        with mock.patch.object(auto_resume, "is_auto_resume_enabled", return_value=True), \
                mock.patch.object(auto_resume, "clear_opencode_free_limit", return_value=0), \
                mock.patch.object(
                    auto_resume, "find_opencode_cli", return_value=r"C:\fake\opencode-cli.exe"
                ), mock.patch.object(auto_resume, "_continue_in_flight", return_value=False), \
                mock.patch.object(
                    auto_resume.subprocess,
                    "Popen",
                    side_effect=OSError("cannot spawn"),
                ), mock.patch.object(zen_guard.time, "sleep"):
            zen_guard._dispatch_auto_resume(state)
        saved = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.assertIn("ses_stuck", saved["pending"])
        self.assertNotIn("ses_stuck", saved["resumed"])
        self.assertIn("not sent ->", self.log_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
