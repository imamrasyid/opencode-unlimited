"""Auto-resume for Switchback.

Automatically detects when a rate limit is bypassed, clears client-side database
lockouts (free-limit / go-upsell), and sends a 'continue' action only to OpenCode
sessions whose newest turn is still sitting on the quota error.

Targeting is deliberately strict: a session is resumed only when OpenCode's own
database confirms that its latest user/assistant/idle row is the wall error
itself. Finished, active, archived, or differently-errored chats are skipped.
There is no keyboard typing and no "latest session" guess.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from ouc_common import (
    LANE_DIR,
    atomic_write_text,
    clean_child_env,
    find_opencode_cli,
    opencode_command,
)

AUTO_RESUME_FLAG = LANE_DIR / "auto_resume.flag"
OPENCODE_DB_FILE = Path.home() / ".local" / "share" / "opencode" / "opencode.db"

# Markers that identify the client-side wall in the structured error object.
_WALL_ERROR_MARKERS = (
    "freeusagelimiterror",
    "provider.free-limit",
    "free usage limit",
    "quotaexceeded",
    "quota exceeded",
    "quota_exceeded",
    "free-tier usage limit",
    "free usage exceeded",
    "usage limit reached",
    "exceeded your current quota",
    "credits exhausted",
    "insufficient_quota",
    "resource_exhausted",
    "rate limit exceeded",
    "rate_limit_exceeded",
    "rate limited",
    "ratelimited",
    "too many requests",
)

# SQL pre-filter for startup rescue: only sessions that mentioned a wall error.
# Keep this derived from the runtime markers so a new marker cannot be honoured
# by session_wall_status while being invisible to the startup rescue query.
_WALL_SQL_MARKERS = tuple(f"%{marker}%" for marker in _WALL_ERROR_MARKERS)


def wall_text_hit(text: str) -> bool:
    """True when arbitrary log/error text contains a known wall marker."""
    low = (text or "").lower()
    return any(marker in low for marker in _WALL_ERROR_MARKERS)


def is_auto_resume_enabled() -> bool:
    """Return True if auto-resume is enabled (default is enabled)."""
    if AUTO_RESUME_FLAG.is_file():
        try:
            return AUTO_RESUME_FLAG.read_text(encoding="utf-8").strip() != "0"
        except Exception:
            return True
    return True


def set_auto_resume(enable: bool) -> None:
    """Enable or disable the auto-resume feature."""
    LANE_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_text(AUTO_RESUME_FLAG, "1\n" if enable else "0\n")


def clear_opencode_free_limit() -> int:
    """Delete client-side free-limit and go-upsell lockout rows from drafts.sqlite.

    OpenCode Desktop stores rate limit timestamps in drafts.sqlite (table 'state').
    Even after IP rotation, the UI blocks user prompts until this timestamp is purged.
    """
    candidates = [
        Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "ai.opencode.desktop" / "drafts.sqlite",
        Path.home() / ".config" / "ai.opencode.desktop" / "drafts.sqlite",
        Path.home() / ".local" / "share" / "opencode" / "drafts.sqlite",
    ]
    deleted = 0
    for db_path in candidates:
        if not db_path.is_file():
            continue
        try:
            conn = sqlite3.connect(
                f"file:{db_path.as_posix()}?mode=rw",
                uri=True,
                timeout=5.0,
            )
            try:
                conn.execute("PRAGMA busy_timeout=5000")
                cur = conn.cursor()
                cur.execute(
                    "DELETE FROM state WHERE key IN "
                    "('free-limit', 'go-upsell', 'free_usage_limit', "
                    "'usage_limit', 'quota_exceeded')"
                )
                deleted += cur.rowcount
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass
    return deleted


def _db_path(db_path: Path | str | None) -> Path:
    return Path(db_path) if db_path is not None else OPENCODE_DB_FILE


def _connect_ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(
        f"file:{path.as_posix()}?mode=ro",
        uri=True,
        timeout=3.0,
    )


def _wall_error_hit(data: dict) -> bool:
    """True when the structured error of a message is the quota/rate wall.

    Only the message's own ``error`` object is inspected, so ordinary assistant
    text or user text that merely mentions "rate limit" cannot mark a chat as
    stuck. Legacy rows without an ``error`` key fall back to the whole row.
    """
    error = data.get("error")
    if isinstance(error, (dict, list)):
        haystack = json.dumps(error, ensure_ascii=False).lower()
    elif isinstance(error, str):
        haystack = error.lower()
    elif "error" not in data:
        haystack = json.dumps(data, ensure_ascii=False).lower()
    else:
        return False
    # A bare 429 status is not enough: unrelated throttles/abuse errors also
    # carry it. The structured error must name the quota wall itself.
    return any(marker in haystack for marker in _WALL_ERROR_MARKERS)


def _session_wall_status_conn(conn: sqlite3.Connection, session_id: str) -> str:
    """Classify a session from its newest turn-state row.

    Returns ``stuck`` only when OpenCode still records the quota error as the
    session's last state. Anything newer (a user retry, another assistant step,
    a successful idle, a different error, archival) makes it ``not_stuck``.
    """
    if not session_id:
        return "missing"
    row = conn.execute(
        "SELECT time_archived FROM session_v2 WHERE id = ?",
        (session_id,),
    ).fetchone()
    if row is None:
        return "missing"
    if row[0] is not None:
        return "archived"

    columns = {r[1] for r in conn.execute("PRAGMA table_info(session_message)")}
    if "type" in columns:
        order = "time_created DESC, seq DESC" if "seq" in columns else "time_created DESC, rowid DESC"
        latest = conn.execute(
            "SELECT type, data FROM session_message "
            "WHERE session_id = ? AND (type IN ('user', 'assistant', 'idle') OR type IS NULL) "
            f"ORDER BY {order} LIMIT 1",
            (session_id,),
        ).fetchone()
    else:
        # Legacy/minimal test schema: every row is an assistant-like row.
        latest = conn.execute(
            "SELECT NULL, data FROM session_message "
            "WHERE session_id = ? ORDER BY time_created DESC, rowid DESC LIMIT 1",
            (session_id,),
        ).fetchone()
    if not latest:
        return "not_stuck"

    try:
        data = json.loads(latest[1] or "{}")
    except (TypeError, ValueError):
        return "not_stuck"
    if not isinstance(data, dict):
        return "not_stuck"

    kind = (latest[0] or "assistant").lower()
    if kind == "user":
        return "not_stuck"
    if kind == "idle":
        if data.get("outcome") != "failed":
            return "not_stuck"
        return "stuck" if _wall_error_hit(data) else "not_stuck"
    if kind == "assistant":
        if data.get("finish") != "error":
            return "not_stuck"
        return "stuck" if _wall_error_hit(data) else "not_stuck"
    return "not_stuck"


def session_wall_status(session_id: str, db_path: Path | str | None = None) -> str:
    """Return ``stuck``, ``not_stuck``, ``archived``, ``missing`` or ``unknown``."""
    path = _db_path(db_path)
    if not path.is_file():
        return "unknown"
    try:
        conn = _connect_ro(path)
    except Exception:
        return "unknown"
    try:
        return _session_wall_status_conn(conn, session_id)
    except Exception:
        return "unknown"
    finally:
        try:
            conn.close()
        except Exception:
            pass


def stuck_sessions_since(cutoff_ts: float, db_path: Path | str | None = None) -> list[str]:
    """Chats that hit a wall since ``cutoff_ts`` and are still stuck on it now."""
    path = _db_path(db_path)
    if not path.is_file():
        return []
    try:
        conn = _connect_ro(path)
    except Exception:
        return []
    try:
        cutoff_ms = int(float(cutoff_ts) * 1000)
        clause = " OR ".join(["m.data LIKE ?"] * len(_WALL_SQL_MARKERS))
        rows = conn.execute(
            "SELECT DISTINCT m.session_id FROM session_message AS m "
            "JOIN session_v2 AS s ON s.id = m.session_id "
            "WHERE s.time_archived IS NULL AND m.time_created >= ? "
            f"AND ({clause})",
            (cutoff_ms, *_WALL_SQL_MARKERS),
        ).fetchall()
        stuck: list[str] = []
        for (session_id,) in rows:
            sid = str(session_id)
            if _session_wall_status_conn(conn, sid) == "stuck":
                stuck.append(sid)
        return stuck
    except Exception:
        return []
    finally:
        try:
            conn.close()
        except Exception:
            pass


_SESSION_ID_RE = re.compile(r"\bsessionID=(ses_[A-Za-z0-9]+)")


def session_id_in(line: str) -> str:
    """The OpenCode session a log line belongs to ('' if none). Wall errors carry 'sessionID=ses_...'."""
    match = _SESSION_ID_RE.search(line or "")
    return match.group(1) if match else ""


def _session_directory(session_id: str, db_path: Path | str | None = None) -> str:
    path = _db_path(db_path)
    try:
        conn = _connect_ro(path)
        try:
            row = conn.execute("SELECT directory FROM session_v2 WHERE id = ?", (session_id,)).fetchone()
        finally:
            conn.close()
        return str(row[0] or "") if row else ""
    except Exception:
        return ""


def _continue_in_flight(oc: str, session_id: str) -> bool:
    """True when a 'continue' run for this session is already alive.

    Starting a second one would create a duplicate turn in the same chat, so
    the existing run is left alone instead of being killed or duplicated.
    """
    try:
        import psutil
    except Exception:
        return False
    exe_name = Path(oc).name.lower()
    try:
        for proc in psutil.process_iter(["name", "cmdline"]):
            try:
                name = (proc.info.get("name") or "").lower()
                cmd = proc.info.get("cmdline") or []
                if not cmd:
                    continue
                joined = " ".join(cmd).lower()
                is_oc = name == exe_name or "opencode" in joined
                if is_oc and "run" in cmd and session_id in cmd and cmd[-1:] == ["continue"]:
                    return True
            except Exception:
                continue
    except Exception:
        pass
    return False


def resume_sessions(
    session_ids: list[str],
    db_path: Path | str | None = None,
    on_sent=None,
) -> tuple[int, list[str]]:
    """Send 'continue' only to listed sessions whose newest row is still the wall.

    ``on_sent(session_id)`` is called only after a process was actually spawned,
    so callers can record the exact chats that were handled instead of assuming
    every verified chat was sent.
    """
    wanted = list(dict.fromkeys(s for s in session_ids if s))
    if not wanted:
        return 0, []
    oc = find_opencode_cli()
    if not oc:
        return 0, ["OpenCode CLI not found"]
    sent, notes = 0, []
    for sid in wanted:
        status = session_wall_status(sid, db_path)
        if status != "stuck":
            notes.append(f"{sid[:12]}: skipped ({status})")
            continue
        if _continue_in_flight(oc, sid):
            notes.append(f"{sid[:12]}: skipped (continue already running)")
            continue
        directory = _session_directory(sid, db_path)
        cwd = directory if (directory and os.path.isdir(directory)) else None
        try:
            kwargs: dict = {"cwd": cwd, "close_fds": True, "env": clean_child_env()}
            if sys.platform == "win32":
                kwargs["creationflags"] = 0x08000000 | 0x00000008
            else:
                kwargs["start_new_session"] = True
            subprocess.Popen(opencode_command(oc, ["run", "--session", sid, "continue"]), **kwargs)
            sent += 1
            if on_sent is not None:
                try:
                    on_sent(sid)
                except Exception as exc:
                    notes.append(f"{sid[:12]}: sent, but callback failed: {exc}")
        except Exception as exc:
            notes.append(f"{sid[:12]}: {exc}")
    return sent, notes


def resume_active_session(
    session_ids: list[str] | None = None,
    db_path: Path | str | None = None,
    on_sent=None,
) -> tuple[bool, str]:
    """Resume verified chats waiting on the limit; never guesses a target."""
    if not is_auto_resume_enabled():
        return False, "Auto-resume is disabled."

    cleared = clear_opencode_free_limit()
    details = []
    if cleared > 0:
        details.append(f"cleared {cleared} rate limit entries from database")

    wanted = list(dict.fromkeys(s for s in (session_ids or []) if s))
    if not wanted:
        details.append("no chat verified as waiting on the limit - nothing sent")
        return False, " | ".join(details)

    sent, notes = resume_sessions(wanted, db_path=db_path, on_sent=on_sent)
    details.append(f"sent 'continue' to {sent} of {len(wanted)} chat(s) that hit the limit")
    details.extend(notes)
    if sent:
        return True, " | ".join(details)
    return False, " | ".join(details)
