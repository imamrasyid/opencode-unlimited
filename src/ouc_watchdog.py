"""Restarts the keeper and guard when they die or stop reporting.

Runs from a one-minute scheduled task. The worker tasks were registered by an
earlier install and can only be edited with elevation, so recovery lives here:
this process reads the same mutex and heartbeat signals the dashboard shows and
uses the existing tasks to bring a worker back.
"""

from __future__ import annotations

import os
import re
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from ouc_common import (
    GUARD_LOG_FILE,
    KEEPER_LOG_FILE,
    LANE_DIR,
    SCRIPTS_DIR,
    TASK_GUARD,
    TASK_KEEPER,
    append_log,
    ensure_dirs,
    is_mutex_held,
    run_hidden,
    task_enabled,
)

WATCHDOG_LOG_FILE = LANE_DIR / "watchdog.log"
# Written when the user deliberately stops the lane. The watchdog must never
# start a worker back behind the user's back while this marker exists.
WORKERS_OFF_FILE = LANE_DIR / "workers_off.flag"
# Same ceiling the dashboard uses: the guard writes every 10s and the keeper
# every 45s, so a few quiet minutes means the process is wedged, not busy.
STALE_SECONDS = 240.0
# After asking Task Scheduler to start a worker, wait for the worker's mutex
# and fresh heartbeat instead of trusting schtasks' exit code alone.
RECOVERY_VERIFY_ATTEMPTS = 10
RECOVERY_VERIFY_INTERVAL = 1.0

WORKERS = (
    {
        "name": "keeper",
        "script": "warp_keeper.py",
        "mutex": "OpencodeUnlimitedKeeper",
        "task": TASK_KEEPER,
        "heartbeat": KEEPER_LOG_FILE.parent / "heartbeat.txt",
    },
    {
        "name": "guard",
        "script": "zen_guard.py",
        "mutex": "OpencodeUnlimitedGuard",
        "task": TASK_GUARD,
        "heartbeat": GUARD_LOG_FILE.parent / "heartbeat.txt",
    },
)


def _heartbeat_age(path: Path) -> float | None:
    try:
        return max(0.0, time.time() - path.stat().st_mtime)
    except OSError:
        return None


def _start_task(task: str) -> bool:
    try:
        res = run_hidden(["schtasks", "/Run", "/TN", task], timeout=15.0)
        return res.returncode == 0
    except Exception:
        return False


def _norm_process_path(value: str) -> str:
    raw = value.strip().strip('"').strip("'")
    return raw.replace("/", "\\").rstrip("\\").lower()


def _script_arg_matches(arg: str, script_name: str) -> bool:
    """Match a worker script as an absolute path, never as a loose substring."""
    raw = (arg or "").strip().strip('"').strip("'")
    if not raw:
        return False
    norm_raw = _norm_process_path(raw)
    norm_target = _norm_process_path(str(SCRIPTS_DIR / script_name))
    if norm_raw == norm_target:
        return True
    is_abs = (
        bool(re.match(r"^[A-Za-z]:[\\/]", raw))
        or raw.startswith("\\\\")
        or raw.startswith("/")
    )
    if not is_abs:
        return False
    parts = [part for part in norm_raw.split("\\") if part]
    filename = script_name.lower()
    return (
        len(parts) >= 3
        and parts[-1] == filename
        and parts[-2] == "scripts"
        and parts[-3] == "opencode-unlimited"
    )


def _has_worker_flag(args: list[str], worker_flag: str) -> bool:
    tokens = [str(arg).strip().strip('"').strip("'").lower() for arg in args]
    flag = worker_flag.lower()
    for index, token in enumerate(tokens):
        if token == "--worker" and index + 1 < len(tokens) and tokens[index + 1] == flag:
            return True
        if token == f"--worker={flag}":
            return True
    return False


_SCRIPT_WORKER_FLAGS = {
    "warp_keeper.py": "keeper",
    "zen_guard.py": "guard",
    "ouc_watchdog.py": "watchdog",
}


def _kill_script(script: str) -> int:
    """Terminate python processes running this worker script."""
    try:
        import psutil
    except Exception:
        return 0
    script_name = Path(str(script)).name
    worker_flag = _SCRIPT_WORKER_FLAGS.get(script_name.lower())
    me = os.getpid()
    killed = 0
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            pid = getattr(proc, "pid", 0)
            if not pid or pid == me:
                continue
            name = (proc.info.get("name") or "").lower()
            if name not in ("python.exe", "pythonw.exe"):
                continue
            args = [str(arg) for arg in (proc.info.get("cmdline") or [])]
            script_hit = any(
                _script_arg_matches(arg, script_name) for arg in args[1:]
            )
            flag_hit = bool(worker_flag) and _has_worker_flag(args, worker_flag)
            if script_hit or flag_hit:
                proc.kill()
                killed += 1
        except Exception:
            continue
    return killed


def _wait_for_recovery(worker: dict) -> bool:
    """Wait until the restarted worker holds its mutex and reports fresh."""
    for attempt in range(RECOVERY_VERIFY_ATTEMPTS):
        if is_mutex_held(worker["mutex"]):
            age = _heartbeat_age(worker["heartbeat"])
            if age is not None and age <= STALE_SECONDS:
                return True
        if attempt + 1 < RECOVERY_VERIFY_ATTEMPTS:
            time.sleep(RECOVERY_VERIFY_INTERVAL)
    return False


def check(worker: dict) -> str:
    """Bring one worker back if needed; returns an action name, or ''."""
    if WORKERS_OFF_FILE.is_file():
        return ""
    if not task_enabled(worker["task"]):
        return ""
    alive = is_mutex_held(worker["mutex"])
    age = _heartbeat_age(worker["heartbeat"])
    if alive and age is not None and age <= STALE_SECONDS:
        return ""
    if alive:
        # The mutex is still held, so the task would refuse to start another
        # copy. Only a wedged process (or one with no heartbeat at all) gets
        # killed; a fresh start writes its first heartbeat within seconds.
        killed = _kill_script(worker["script"])
        time.sleep(1.0)
        started = _start_task(worker["task"])
        ok = started and _wait_for_recovery(worker)
        reason = "no heartbeat" if age is None else f"{age:.0f}s without a heartbeat"
        return f"restarted {worker['name']} after {reason} (killed {killed}): {'ok' if ok else 'failed'}"
    started = _start_task(worker["task"])
    ok = started and _wait_for_recovery(worker)
    return f"started {worker['name']} (not running): {'ok' if ok else 'failed'}"


def main() -> int:
    ensure_dirs()
    for worker in WORKERS:
        try:
            action = check(worker)
        except Exception as exc:
            append_log(WATCHDOG_LOG_FILE, f"{worker['name']} check failed: {exc}")
            continue
        if action:
            append_log(WATCHDOG_LOG_FILE, action)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
