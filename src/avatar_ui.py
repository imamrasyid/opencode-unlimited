"""Switchback - control center GUI (made by Avatar)."""

from __future__ import annotations

import copy
import ctypes
import datetime
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

# Support frozen PyInstaller bundle as well as direct execution from windows/
def _bundle_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent


_BUNDLE = _bundle_dir()
if str(_BUNDLE) not in sys.path:
    sys.path.insert(0, str(_BUNDLE))

import edge_pool
import psutil
import updater
import versioning
import webview

from ouc_common import (
    AUTOSTART_RUN_KEY,
    BIN_DIR,
    CREATE_NO_WINDOW,
    DEST_DIR,
    GUARD_LOG_FILE,
    GUARD_STATE_FILE,
    KEEPER_LOG_FILE,
    LANE_DIR,
    OPENCODE_LOG_FILE,
    SCRIPTS_DIR,
    RELAY_PORT,
    SERVICE_PROXY_PORT,
    TASK_GUARD,
    TASK_KEEPER,
    TASK_WATCHDOG,
    acquire_single_instance_mutex,
    append_log,
    assign_process_to_job,
    atomic_write_text,
    clean_child_env,
    clear_pyinstaller_dll_directory,
    create_kill_on_close_job,
    ensure_dirs,
    file_lock,
    focus_existing_window,
    ensure_warp_mode,
    fetch_opencode_aaaa_pool,
    find_opencode_cli,
    find_opencode_desktop,
    find_warp_cli,
    get_egress_ip,
    get_warp_local_v6,
    hop_once,
    hop_report,
    is_admin,
    is_cloudflare_v6,
    is_keeper_paused,
    is_mutex_held,
    keeper_pause_ctx,
    normalize_v6_64,
    opencode_command,
    redact_proxy_credentials,
    repair_warp_registration,
    run_hidden,
    run_warp,
    service_proxy_wired,
    task_enabled,
    task_exists,
    warp_mode_info,
    warp_registration_healthy,
    warp_status,
)
from ouc_firewall import install_killswitch, is_killswitch_installed, remove_killswitch

WINDOW_TITLE = f"Switchback v{versioning.APP_VERSION} - Made by Avatar"
DETACHED_PROCESS = 0x00000008
_WORKER_FILES = (
    "ouc_common.py",
    "edge_pool.py",
    "ouc_firewall.py",
    "zen_relay.py",
    "zen_proxy.py",
    "zen_lane.py",
    "warp_keeper.py",
    "zen_guard.py",
    "zen_hop.py",
    "doctor.py",
    "tor_manager.py",
    "proxy_chain.py",
    "clean_endpoint.py",
    "auto_resume.py",
    "account_pool.py",
    "desktop_brand.py",
    "ouc_watchdog.py",
    "versioning.py",
    "update_trust.py",
    "updater.py",
)
_SERVICE_ENV_KEYS = (
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "https_proxy",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
)
# Written when the user stops the lane on purpose, so the app does not start it
# again at the next launch. Cleared by any start.
WORKERS_OFF_FILE = LANE_DIR / "workers_off.flag"


def _guard_state_lock_path() -> Path:
    state_file = Path(GUARD_STATE_FILE)
    return state_file.with_name(state_file.name + ".lock")


def _edge_override_lock_path() -> Path:
    return Path(LANE_DIR) / "edge_override.txt.lock"
# A real request through the local proxy is the only check that proves traffic
# gets in and out; a listening port alone can hide a dead tunnel.
PROBE_URL = "https://opencode.ai/"
PROBE_DIRECT_URL = "https://cloudflare.com/cdn-cgi/trace"
PROBE_EVERY = 120.0
PROBE_TIMEOUT = 8.0
HEARTBEAT_STALE = 240.0

# Auto-repair only touches connectivity, never the user's selected route or
# OpenCode itself. Cooldowns keep a permanent outage from becoming a loop.
AUTO_REPAIR_FILE = LANE_DIR / "auto_repair.json"
AUTO_REPAIR_LOG = LANE_DIR / "auto_repair.log"
AUTO_REPAIR_TICK = 25.0
AUTO_REPAIR_MAX_PER_HOUR = 6
AUTO_REPAIR_COOLDOWNS = {
    "start_keeper": 120.0,
    "restart_keeper": 600.0,
    "connect_warp": 180.0,
    "hop": 300.0,
    "repair_warp": 900.0,
}

# Polling get_state() used to launch warp-cli, schtasks, netsh and process scans
# every 2.5 s. Heavy probes now have short TTLs (force_egress=True bypasses them).
WARP_STATUS_TTL = 6.0
LOCAL_V6_TTL = 6.0
EDGE_SUMMARY_TTL = 5.0
SERVICE_WIRING_TTL = 5.0
TASK_STATUS_TTL = 15.0
BINARY_SCAN_TTL = 30.0
FIREWALL_STATUS_TTL = 15.0
DB_STATS_TTL = 5.0
PATH_STATE_TTL = 15.0
_PROBE_CACHE_INIT_LOCK = threading.Lock()

API_TOKEN_META = "ouc-api-token"
API_TOKEN_RE = re.compile(
    r'<meta\s+name=["\']ouc-api-token["\'][^>]*>\s*', re.IGNORECASE
)
_MASKED_CREDENTIAL_MARKER = "***"


def _inject_api_token(html: str, token: str) -> str:
    """Embed the per-launch WebView2 bridge token in the local UI HTML."""
    if not isinstance(token, str) or not token:
        raise ValueError("API token must be a non-empty string")
    cleaned = API_TOKEN_RE.sub("", html)
    tag = f'<meta name="{API_TOKEN_META}" content="{token}">'
    if "</head>" in cleaned:
        return cleaned.replace("</head>", f"  {tag}\n</head>", 1)
    return tag + cleaned


class ApiTokenGuard:
    """Require the per-launch token on every WebView2 js_api call.

    pywebview exposes every public attribute of ``js_api`` to the page and its
    WebView2 bridge does not check the caller origin. The bundled UI appends
    the random token from its meta tag to every call; a page navigated away
    from our HTML cannot read that token and is rejected before any method runs.
    """

    def __init__(self, api: object, token: str) -> None:
        if not isinstance(token, str) or not token:
            raise ValueError("API token must be a non-empty string")
        self._api = api
        self._expected_token = token
        for name in dir(api):
            if name.startswith("_"):
                continue
            try:
                attr = getattr(api, name)
            except Exception:
                continue
            if callable(attr):
                setattr(self, name, self._wrap(name, attr))

    def _wrap(self, name: str, func):
        expected = self._expected_token

        def guarded(*args):
            if (
                not args
                or not isinstance(args[-1], str)
                or not hmac.compare_digest(args[-1], expected)
            ):
                raise PermissionError(f"unauthorized UI API call: {name}")
            return func(*args[:-1])

        guarded.__name__ = name
        return guarded


def _redact_egress_config(cfg: dict) -> dict:
    """Return a copy of an egress config safe to send back to the UI."""
    out = dict(cfg)
    if "custom_proxy" in out:
        out["custom_proxy"] = redact_proxy_credentials(str(out["custom_proxy"]))
    return out


def _redact_nested(value):
    if isinstance(value, str):
        return redact_proxy_credentials(value)
    if isinstance(value, dict):
        return {k: _redact_nested(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_nested(v) for v in value]
    return value


def _resolve_custom_proxy_input(
    value: str, current_proxy: str
) -> tuple[bool, str, str]:
    """Resolve a masked UI proxy field back to the stored credentials.

    The dashboard only receives ``custom_proxy_display`` (``user:***@host``).
    If the user saves that field unchanged we must keep the real password in
    the config; if it was edited into a different masked value we reject it
    instead of writing ``***`` over the real credential.
    """
    new_text = str(value or "").strip()
    current_text = str(current_proxy or "").strip()
    if not new_text:
        return False, "", "Custom proxy address cannot be empty."
    if _MASKED_CREDENTIAL_MARKER in new_text:
        if (
            current_text
            and redact_proxy_credentials(new_text)
            == redact_proxy_credentials(current_text)
        ):
            return True, current_text, ""
        return (
            False,
            "",
            "The proxy field shows a masked password. Re-enter the full proxy "
            "address to change it.",
        )
    return True, new_text, ""


def _enable_dark_titlebar() -> None:
    """Apply native Windows 10/11 dark mode to the PyWebView window frame."""
    try:
        hwnd = ctypes.windll.user32.FindWindowW(None, WINDOW_TITLE)
        if not hwnd:
            return
        val = ctypes.c_int(1)
        for attr in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
    except Exception:
        pass


def clear_opencode_free_limit() -> int:
    """Delete client-side free-limit and go-upsell lockout rows from drafts.sqlite."""
    try:
        from auto_resume import clear_opencode_free_limit as clear

        return clear()
    except Exception:
        return 0


_BRAND_CACHE: tuple[float, dict] = (0.0, {})
# Reading an archive is not free; the answer changes about once per app update,
# so the health panel holds it for five minutes instead of re-reading on every
# refresh. A press of Apply clears it immediately.
BRAND_CACHE_SECONDS = 300.0


def _desktop_brand_state() -> dict:
    """The desktop copy patch, cached: reading an archive on every refresh is noise."""
    global _BRAND_CACHE
    stamp, cached = _BRAND_CACHE
    if cached and time.time() - stamp < BRAND_CACHE_SECONDS:
        return cached
    try:
        import desktop_brand

        state = desktop_brand.copy_status()
    except Exception:
        state = {}
    _BRAND_CACHE = (time.time(), state)
    return state


def _forget_desktop_brand() -> None:
    global _BRAND_CACHE
    _BRAND_CACHE = (0.0, {})


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return True
    except OSError:
        return False


def _edge_health_summary() -> dict:
    """Read the edge health cache fresh for the UI, never trusting seeds."""
    try:
        return edge_pool.summary(lane_dir=LANE_DIR)
    except Exception as exc:
        return {
            "healthy": [],
            "validated": [],
            "unhealthy": [],
            "unhealthy_detail": [],
            "runtime_failed": [],
            "seed_failures": [],
            "healthy_count": 0,
            "validated_count": 0,
            "unhealthy_count": 0,
            "total": 0,
            "checked_at": None,
            "age_seconds": None,
            "fresh": False,
            "stale": False,
            "has_cache": False,
            "ttl_seconds": int(edge_pool.HEALTH_TTL_SECONDS),
            "gate": {"ok": False, "reason": "error"},
            "gate_ok": False,
            "gate_reason": "error",
            "gate_label": f"edge health unavailable: {exc}",
        }


_UNWIRE_ERROR_MARKERS = (
    "client config could not",
    "client config is not valid JSON",
    "client config is not a JSON object",
)


def _unwire_client_provider(force: bool = False) -> tuple[bool, str]:
    """Restore the client's original provider entry; returns (ok, detail).

    Without ``force`` the patch is kept while something is still listening on
    the relay port. An explicit disable or uninstall passes ``force=True`` so a
    stale provider entry can never survive behind a half-open listener. A
    malformed config is reported as a failure instead of being treated as
    already restored.
    """
    if not force and _port_open(RELAY_PORT):
        return True, "relay is still listening; provider kept"
    try:
        from zen_relay import unwire_client
    except Exception as exc:
        return False, f"provider restore unavailable: {exc}"
    try:
        message = str(unwire_client())
    except Exception as exc:
        return False, f"provider restore failed: {exc}"
    if any(marker in message for marker in _UNWIRE_ERROR_MARKERS):
        return False, message
    return True, message


def _restore_client_provider() -> bool:
    """Undo the relay's provider patch when nothing is listening to serve it.

    An older build pointed the client at the loopback relay and had no way back,
    so a switched-off lane left every model call dialling a closed port and the
    only way to work again was deleting the config. This runs at start and at
    exit: if the relay is up the patch stays, if it is down it is removed.
    """
    if _port_open(RELAY_PORT):
        return False
    ok, _detail = _unwire_client_provider(force=True)
    return ok


def _heartbeat_age(path: Path) -> float | None:
    """Seconds since the worker last wrote its heartbeat, or None if it never did."""
    try:
        return max(0.0, time.time() - path.stat().st_mtime)
    except OSError:
        return None


def _probe_http(url: str, proxy: str | None, timeout: float = PROBE_TIMEOUT) -> tuple[bool, str]:
    """Make one real HTTPS request. Returns (reached, stage).

    Any HTTP answer (even 403/429) proves DNS, TCP, TLS and the tunnel work;
    only transport errors count as failures. Stage is one of: ok, proxy,
    timeout, upstream.
    """
    handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"switchback-probe/{versioning.APP_VERSION}",
            "Cache-Control": "no-cache",
            "Accept": "*/*",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(64)
        return True, "ok"
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return (False, "upstream") if exc.code in (407, 502, 503, 504) else (True, "ok")
    except Exception as exc:
        text = str(getattr(exc, "reason", exc)).lower()
        if "connection refused" in text or "errno 10061" in text or "actively refused" in text:
            return False, "proxy"
        if "timed out" in text or "timeout" in text:
            return False, "timeout"
        return False, "upstream"


def _tail_lines(path: Path, count: int = 75) -> list[str]:
    if not path.is_file():
        return []
    try:
        size = path.stat().st_size
        read_bytes = min(size, 131_072)
        with path.open("rb") as fh:
            if size > read_bytes:
                fh.seek(size - read_bytes)
            text = fh.read(read_bytes).decode("utf-8", errors="replace")
        lines = text.splitlines()
        return lines[-count:]
    except Exception:
        return []


# EPIPE is deliberately absent: OpenCode reports a closed stdout/stderr pipe as
# "Error: EPIPE: broken pipe, write" with role=cli, which is local and must not
# raise the network banner. Upstream write failures still carry fetch failed,
# UND_ERR_*, or ECONNRESET.
_NET_ERROR_RE = re.compile(
    r"ECONNRESET|ECONNREFUSED|ECONNABORTED|ETIMEDOUT|ENETUNREACH|"
    r"EHOSTUNREACH|ENOTFOUND|EAI_AGAIN|CF_HAPPY_EYEBALLS|UND_ERR_|"
    r"Transport error|fetch failed",
    re.IGNORECASE,
)
_UPSTREAM_503_RE = re.compile(
    r"AI_APICallError|statusCode[=:\s]+503|Request failed with status 503",
    re.IGNORECASE,
)
_LOG_TS_RE = re.compile(r"^timestamp=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")


def _recent_network_errors(lines: list[str], max_age: float = 600.0) -> list[str]:
    """Upstream connection failures OpenCode logged in the last few minutes.

    OpenCode's own ``http.status=503`` replies are not upstream failures, so
    the match list is limited to transport errors and provider 503s.
    """
    cutoff = time.time() - max_age
    found: list[str] = []
    for line in lines:
        if not (_NET_ERROR_RE.search(line) or _UPSTREAM_503_RE.search(line)):
            continue
        stamp = _LOG_TS_RE.match(line)
        if not stamp:
            continue
        try:
            when = datetime.datetime.strptime(
                stamp.group(1), "%Y-%m-%dT%H:%M:%S"
            ).replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
        if when.timestamp() < cutoff:
            continue
        text = _LOG_TS_RE.sub("", line).replace("\\n", " ").strip()
        for marker in ("level=ERROR ", "level=WARN "):
            if text.startswith(marker):
                text = text[len(marker):]
                break
        found.append(redact_proxy_credentials(text[:260]))
    return found[-3:]


def _read_db_stats() -> dict[str, int]:
    db_path = Path.home() / ".local" / "share" / "opencode" / "opencode.db"
    out = {"projects": 0, "sessions": 0, "messages": 0}
    if not db_path.is_file():
        return out
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        try:
            for key, table in (("projects", "project"), ("sessions", "session_v2"), ("messages", "session_message")):
                row = conn.execute(f"SELECT count(*) FROM {table}").fetchone()
                if row:
                    out[key] = int(row[0])
        finally:
            conn.close()
    except Exception:
        pass
    return out


def _find_pythonw() -> str | None:
    if not getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        pw = exe.with_name("pythonw.exe")
        return str(pw if pw.is_file() else exe)
    for cmd in ("pythonw.exe", "python.exe"):
        found = shutil.which(cmd)
        if found and "WindowsApps" not in found:
            return found
    return None


def _cmd_quote_path(value: Path | str) -> str:
    """Quote a path embedded in a .cmd shim, escaping percent expansion."""
    return '"' + str(value).replace("%", "%%") + '"'


def _write_cmd_wrapper(path: Path, content: str) -> None:
    """Write a .cmd shim atomically, switching to UTF-8 for non-ASCII paths.

    cmd.exe reads batch files in the active console code page, so a UTF-8 shim
    needs ``chcp 65001`` before the first non-ASCII line. ASCII shims keep the
    plain fast path and leave the console code page alone. The write goes
    through a same-directory temp file so a running shell never sees a
    half-written shim.
    """
    try:
        content.encode("ascii")
        encoding = "ascii"
    except UnicodeEncodeError:
        lines = content.split("\r\n")
        if lines and lines[0].lower().startswith("@echo off"):
            lines.insert(1, "chcp 65001 >nul")
        content = "\r\n".join(lines)
        encoding = "utf-8"
    atomic_write_text(path, content, encoding=encoding)


def _atomic_copy_file(src: Path, dst: Path) -> None:
    """Copy a script through a same-directory temp file and replace."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent)
    )
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _deploy_installed_identity(build: versioning.BuildInfo) -> None:
    """Record which version the deployed scripts belong to.

    Only write when SCRIPTS_DIR actually lives under this install's DEST_DIR.
    Tests and unusual custom layouts redirect those constants independently,
    and must never be able to stamp the real user's data root.
    """
    try:
        scripts_root = Path(SCRIPTS_DIR).resolve()
        dest_root = Path(DEST_DIR).resolve()
        scripts_root.relative_to(dest_root)
    except (OSError, ValueError):
        return
    installed_path = dest_root / versioning.INSTALLED_INFO_FILE
    existing = None
    try:
        existing = versioning.read_installed_info(installed_path)
    except versioning.VersionError:
        existing = None
    channel = existing.channel if existing is not None else build.channel
    executable = ""
    executable_sha256 = ""
    if getattr(sys, "frozen", False):
        executable = str(Path(sys.executable))
        try:
            executable_sha256 = versioning.file_sha256(executable)
        except OSError:
            executable_sha256 = ""
    elif existing is not None:
        executable = existing.executable
        executable_sha256 = existing.executable_sha256
    installed_at = None
    if existing is not None and existing.version == build.version:
        installed_at = existing.installed_at
    try:
        versioning.record_installed_info(
            version=build.version,
            channel=channel,
            state_schema=build.state_schema,
            executable=executable,
            executable_sha256=executable_sha256,
            source="deploy",
            installed_at=installed_at,
            path=installed_path,
        )
    except (OSError, versioning.VersionError):
        # Deployment of scripts/shims already succeeded; doctor will flag a
        # missing or stale installed.json instead of breaking the whole action.
        pass


def _installed_version_payload() -> dict | None:
    path = Path(DEST_DIR) / versioning.INSTALLED_INFO_FILE
    try:
        info = versioning.read_installed_info(path)
    except versioning.VersionError as exc:
        return {"error": str(exc)}
    return info.to_dict() if info is not None else None


def _version_state() -> dict:
    build = versioning.current_build_info()
    installed = _installed_version_payload()
    installed_version = installed.get("version") if isinstance(installed, dict) else None
    return {
        "current": versioning.APP_VERSION,
        "channel": versioning.APP_CHANNEL,
        "state_schema": versioning.APP_STATE_SCHEMA,
        "build": build.to_dict(),
        "installed": installed,
        "installed_version": installed_version or "",
    }


def _resolve_update_paths() -> updater.UpdatePaths:
    """Explicitly scope updater paths to the module roots at call time.

    Resolving here instead of at import keeps updater reads/writes inside
    patched test roots (DEST_DIR / LANE_DIR) and never the real user profile.
    """
    return updater.UpdatePaths(dest_dir=Path(DEST_DIR), lane_dir=Path(LANE_DIR))


def _default_update_snapshot(current_version: str | None = None) -> dict:
    channel = getattr(versioning, "APP_CHANNEL", "stable")
    if channel not in versioning.CHANNELS:
        channel = versioning.DEFAULT_CHANNEL
    return {
        "current_version": current_version or versioning.APP_VERSION,
        "channel": channel,
        "installed_channel": getattr(versioning, "APP_CHANNEL", "stable"),
        "status": "idle",
        "available_version": "",
        "available": {},
        "update_available": False,
        "target_version": "",
        "previous_version": "",
        "staged": False,
        "can_install": False,
        "bundle_size": 0,
        "downloaded_bytes": 0,
        "message": "",
        "last_error": "",
        "last_check_error": "",
        "last_checked_at": 0,
        "updated_at": 0,
        "history": [],
    }


def _switchback_shortcut_paths() -> list[Path]:
    home = Path(os.environ.get("USERPROFILE") or str(Path.home()))
    appdata = Path(
        os.environ.get("APPDATA") or str(home / "AppData" / "Roaming")
    )
    return [
        home / "Desktop" / "Switchback.lnk",
        appdata
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Switchback.lnk",
    ]


def _create_switchback_shortcut(link_path: Path, target: Path) -> bool:
    """Create or refresh one Windows .lnk pointing at the canonical exe."""
    if sys.platform != "win32" or not target.is_file():
        return False
    try:
        link_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False
    quote = AvatarControlApi._ps_quote
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut({quote(str(link_path))}); "
        f"$sc.TargetPath = {quote(str(target))}; "
        f"$sc.WorkingDirectory = {quote(str(target.parent))}; "
        "$sc.Description = 'Switchback control center'; "
        "$sc.Save()"
    )
    try:
        res = run_hidden(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
            timeout=15.0,
        )
    except Exception:
        return False
    return getattr(res, "returncode", 1) == 0 and link_path.is_file()


def _remove_switchback_shortcuts() -> list[str]:
    failures: list[str] = []
    for link in _switchback_shortcut_paths():
        try:
            if link.exists() or link.is_symlink():
                link.unlink()
        except OSError as exc:
            failures.append(f"could not remove shortcut {link}: {exc}")
    return failures


def _ensure_canonical_exe() -> dict:
    """Copy the running frozen exe to DEST_DIR\\Switchback.exe when needed."""
    if not getattr(sys, "frozen", False):
        return {"ok": True, "migrated": False, "skipped": True, "message": ""}
    source = Path(sys.executable)
    target = Path(DEST_DIR) / "Switchback.exe"
    try:
        same = os.path.normcase(os.path.abspath(str(source))) == os.path.normcase(
            os.path.abspath(str(target))
        )
    except OSError:
        same = False
    if same and target.is_file():
        return {"ok": True, "migrated": False, "skipped": False, "message": ""}
    if not source.is_file():
        return {
            "ok": False,
            "migrated": False,
            "skipped": False,
            "message": f"running executable is missing: {source}",
        }
    try:
        unchanged = target.is_file() and (
            versioning.file_sha256(source) == versioning.file_sha256(target)
        )
    except OSError:
        unchanged = False
    if unchanged:
        return {"ok": True, "migrated": False, "skipped": False, "message": ""}
    try:
        _atomic_copy_file(source, target)
    except Exception as exc:
        return {
            "ok": False,
            "migrated": False,
            "skipped": False,
            "message": str(exc),
        }
    return {
        "ok": True,
        "migrated": True,
        "skipped": False,
        "message": f"Copied Switchback.exe to {target}",
    }


def _ensure_frozen_install_integration() -> list[str]:
    """Relocate a portable exe and create shortcuts for frozen installs.

    Non-frozen dev runs and unit tests are a deliberate no-op so patched test
    constants can never touch a real user's Desktop or %LOCALAPPDATA% root.
    """
    if not getattr(sys, "frozen", False):
        return []
    failures: list[str] = []
    relocation = _ensure_canonical_exe()
    if not relocation.get("ok"):
        failures.append(
            f"canonical exe: {relocation.get('message') or 'copy failed'}"
        )
        return failures
    try:
        _deploy_installed_identity(versioning.current_build_info())
    except Exception:
        pass
    target = Path(DEST_DIR) / "Switchback.exe"
    if target.is_file():
        for link in _switchback_shortcut_paths():
            if not _create_switchback_shortcut(link, target):
                failures.append(f"shortcut: could not create {link}")
    return failures


def _deploy_scripts_and_shims() -> dict[str, str]:
    ensure_dirs()
    src_dir = _BUNDLE
    for candidate in (_BUNDLE / "src", _BUNDLE / "windows", _BUNDLE, Path(__file__).resolve().parent):
        if (candidate / "ouc_common.py").is_file():
            src_dir = candidate
            break
    for fname in _WORKER_FILES:
        src = src_dir / fname
        if src.is_file():
            _atomic_copy_file(src, SCRIPTS_DIR / fname)

    # The worker scripts identify themselves from VERSION/build_info.json in
    # their own directory, so deploy those next to the code as one bundle.
    resource_dirs = (
        _BUNDLE,
        _BUNDLE / "src",
        _BUNDLE / "windows",
        Path(__file__).resolve().parent,
        Path(__file__).resolve().parent.parent,
    )
    # Only mirror bundle identity files into DEST_DIR when scripts actually
    # live under DEST_DIR (never for unrelated test/data roots).
    try:
        Path(SCRIPTS_DIR).resolve().relative_to(Path(DEST_DIR).resolve())
        scripts_under_dest = True
    except (OSError, ValueError):
        scripts_under_dest = False
    for fname in (versioning.VERSION_FILE, versioning.BUILD_INFO_FILE):
        src = versioning.find_resource_file(fname, extra_dirs=resource_dirs)
        if src is None:
            continue
        script_dst = Path(SCRIPTS_DIR) / fname
        targets = [script_dst]
        if scripts_under_dest:
            targets.append(Path(DEST_DIR) / fname)
        for dst in targets:
            try:
                same = os.path.normcase(os.path.abspath(str(src))) == os.path.normcase(
                    os.path.abspath(str(dst))
                )
            except OSError:
                same = False
            if not same:
                _atomic_copy_file(src, dst)

    try:
        _deploy_installed_identity(versioning.current_build_info())
    except Exception:
        pass

    py_exe = shutil.which("python.exe")
    if py_exe and "WindowsApps" in py_exe:
        py_exe = None
    if not getattr(sys, "frozen", False):
        py_exe = sys.executable

    if py_exe:
        pyw_exe = str(Path(py_exe).with_name("pythonw.exe"))
        if not Path(pyw_exe).is_file():
            pyw_exe = py_exe
        scripts = SCRIPTS_DIR
        wrappers = {
            "opencode.cmd": f'@echo off\r\n{_cmd_quote_path(py_exe)} {_cmd_quote_path(scripts / "zen_lane.py")} %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-desktop.cmd": f'@echo off\r\nstart "" {_cmd_quote_path(pyw_exe)} {_cmd_quote_path(scripts / "zen_lane.py")} --ouc-desktop %*\r\n',
            "opencode-unlimited-hop.cmd": f'@echo off\r\n{_cmd_quote_path(py_exe)} {_cmd_quote_path(scripts / "zen_hop.py")} %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-unlimited-doctor.cmd": f'@echo off\r\n{_cmd_quote_path(py_exe)} {_cmd_quote_path(scripts / "doctor.py")} %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-unlimited-keeper.cmd": f'@echo off\r\n{_cmd_quote_path(py_exe)} {_cmd_quote_path(scripts / "warp_keeper.py")} %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-unlimited-guard.cmd": f'@echo off\r\n{_cmd_quote_path(py_exe)} {_cmd_quote_path(scripts / "zen_guard.py")} %*\r\nexit /b %ERRORLEVEL%\r\n',
        }
        for name, content in wrappers.items():
            _write_cmd_wrapper(BIN_DIR / name, content)
    elif getattr(sys, "frozen", False):
        exe = sys.executable
        canonical_exe = Path(DEST_DIR) / "Switchback.exe"
        if canonical_exe.is_file():
            exe = str(canonical_exe)
        reset = 'set "PYINSTALLER_RESET_ENVIRONMENT=1"\r\n'
        quoted_exe = _cmd_quote_path(exe)
        wrappers = {
            "opencode.cmd": f'@echo off\r\n{reset}{quoted_exe} --lane %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-desktop.cmd": f'@echo off\r\n{reset}start "" {quoted_exe} --lane --ouc-desktop %*\r\n',
            "opencode-unlimited-hop.cmd": f'@echo off\r\n{reset}{quoted_exe} --hop %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-unlimited-doctor.cmd": f'@echo off\r\n{reset}{quoted_exe} --doctor %*\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-unlimited-keeper.cmd": f'@echo off\r\n{reset}{quoted_exe} --worker keeper\r\nexit /b %ERRORLEVEL%\r\n',
            "opencode-unlimited-guard.cmd": f'@echo off\r\n{reset}{quoted_exe} --worker guard\r\nexit /b %ERRORLEVEL%\r\n',
        }
        for name, content in wrappers.items():
            _write_cmd_wrapper(BIN_DIR / name, content)

    return {"scripts_dir": str(SCRIPTS_DIR), "bin_dir": str(BIN_DIR)}


_WORKER_SCRIPTS = {
    "keeper": ("warp_keeper.py", "keeper"),
    "guard": ("zen_guard.py", "guard"),
    "watchdog": ("ouc_watchdog.py", "watchdog"),
}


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


def _stop_worker_processes(name: str) -> tuple[int, str]:
    """Stop the running keeper/guard/watchdog process without touching tasks or service settings."""
    script_name, worker_flag = _WORKER_SCRIPTS.get(
        name, ("warp_keeper.py" if name == "keeper" else "zen_guard.py", name)
    )
    me = os.getpid()
    targets = []
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            if proc.info["pid"] == me:
                continue
            pname = (proc.info.get("name") or "").lower()
            args = [str(x) for x in (proc.info.get("cmdline") or [])]
            if pname in ("python.exe", "pythonw.exe") and any(
                _script_arg_matches(arg, script_name) for arg in args[1:]
            ):
                targets.append(proc)
            elif _has_worker_flag(args, worker_flag):
                targets.append(proc)
        except Exception:
            pass

    killed = 0
    errors: list[str] = []
    for proc in targets:
        try:
            proc.kill()
            proc.wait(timeout=3.0)
            killed += 1
        except psutil.NoSuchProcess:
            killed += 1
        except psutil.AccessDenied:
            errors.append(f"permission denied for PID {proc.pid}")
        except Exception as exc:
            errors.append(f"PID {proc.pid}: {exc}")
    return killed, "; ".join(errors[:3])


def _broadcast_environment_change() -> None:
    """Tell running shells the user PATH changed.

    Without this a terminal opened right after Connect keeps the environment it
    started with until sign-out, and `opencode` still resolves to whatever was
    found before the shim was added.
    """
    try:
        ctypes.windll.user32.SendMessageTimeoutW(
            0xFFFF,  # HWND_BROADCAST
            0x001A,  # WM_SETTINGCHANGE
            0,
            "Environment",
            0x0002,  # SMTO_ABORTIFHUNG
            2000,
            None,
        )
    except Exception:
        pass


def _update_user_path(add: bool) -> bool:
    import winreg

    target = str(BIN_DIR).rstrip("\\")
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            try:
                cur, reg_type = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                cur, reg_type = "", winreg.REG_EXPAND_SZ
            parts = [p for p in str(cur).split(";") if p and p.rstrip("\\").lower() != target.lower()]
            if add:
                new_parts = [target, *parts]
            else:
                new_parts = parts
            winreg.SetValueEx(key, "Path", 0, reg_type, ";".join(new_parts))
        _broadcast_environment_change()
        return True
    except Exception:
        return False


def _user_path_state() -> tuple[bool, bool]:
    """Return (the shim dir is in the user PATH, it sits first).

    The two are different problems: missing means the install never wired the
    terminal at all, while present-but-not-first means another opencode earlier
    in PATH still wins every command typed in a shell.
    """
    import winreg

    target = str(BIN_DIR).rstrip("\\").lower()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ) as key:
            cur, _ = winreg.QueryValueEx(key, "Path")
    except Exception:
        return False, False
    parts = [p.rstrip("\\").lower() for p in str(cur).split(";") if p]
    if not parts:
        return False, False
    return target in parts, parts[0] == target


def _user_path_has_bin() -> bool:
    present, first = _user_path_state()
    return present and first


_WORKER_JOB: int | None = None


def _get_worker_job() -> int | None:
    global _WORKER_JOB
    if _WORKER_JOB is None:
        _WORKER_JOB = create_kill_on_close_job()
    return _WORKER_JOB


class AvatarControlApi:
    """Backend controller exposed to the Avatar WebView2 UI."""

    def __init__(self) -> None:
        ensure_dirs()
        self._egress_lock = threading.Lock()
        self._egress_v6 = ""
        self._egress_checking = False
        self._last_egress_ts = 0.0
        self._last_local_v6 = ""
        self._edge_pool: list[str] = []
        self._action_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._probe: dict = {"ok": None, "code": "unknown", "ms": 0, "ts": 0}
        self._probe_checking = False
        self._probe_ts = 0.0
        self._state_cache_lock = threading.Lock()
        self._probe_cache: dict[str, tuple[float, object]] = {}
        self._repair_lock = threading.Lock()
        self._repair_last: dict[str, float] = {}
        self._repair_actions: list[dict] = []
        self._repair_status = "Watching for connection problems"
        self._repair_enabled = self._load_repair_setting()
        self._update_paths = _resolve_update_paths()
        self._update_lock = threading.Lock()
        self._update_job_lock = threading.Lock()
        self._update_job_thread: threading.Thread | None = None
        self._update_job_running = False
        self._update_job_kind = ""
        self._update_job_message = ""
        self._update_job_ok: bool | None = None
        self._update_job_result: dict | None = None
        self._update_job_started_at = 0
        self._update_job_finished_at = 0
        self._update_check = None
        self._startup_update_check: dict = {"state": "skipped"}
        self._window = None
        self._close_window = None
        self._update_close_delay = 0.8
        self._refresh_egress_async(force=True)
        self._refresh_pool_async()
        self._refresh_probe_async(force=True)
        self._auto_heal_warp_startup()
        threading.Thread(target=self._auto_repair_loop, daemon=True).start()

    def _acquire_action_lock(self, blocking: bool = False) -> bool:
        """Acquire the shared action lock; reentrant for the same thread.

        Tests and alternate callers sometimes hand us a plain ``threading.Lock``,
        so ownership is tracked here instead of relying on ``RLock``.
        """
        me = threading.get_ident()
        owner = getattr(self, "_action_owner", None)
        if owner == me:
            self._action_depth = int(getattr(self, "_action_depth", 1) or 1) + 1
            return True
        lock = self._action_lock
        acquired = lock.acquire() if blocking else lock.acquire(blocking=False)
        if not acquired:
            return False
        self._action_owner = me
        self._action_depth = 1
        return True

    def _release_action_lock(self) -> None:
        depth = int(getattr(self, "_action_depth", 1) or 1) - 1
        if depth > 0:
            self._action_depth = depth
            return
        self._action_depth = 0
        self._action_owner = None
        self._action_lock.release()

    def _load_repair_setting(self) -> bool:
        try:
            data = json.loads(AUTO_REPAIR_FILE.read_text(encoding="utf-8"))
            return bool(data.get("enabled", True))
        except Exception:
            return True

    def _save_repair_setting(self, enabled: bool) -> None:
        try:
            atomic_write_text(
                AUTO_REPAIR_FILE, json.dumps({"enabled": enabled}), encoding="utf-8"
            )
        except Exception:
            pass

    def _auto_repair_loop(self) -> None:
        # Let startup checks settle before watching; the first pass is cheap.
        time.sleep(20.0)
        while True:
            try:
                if self._repair_enabled:
                    self._auto_repair_tick()
            except Exception as exc:
                self._repair_status = f"Auto-repair hit an internal error: {exc}"
            time.sleep(AUTO_REPAIR_TICK)

    def _auto_repair_tick(self) -> None:
        if not self._acquire_action_lock(blocking=False):
            return  # a user action or rotation is running
        try:
            now = time.monotonic()
            with self._repair_lock:
                recent = [a for a in self._repair_actions if now - a["mono"] < 3600.0]
                if len(recent) >= AUTO_REPAIR_MAX_PER_HOUR:
                    self._repair_status = (
                        "Several repairs did not restore the route. Check the Connection tab; "
                        "auto-repair will try again later."
                    )
                    return

            state = self.get_state()
            services = state["services"]
            warp = state["warp"]
            proxy = state.get("proxy") or {}
            probe = state.get("probe") or {}
            mode = state["egress"].get("mode", "warp")
            wired = state["lane"]["desktop_service_wired"] or state["lane"]["path_wired"]

            action = ""
            reason = ""
            keeper_allowed = services["keeper_running"] or task_enabled(TASK_KEEPER)
            if wired and not services["proxy_listening"] and keeper_allowed:
                action, reason = "start_keeper", "OpenCode is wired to the local proxy but it stopped"
            elif services["keeper_running"] and (
                services["keeper_heartbeat"] is None
                or services["keeper_heartbeat"] > HEARTBEAT_STALE
            ):
                action, reason = "restart_keeper", "The background service stopped responding"
            elif mode in ("warp", "clean") and not warp["connected"] and not warp["rotating"]:
                action, reason = "connect_warp", "WARP is disconnected"
            elif mode in ("warp", "clean") and services["proxy_listening"] and not warp["rotating"]:
                code = probe.get("code", "")
                failing = proxy.get("fallback_active") or code in ("upstream", "timeout")
                if failing:
                    last_hop = self._repair_last.get("hop", 0.0)
                    if proxy.get("fallback_active") and now - last_hop > 600.0 and proxy.get("errors_5m", 0) >= 4:
                        action, reason = "repair_warp", "The tunnel kept failing after an edge change"
                    else:
                        action, reason = "hop", "The local proxy could not reach opencode.ai"
            if not action:
                self._repair_status = "Watching for connection problems"
                return

            with self._repair_lock:
                last = self._repair_last.get(action, 0.0)
                if now - last < AUTO_REPAIR_COOLDOWNS.get(action, 300.0):
                    return
                self._repair_last[action] = now

            self._repair_status = f"Repairing: {reason.lower()}..."
            result = self._run_repair_action(action)
            entry = {
                "ts": int(time.time()),
                "mono": time.monotonic(),
                "action": action,
                "reason": reason,
                "ok": bool(result.get("ok")),
                "message": str(result.get("message", ""))[:240],
            }
            with self._repair_lock:
                self._repair_actions = (self._repair_actions + [entry])[-20:]
            append_log(AUTO_REPAIR_LOG, f"{'ok' if entry['ok'] else 'failed'} {action}: {entry['message']}")
            self._repair_status = (
                f"Repaired: {reason}." if entry["ok"] else f"Could not repair automatically: {entry['message']}"
            )
        finally:
            self._release_action_lock()

    def _run_repair_action(self, action: str) -> dict:
        if action == "start_keeper":
            return self.fix_issue("start_keeper")
        if action == "restart_keeper":
            _stop_worker_processes("keeper")
            time.sleep(1.0)
            return self.toggle_worker("keeper", True)
        if action == "connect_warp":
            return self.warp_connect()
        if action == "hop":
            return self.hop_now()
        if action == "repair_warp":
            return self.repair_warp_connection()
        return {"ok": False, "message": f"Unknown repair action: {action}"}

    def get_auto_repair(self) -> dict:
        with self._repair_lock:
            actions = list(self._repair_actions[-6:])
        return {
            "enabled": self._repair_enabled,
            "status": self._repair_status,
            "actions": list(reversed(actions)),
            "max_per_hour": AUTO_REPAIR_MAX_PER_HOUR,
        }

    def toggle_auto_repair(self, enable: bool) -> dict:
        self._repair_enabled = bool(enable)
        self._save_repair_setting(self._repair_enabled)
        if not self._repair_enabled:
            self._repair_status = "Auto-repair is off"
        else:
            self._repair_status = "Watching for connection problems"
        return {
            "ok": True,
            "message": "Auto-repair is on. It only reconnects the proxy and route; your settings stay as chosen."
            if self._repair_enabled
            else "Auto-repair is off.",
        }

    def _restart_if_wedged(self) -> None:
        """Bring back a worker whose process is alive but stopped reporting.

        The scheduled watchdog covers installs that have one. A machine where
        task registration was refused has nothing but this check, which is why
        a stuck worker used to stay stuck until the next reboot.
        """
        workers = (
            ("keeper", "OpencodeUnlimitedKeeper", KEEPER_LOG_FILE.parent / "heartbeat.txt"),
            ("guard", "OpencodeUnlimitedGuard", GUARD_LOG_FILE.parent / "heartbeat.txt"),
        )
        for name, mutex, heartbeat in workers:
            if not is_mutex_held(mutex):
                continue
            age = _heartbeat_age(heartbeat)
            if age is not None and age <= HEARTBEAT_STALE:
                continue
            _stop_worker_processes(name)
            time.sleep(0.5)
            self.toggle_worker(name, True)
            detail = (
                "had no heartbeat"
                if age is None
                else f"had not reported in {int(age)}s"
            )
            append_log(
                KEEPER_LOG_FILE,
                f"{name} was running but {detail} - restarted",
            )

    def _ensure_lane_running(self) -> None:
        """Start the lane when it is not running and the user has not stopped it.

        The workers are what rotate the route: a dashboard that opens over a
        machine with no keeper, no guard and no logon tasks looks connected and
        never swaps anything. Stopping a worker on purpose writes the flag this
        checks, so an explicit stop survives the next launch.

        Only acts when both processes and both tasks are absent, which is the
        state an uninstall or a failed registration leaves behind.
        """
        if WORKERS_OFF_FILE.is_file():
            return
        self._restart_if_wedged()
        if is_mutex_held("OpencodeUnlimitedKeeper") or is_mutex_held(
            "OpencodeUnlimitedGuard"
        ):
            return
        if task_exists(TASK_KEEPER) or task_exists(TASK_GUARD):
            return
        try:
            self.toggle_autostart(True)
            self.toggle_worker("keeper", True)
            self.toggle_worker("guard", True)
            append_log(
                KEEPER_LOG_FILE,
                "lane was not running (no worker process, no logon task) - started keeper and guard",
            )
        except Exception:
            pass

    def _auto_heal_warp_startup(self) -> None:
        def _check_and_heal() -> None:
            time.sleep(3.0)
            self._ensure_lane_running()
            wb = find_warp_cli()
            if not wb:
                return
            try:
                conn, mode, raw = warp_status(wb)
                raw_lower = raw.lower()
                # Only auto-heal on an explicit handshake MITM or cryptographic failure.
                # A disconnected startup state alone does not justify deleting the registration.
                if ("mitm" in raw_lower) or ("cf_happy_eyeballs" in raw_lower):
                    self.repair_warp_connection()
            except Exception:
                pass

        threading.Thread(target=_check_and_heal, daemon=True).start()

    def _refresh_pool_async(self) -> None:
        def _run() -> None:
            try:
                result = edge_pool.refresh_pool(lane_dir=LANE_DIR, force=True)
                self._edge_pool = list(result.get("healthy") or [])
            except Exception:
                pass

        threading.Thread(target=_run, daemon=True).start()

    def _refresh_egress_async(self, force: bool = False) -> None:
        with self._egress_lock:
            if self._egress_checking:
                return
            if not force and (time.time() - self._last_egress_ts) < 25.0:
                return
            self._egress_checking = True

        def _run() -> None:
            try:
                ip = get_egress_ip(timeout=6.0)
                with self._egress_lock:
                    self._egress_v6 = ip
                    self._last_egress_ts = time.time()
            finally:
                with self._egress_lock:
                    self._egress_checking = False

        threading.Thread(target=_run, daemon=True).start()

    def _refresh_probe_async(self, force: bool = False) -> None:
        """Ask opencode.ai through the local proxy whether traffic really gets in and out."""
        with self._probe_lock:
            if self._probe_checking:
                return
            # After a failure retry sooner (30 s), but don't hammer while the tunnel is fine (120 s).
            limit = 30.0 if self._probe.get("ok") is False else PROBE_EVERY
            if not force and (time.time() - self._probe_ts) < limit:
                return
            self._probe_checking = True

        def _run() -> None:
            started = time.time()
            code = "unknown"
            try:
                # On startup the keeper may still be binding the port: give it a few seconds.
                for _ in range(24):
                    if _port_open(SERVICE_PROXY_PORT):
                        break
                    time.sleep(0.25)
                proxy = f"http://127.0.0.1:{SERVICE_PROXY_PORT}"
                if not _port_open(SERVICE_PROXY_PORT):
                    code = "proxy_down"
                else:
                    reached, stage = _probe_http(PROBE_URL, proxy)
                    if reached:
                        code = "ok"
                    else:
                        direct_ok, _ = _probe_http(PROBE_DIRECT_URL, None, timeout=5.0)
                        code = stage if direct_ok else "offline"
            except Exception:
                code = "upstream"
            finally:
                with self._probe_lock:
                    self._probe = {
                        "ok": code == "ok",
                        "code": code,
                        "ms": int((time.time() - started) * 1000),
                        "ts": int(time.time()),
                    }
                    self._probe_ts = time.time()
                    self._probe_checking = False

        threading.Thread(target=_run, daemon=True).start()

    def _ensure_probe_cache(self) -> None:
        if not hasattr(self, "_probe_cache") or not hasattr(self, "_state_cache_lock"):
            with _PROBE_CACHE_INIT_LOCK:
                if not hasattr(self, "_probe_cache"):
                    self._probe_cache = {}
                if not hasattr(self, "_state_cache_lock"):
                    self._state_cache_lock = threading.Lock()

    def _cached_probe(self, key: str, ttl: float, factory, *, fresh: bool = False):
        self._ensure_probe_cache()
        now = time.monotonic()
        if not fresh:
            with self._state_cache_lock:
                hit = self._probe_cache.get(key)
                if hit is not None and (now - hit[0]) < ttl:
                    return copy.deepcopy(hit[1])
        value = factory()
        with self._state_cache_lock:
            self._probe_cache[key] = (time.monotonic(), copy.deepcopy(value))
        return value

    @staticmethod
    def _probe_warp() -> tuple[str, bool, str, str]:
        warp_bin = find_warp_cli()
        if not warp_bin:
            return "", False, "", "Not Installed"
        connected, mode, status_text = warp_status(warp_bin)
        return warp_bin, connected, mode, status_text

    def get_state(self, force_egress: bool = False) -> dict:
        warp_bin, connected, mode, status_text = self._cached_probe(
            "warp_status",
            WARP_STATUS_TTL,
            self._probe_warp,
            fresh=force_egress,
        )
        local_v6 = self._cached_probe(
            "local_v6",
            LOCAL_V6_TTL,
            lambda: get_warp_local_v6() or "",
            fresh=force_egress,
        )

        egress_mode = "warp"
        try:
            from proxy_chain import get_egress_config
            cfg = get_egress_config()
            egress_mode = cfg.get("mode", "warp")
        except Exception:
            pass

        if egress_mode in ("warp", "clean"):
            if not connected:
                with self._egress_lock:
                    self._egress_v6 = ""
            elif local_v6 != self._last_local_v6:
                self._last_local_v6 = local_v6
                if local_v6:
                    self._refresh_egress_async(force=True)
                else:
                    with self._egress_lock:
                        self._egress_v6 = ""
            else:
                self._refresh_egress_async(force=force_egress)
        else:
            # Tor and custom routes have their own exit addresses; keep the
            # display fresh after guard-side circuit/node rotation as well.
            self._refresh_egress_async(force=force_egress)

        with self._egress_lock:
            egress_v6 = self._egress_v6
            checking_egress = self._egress_checking

        self._refresh_probe_async(force=force_egress)
        with self._probe_lock:
            probe = dict(self._probe)
            probe["checking"] = self._probe_checking

        guard_state = {"blacklist": [], "hops": 0, "last_hop": 0, "current": ""}
        if GUARD_STATE_FILE.is_file():
            try:
                guard_state.update(json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8")))
            except Exception:
                pass

        blacklist = [x for x in guard_state.get("blacklist", []) if x]
        pinned_edge = ""
        last_edge_file = LANE_DIR / "last_edge.txt"
        if last_edge_file.is_file():
            pinned_edge = last_edge_file.read_text(encoding="utf-8").strip()

        edge_override = "auto"
        override_file = LANE_DIR / "edge_override.txt"
        if override_file.is_file():
            val = override_file.read_text(encoding="utf-8").strip()
            if val:
                edge_override = val
        edge_health = self._cached_probe(
            "edge_health",
            EDGE_SUMMARY_TTL,
            _edge_health_summary,
            fresh=force_egress,
        )
        validated_pool = list(edge_health.get("healthy") or [])
        self._edge_pool = validated_pool

        svc_wired = self._cached_probe(
            "service_wired",
            SERVICE_WIRING_TTL,
            service_proxy_wired,
            fresh=force_egress,
        )

        cli_path = self._cached_probe(
            "cli_path",
            BINARY_SCAN_TTL,
            lambda: find_opencode_cli() or "",
            fresh=force_egress,
        )
        desktop_path = self._cached_probe(
            "desktop_path",
            BINARY_SCAN_TTL,
            lambda: find_opencode_desktop() or "",
            fresh=force_egress,
        )
        log_size = OPENCODE_LOG_FILE.stat().st_size if OPENCODE_LOG_FILE.is_file() else 0
        keeper_hb = _heartbeat_age(KEEPER_LOG_FILE.parent / "heartbeat.txt")
        guard_hb = _heartbeat_age(GUARD_LOG_FILE.parent / "heartbeat.txt")
        opencode_lines = _tail_lines(OPENCODE_LOG_FILE, 160)
        recent_errors = _recent_network_errors(opencode_lines)
        proxy: dict = {}
        try:
            from zen_proxy import proxy_status

            proxy = proxy_status()
        except Exception:
            proxy = {}
        proxy["fallback_active"] = (LANE_DIR / "fallback.flag").is_file()
        proxy = _redact_nested(proxy)

        keeper_task, guard_task = self._cached_probe(
            "tasks",
            TASK_STATUS_TTL,
            lambda: (task_exists(TASK_KEEPER), task_exists(TASK_GUARD)),
            fresh=force_egress,
        )
        firewall_installed = self._cached_probe(
            "firewall",
            FIREWALL_STATUS_TTL,
            is_killswitch_installed,
            fresh=force_egress,
        )
        db_stats = self._cached_probe(
            "db_stats", DB_STATS_TTL, _read_db_stats, fresh=force_egress
        )

        def _path_probe() -> tuple[bool, bool]:
            present, first = _user_path_state()
            return present and first, present

        path_wired, path_present = self._cached_probe(
            "path_state", PATH_STATE_TTL, _path_probe, fresh=force_egress
        )

        state = {
            "warp": {
                "installed": bool(warp_bin),
                "bin": warp_bin or "",
                "connected": connected,
                "mode": mode or "unknown",
                "egress_mode": egress_mode,
                "status_text": status_text or ("Connected" if connected else "Disconnected"),
                "adapter_v6": local_v6,
                "egress_v6": egress_v6,
                "egress_ip": egress_v6,
                "egress_prefix": normalize_v6_64(egress_v6) if egress_v6 else "",
                "is_cf": is_cloudflare_v6(egress_v6) if ":" in egress_v6 else False,
                "checking_egress": checking_egress,
                "rotating": is_keeper_paused(),
            },
            "services": {
                "keeper_running": is_mutex_held("OpencodeUnlimitedKeeper"),
                "guard_running": is_mutex_held("OpencodeUnlimitedGuard"),
                "keeper_task": keeper_task,
                "guard_task": guard_task,
                "proxy_listening": _port_open(SERVICE_PROXY_PORT),
                "proxy_port": SERVICE_PROXY_PORT,
                "firewall_installed": firewall_installed,
                "is_admin": is_admin(),
                "auto_resume": self._is_auto_resume_active(),
                "keeper_heartbeat": keeper_hb,
                "guard_heartbeat": guard_hb,
            },
            "lane": {
                "pinned_edge": pinned_edge,
                "edge_override": edge_override,
                "edge_pool": validated_pool,
                "edge_health": edge_health,
                "strict_mode": (LANE_DIR / "strict_proxy.flag").is_file(),
                "cli_path": cli_path,
                "desktop_path": desktop_path,
                "path_wired": path_wired,
                "path_present": path_present,
                "desktop_service_wired": svc_wired,
                "scripts_installed": (SCRIPTS_DIR / "warp_keeper.py").is_file(),
            },
            "stats": {
                "hops": int(guard_state.get("hops", 0) or 0),
                "blacklist_count": len(blacklist),
                "blacklist": list(reversed(blacklist)),
                "last_hop": int(guard_state.get("last_hop", 0) or 0),
                "failed_hops": int(guard_state.get("failed_hops", 0) or 0),
                "backoff_until": int(guard_state.get("backoff_until", 0) or 0),
                "db": db_stats,
                "log_size_bytes": log_size,
            },
            "logs": {
                "guard": [redact_proxy_credentials(line) for line in _tail_lines(GUARD_LOG_FILE, 75)],
                "keeper": [redact_proxy_credentials(line) for line in _tail_lines(KEEPER_LOG_FILE, 75)],
                "opencode": [redact_proxy_credentials(line) for line in opencode_lines[-55:]],
                "proxy": [redact_proxy_credentials(line) for line in _tail_lines(LANE_DIR / "proxy.log", 75)],
            },
            "egress": self._get_egress_state(),
            "proxy": proxy,
            "auto_repair": self.get_auto_repair(),
            "version": _version_state(),
            "update": self._update_state_for_display(),
        }

        state["probe"] = probe
        state["health"] = self._build_health(
            warp_installed=state["warp"]["installed"],
            warp_connected=connected,
            rotating=state["warp"]["rotating"],
            egress=state["egress"],
            keeper_running=state["services"]["keeper_running"],
            guard_running=state["services"]["guard_running"],
            proxy_listening=state["services"]["proxy_listening"],
            svc_wired=svc_wired,
            installed=state["lane"]["scripts_installed"],
            probe=probe,
            guard_backoff=int(guard_state.get("backoff_until", 0) or 0),
            guard_free_wall=int(guard_state.get("free_wall_until", 0) or 0),
            keeper_heartbeat=keeper_hb,
            guard_heartbeat=guard_hb,
            desktop_installed=bool(desktop_path),
            cli_installed=bool(cli_path),
            path_wired=state["lane"]["path_wired"],
            proxy=proxy,
            net_errors=recent_errors,
            edge_health=edge_health,
        )
        return state

    def _build_health(
        self,
        *,
        warp_installed: bool,
        warp_connected: bool,
        rotating: bool,
        egress: dict,
        keeper_running: bool,
        guard_running: bool,
        proxy_listening: bool,
        svc_wired: bool,
        installed: bool,
        probe: dict | None = None,
        guard_backoff: int = 0,
        guard_free_wall: int = 0,
        keeper_heartbeat: float | None = None,
        guard_heartbeat: float | None = None,
        desktop_installed: bool = False,
        cli_installed: bool = False,
        path_wired: bool = False,
        proxy: dict | None = None,
        net_errors: list[str] | None = None,
        edge_health: dict | None = None,
    ) -> dict:
        """Summarise the live state as a short list of plain-language problems with one-click fixes."""
        issues: list[dict] = []
        proxy = proxy or {}
        net_errors = net_errors or []

        def add(level: str, title: str, detail: str, fix: str | None = None, fix_label: str = "Fix it") -> None:
            issues.append({"level": level, "title": title, "detail": detail, "fix": fix, "fix_label": fix_label})

        mode = egress.get("mode", "warp")
        if not installed:
            add(
                "warn",
                "Setup isn't finished",
                "The background service isn't installed yet, so OpenCode isn't protected or auto-rotated.",
                "install",
                "Install",
            )
        if installed and (desktop_installed or cli_installed) and not svc_wired and not path_wired:
            add(
                "warn",
                "OpenCode isn't using Switchback",
                "OpenCode is installed but it's connecting directly, so it will hit the free limit and nothing "
                "will rotate. Press Connect, then reopen OpenCode.",
                "connect_opencode",
                "Connect",
            )
        if (svc_wired or path_wired) and not proxy_listening:
            add(
                "bad",
                "OpenCode can't connect right now",
                "OpenCode is set to go through the local proxy on port 41987, but it isn't running. "
                "Messages fail with ECONNREFUSED until it's back.",
                "start_keeper",
                "Start it",
            )
        elif installed and not keeper_running:
            add(
                "warn",
                "Background protection is off",
                "WARP Keeper isn't running. This window is covering for it, but OpenCode will lose "
                "its connection when you close the app.",
                "start_keeper",
                "Turn on",
            )
        if keeper_running and keeper_heartbeat is not None and keeper_heartbeat > HEARTBEAT_STALE:
            add(
                "bad",
                "Background protection stopped responding",
                f"WARP Keeper is still running but hasn't checked in for {int(keeper_heartbeat // 60)} minutes, "
                "so OpenCode may lose its connection. Press Restart.",
                "restart_workers",
                "Restart",
            )
        if guard_running and guard_heartbeat is not None and guard_heartbeat > HEARTBEAT_STALE:
            add(
                "warn",
                "Auto-rotation stopped responding",
                f"Zen Guard is still running but hasn't checked in for {int(guard_heartbeat // 60)} minutes, "
                "so the free limit won't rotate. Press Restart.",
                "restart_workers",
                "Restart",
            )
        if mode in ("warp", "clean"):
            if not warp_installed:
                add(
                    "bad",
                    "Cloudflare WARP isn't installed",
                    "WARP mode needs the free Cloudflare WARP app (1.1.1.1).",
                    "install_warp",
                    "Download WARP",
                )
            elif not warp_connected and not rotating:
                add("bad", "WARP is disconnected", "Traffic can't go through Cloudflare right now.", "connect_warp", "Connect")
        elif mode == "tor" and not egress.get("tor_active"):
            add("bad", "Tor isn't running", "Tor mode is selected but no Tor proxy is reachable.", "start_tor", "Start Tor")
        if installed and not guard_running:
            add(
                "warn",
                "Auto-rotation is off",
                "Zen Guard isn't running, so when you hit the free limit you'll have to rotate manually.",
                "start_guard",
                "Turn on",
            )

        code = (probe or {}).get("code", "")
        fallback_active = bool(proxy.get("fallback_active"))
        if proxy_listening and fallback_active:
            route = {
                "warp": "Cloudflare WARP",
                "clean": "the clean endpoint",
                "tor": "Tor",
                "custom": "your proxy",
            }.get(mode, "the selected route")
            age = proxy.get("fallback_age")
            when = (
                f"{max(1, int(age // 60))} minute{'s' if int(age // 60) != 1 else ''} ago"
                if isinstance(age, int) and age >= 60
                else "in the last few minutes"
            )
            add(
                "warn",
                "Using a direct connection",
                f"The route through {route} dropped {when}, so OpenCode was sent straight out to stay usable. "
                "It keeps working, but the free limit may not rotate until this is repaired.",
                "start_tor" if mode == "tor" else "hop" if mode == "custom" else "repair_warp",
                "Repair route",
            )
        if proxy_listening and code in ("upstream", "timeout", "offline"):
            if code == "offline":
                add(
                    "bad",
                    "This PC has no internet",
                    "Neither the direct connection nor the local proxy could reach the internet. "
                    "Check Wi-Fi or the network cable, then press Refresh.",
                )
            elif (
                (mode in ("warp", "clean") and warp_connected)
                or (mode == "tor" and egress.get("tor_active"))
                or mode == "custom"
            ):
                hint = {
                    "tor": "Press Start Tor, or pick another connection type in the mode bar.",
                    "custom": "Press Next Node to try another proxy node, or pick another connection type in the mode bar.",
                }.get(mode, "Press Fix WARP, or pick another connection type in the mode bar.")
                add(
                    "bad",
                    "OpenCode can't get through the local proxy",
                    "The local proxy is running, but nothing comes back from opencode.ai. " + hint,
                    "start_tor" if mode == "tor" else "hop" if mode == "custom" else "repair_warp",
                    "Try" if mode in ("tor", "custom") else "Repair",
                )

        stream_resets = int(proxy.get("stream_resets_5m", 0) or 0)
        if proxy_listening and stream_resets >= 2 and not fallback_active:
            fix = "start_tor" if mode == "tor" else "hop"
            label = "Restart Tor" if mode == "tor" else "Rotate route"
            add(
                "warn",
                "Response streams keep dropping",
                f"{stream_resets} live response stream{'s' if stream_resets != 1 else ''} "
                "were cut in the last five minutes. A flaky edge or a provider-side idle "
                "timeout can do this; the route itself is still up. Rotate to move to a "
                "fresh exit, or switch to Tor if it keeps happening.",
                fix,
                label,
            )

        if net_errors and proxy_listening and not fallback_active and code not in (
            "upstream",
            "timeout",
            "offline",
        ):
            sample = net_errors[-1]
            fix = "start_tor" if mode == "tor" else "hop" if mode == "custom" else "repair_warp"
            label = "Restart Tor" if mode == "tor" else "Next node" if mode == "custom" else "Repair"
            add(
                "bad",
                "OpenCode hit a network error",
                f"OpenCode logged a connection failure in the last few minutes: {sample} "
                "Press Repair to rebuild the route; the Proxy tab shows which edge dropped it.",
                fix,
                label,
            )

        if mode in ("warp", "clean") and isinstance(edge_health, dict):
            edge_gate = edge_health.get("gate") or {}
            edge_total = int(edge_health.get("total") or 0)
            edge_healthy = int(edge_health.get("healthy_count") or 0)
            if edge_gate.get("ok") and edge_total > 0 and edge_healthy == 0:
                add(
                    "bad",
                    "No Cloudflare edge is answering",
                    f"All {edge_total} validated edge candidates failed their trace probe. "
                    "Press Repair to rebuild the WARP route, then Re-roll to validate a fresh edge.",
                    "repair_warp",
                    "Repair",
                )

        if guard_free_wall and guard_free_wall > time.time():
            reset = time.strftime("%H:%M", time.localtime(guard_free_wall))
            add(
                "warn",
                "The free limit is not following the IP",
                f"Two confirmed new IPv6 addresses still hit the free limit, so the allowance is no "
                f"longer tied to your address. Rotation is paused until it refills around {reset} "
                f"(your time); the chats waiting on it continue by themselves then, without you typing "
                f"anything. Use another provider, subscribe to OpenCode Go, or press Try now to force "
                f"another address.",
                "hop",
                "Try now",
            )
        elif guard_backoff and guard_backoff > time.time():
            mins = max(1, int((guard_backoff - time.time()) // 60))
            add(
                "warn",
                "Auto-rotation is taking a break",
                f"New addresses kept hitting the free limit right away, so rotation paused for about "
                f"{mins} more minute{'s' if mins != 1 else ''} to avoid a loop. It tries again by itself after "
                "that, or press Try now to get a new IP immediately.",
                "hop",
                "Try now",
            )

        brand_state = _desktop_brand_state()
        if brand_state.get("supported") and not brand_state.get("patched"):
            add(
                "warn",
                "The desktop app still pushes a subscription",
                "OpenCode Desktop replaces the chat box with a card that asks you to subscribe, even "
                "after the free allowance is about to refill by itself. Press Apply and the app is "
                "rewritten with wording that matches what actually happens. Nothing else in the app "
                "changes, and it can be put back the same way.",
                "brand_desktop",
                "Apply",
            )

        bad = any(i["level"] == "bad" for i in issues)
        wired = svc_wired or path_wired
        if rotating:
            status, title, sub = (
                "busy",
                "Rotating to a fresh IP...",
                "This takes about 10-15 seconds. OpenCode will continue automatically.",
            )
        elif bad:
            status, title, sub = "bad", "OpenCode needs attention", "Fix the problem below and OpenCode will work again."
        elif issues:
            status, title, sub = "warn", "Working, with warnings", "OpenCode works, but something below should be turned on."
        elif wired and probe is not None and probe.get("ok") is not True:
            if probe.get("ok") is None:
                status, title, sub = (
                    "warn",
                    "Checking the connection...",
                    "Making sure traffic really gets through the local proxy. This takes a few seconds.",
                )
            else:
                status, title, sub = (
                    "warn",
                    "Couldn't confirm the connection",
                    "The last real test didn't finish. Press Refresh to try again.",
                )
        else:
            status, title = "ok", "Everything is working"
            sub = {
                "tor": "OpenCode is connected through the Tor network.",
                "custom": "OpenCode is connected through your custom proxy.",
            }.get(mode, "OpenCode is connected through Cloudflare WARP and auto-rotates when you hit the limit.")
        return {"status": status, "title": title, "sub": sub, "issues": issues}

    def fix_issue(self, action: str) -> dict:
        """One-click fixes for the problems listed in the health panel."""
        if action == "brand_desktop":
            try:
                import desktop_brand

                ok, message = desktop_brand.apply_copy()
            except Exception as exc:
                return {"ok": False, "message": f"The desktop patch could not run ({exc})."}
            _forget_desktop_brand()
            return {"ok": ok, "message": message}
        if action == "start_keeper":
            res = self.toggle_worker("keeper", True)
            for _ in range(20):
                if _port_open(SERVICE_PROXY_PORT):
                    break
                time.sleep(0.3)
            if _port_open(SERVICE_PROXY_PORT):
                return {
                    "ok": True,
                    "message": "Background service is running. OpenCode can connect again - send 'continue'.",
                }
            return res
        if action == "start_guard":
            return self.toggle_worker("guard", True)
        if action == "restart_workers":
            return self.restart_workers()
        if action == "connect_warp":
            return self.warp_connect()
        if action == "repair_warp":
            return self.repair_warp_connection()
        if action == "hop":
            return self.hop_now()
        if action == "fix_port":
            return self.fix_opencode_service()
        if action == "start_tor":
            return self.toggle_tor_service(True)
        if action == "install":
            return self.install_or_repair()
        if action == "connect_opencode":
            res = self.toggle_desktop_service_proxy(True)
            if not isinstance(res, dict):
                return {"ok": False, "message": "Desktop service wiring returned an unexpected result."}
            if res.get("ok"):
                failures: list[str] = []
                try:
                    deployed = _deploy_scripts_and_shims()
                    if not isinstance(deployed, dict) or not deployed.get("bin_dir"):
                        failures.append("script/shim deployment did not report a shim directory")
                except Exception as exc:
                    failures.append(f"script/shim deployment: {exc}")
                try:
                    if not _update_user_path(True):
                        failures.append("PATH update failed")
                except Exception as exc:
                    failures.append(f"PATH update: {exc}")
                if failures:
                    res = dict(res)
                    res["ok"] = False
                    res["failed"] = failures
                    res["message"] = (
                        "OpenCode is connected to the local proxy, but setup did not finish: "
                        + "; ".join(failures)
                    )
                else:
                    res["message"] = (
                        "OpenCode is connected to the local proxy. Close and reopen OpenCode so it picks up the change."
                    )
            return res
        if action == "install_warp":
            webbrowser.open("https://one.one.one.one/")
            return {"ok": True, "message": "Opened the Cloudflare WARP download page. Install it, then press Refresh."}
        return {"ok": False, "message": "Unknown fix."}

    def fix_everything(self) -> dict:
        """Run every one-click fix the health check suggests, most serious first."""
        order = [
            "install",
            "connect_opencode",
            "start_keeper",
            "restart_workers",
            "connect_warp",
            "start_tor",
            "start_guard",
            "fix_port",
        ]
        done: list[str] = []
        failed: list[str] = []
        manual: list[str] = []
        tried: set[str] = set()
        for _round in range(2):
            health = self.get_state().get("health") or {}
            issues = sorted(health.get("issues", []), key=lambda i: 0 if i.get("level") == "bad" else 1)
            todo = [i for i in issues if i.get("fix") and i["fix"] not in tried]
            if not todo:
                break
            for issue in sorted(todo, key=lambda i: order.index(i["fix"]) if i["fix"] in order else 99):
                fix = issue["fix"]
                tried.add(fix)
                if fix == "install_warp":
                    manual.append("Install Cloudflare WARP (free) from one.one.one.one, then press Fix everything again.")
                    continue
                try:
                    res = self.fix_issue(fix)
                except Exception as exc:
                    res = {"ok": False, "message": str(exc)}
                (done if res.get("ok") else failed).append(issue.get("title", fix))
        final = self.get_state().get("health") or {}
        left = [i.get("title", "") for i in final.get("issues", []) if i.get("level") == "bad"]
        if not left and not manual:
            msg = "Everything is working." if not done else f"Fixed: {', '.join(done)}. Everything is working."
            return {"ok": True, "message": msg, "fixed": done, "remaining": []}
        parts = []
        if done:
            parts.append(f"Fixed: {', '.join(done)}.")
        if failed:
            parts.append(f"Couldn't fix: {', '.join(failed)}.")
        if left:
            parts.append(f"Still not working: {', '.join(left)}.")
        parts += manual
        return {"ok": False, "message": " ".join(parts), "fixed": done, "remaining": left + manual}

    def restart_workers(self) -> dict:
        """Restart the keeper and guard with the code currently deployed, without changing service wiring."""
        if not self._acquire_action_lock(blocking=False):
            return {"ok": False, "message": "Another rotation or setup action is already running."}
        try:
            _deploy_scripts_and_shims()
            for name in ("guard", "keeper"):
                _stop_worker_processes(name)
            time.sleep(1.0)
            for name in ("guard", "keeper"):
                self.toggle_worker(name, True)
            for _ in range(20):
                if _port_open(SERVICE_PROXY_PORT):
                    break
                time.sleep(0.3)
            if _port_open(SERVICE_PROXY_PORT):
                return {"ok": True, "message": "Background service restarted with the current code."}
            return {
                "ok": False,
                "message": "Workers restarted, but the local proxy is not listening yet. Check the Keeper log.",
            }
        finally:
            self._release_action_lock()

    def _get_egress_state(self) -> dict:
        try:
            from proxy_chain import get_egress_config
            from tor_manager import get_active_tor_target, is_portable_tor_running
            from clean_endpoint import KNOWN_CLEAN_ENDPOINTS
            cfg = get_egress_config()
            target = get_active_tor_target()
            from proxy_chain import get_current_custom_proxy
            cur_h, cur_p, cur_i, cur_total = get_current_custom_proxy()
            custom_proxy = cfg.get("custom_proxy", "127.0.0.1:10808")
            return {
                "mode": cfg.get("mode", "warp"),
                "warp_scope": cfg.get("warp_scope", "isolated"),
                # Never send inline credentials to the WebView; the display
                # value masks passwords while keeping host:port readable.
                "custom_proxy_display": redact_proxy_credentials(str(custom_proxy)),
                "custom_type": cfg.get("custom_type", "socks5"),
                "custom_pool_count": cur_total,
                "custom_current_node": f"{cur_h}:{cur_p} (#{cur_i + 1}/{cur_total})",
                "tor_active": bool(target),
                "tor_target": f"{target[0]}:{target[1]}" if target else "Not running",
                "tor_running": is_portable_tor_running(),
                "clean_endpoints": list(KNOWN_CLEAN_ENDPOINTS),
            }
        except Exception as exc:
            fallback_scope = "tun" if sys.platform == "win32" else "isolated"
            return {"mode": "warp", "warp_scope": fallback_scope, "error": redact_proxy_credentials(str(exc)), "clean_endpoints": []}

    def set_warp_scope(self, scope: str) -> dict:
        from proxy_chain import get_egress_config, set_egress_config
        cfg = get_egress_config()
        clean_scope = "tun" if scope.lower().strip() == "tun" else "isolated"
        warp = find_warp_cli()
        mode = str(cfg.get("mode", "warp"))
        if warp and mode in ("warp", "clean"):
            try:
                current_mode, source = warp_mode_info(warp)
            except Exception:
                current_mode, source = "", ""
            wanted_mode = "proxy" if clean_scope == "isolated" else "warp"
            if source == "consumer_overrides" and current_mode and current_mode != wanted_mode:
                actual_scope = "isolated" if current_mode == "proxy" else "tun"
                actual_label = (
                    "App-Only (Isolated Proxy)"
                    if actual_scope == "isolated"
                    else "Full System TUN"
                )
                return {
                    "ok": False,
                    "scope": actual_scope,
                    "message": (
                        f"Cloudflare WARP client controls operation mode ({current_mode}); "
                        f"cannot switch to {clean_scope}. Keep {actual_label} or change "
                        "the Mode setting in the Cloudflare WARP app first."
                    ),
                }
        changed = str(cfg.get("warp_scope", "")) != clean_scope
        set_egress_config(
            mode=mode,
            custom_proxy=cfg.get("custom_proxy", "127.0.0.1:10808"),
            custom_type=cfg.get("custom_type", "socks5"),
            warp_scope=clean_scope,
        )
        if warp and changed and mode in ("warp", "clean"):
            if not warp_registration_healthy(warp):
                repair_warp_registration(warp, 3)
            try:
                from ouc_common import ensure_warp_protocol
                ensure_warp_protocol("wireguard", warp_bin=warp)
            except Exception:
                pass
            ensure_warp_mode(warp, clean_scope)
            run_warp(["connect"], warp_bin=warp)
            connected = False
            for _ in range(8):
                time.sleep(0.8)
                connected, _, raw = warp_status(warp, force=True)
                if connected:
                    break
            self._refresh_egress_async(force=True)
            if not connected:
                detail = (raw or "").strip()
                return {
                    "ok": False,
                    "scope": clean_scope,
                    "message": (
                        f"Scope saved as {clean_scope}, but WARP did not reconnect"
                        + (f": {detail}" if detail else ".")
                    ),
                }
        label = "App-Only (Isolated Proxy)" if clean_scope == "isolated" else "Full System TUN"
        return {"ok": True, "scope": clean_scope, "message": f"WARP scope set to: {label}"}

    def set_egress_mode(self, mode: str, custom_proxy: str = "127.0.0.1:10808", custom_type: str = "socks5") -> dict:
        from proxy_chain import (
            apply_warp_for_egress,
            clear_auto_tor,
            get_egress_config,
            set_egress_config,
        )

        chosen = str(mode).lower().strip()
        if chosen not in ("warp", "tor", "custom", "clean"):
            return {"ok": False, "message": f"Unknown egress mode: {mode}"}
        current = get_egress_config()
        if chosen == "custom":
            ok_proxy, resolved_proxy, proxy_error = _resolve_custom_proxy_input(
                custom_proxy,
                str(current.get("custom_proxy", "127.0.0.1:10808")),
            )
            if not ok_proxy:
                return {"ok": False, "message": proxy_error}
            effective_proxy = resolved_proxy
            effective_type = custom_type
        else:
            # Switching to WARP/Tor/clean must not wipe the saved custom pool.
            effective_proxy = str(current.get("custom_proxy", "127.0.0.1:10808"))
            effective_type = str(current.get("custom_type", "socks5"))
        if chosen == "custom":
            # Validate the listener before persisting the route so a dead
            # proxy cannot replace a working configuration.
            from proxy_chain import parse_proxy_specs

            first = parse_proxy_specs(effective_proxy, effective_type)[0]
            try:
                with socket.create_connection(
                    (first["host"], int(first["port"])), timeout=2.5
                ):
                    pass
            except OSError:
                return {
                    "ok": False,
                    "config": _redact_egress_config(current),
                    "message": (
                        f"Custom route not saved: nothing is listening at "
                        f"{first['host']}:{first['port']}. Start that proxy, then pick "
                        "Custom again."
                    ),
                }
        cfg = set_egress_config(
            chosen,
            effective_proxy,
            effective_type,
            warp_scope=current.get("warp_scope"),
        )
        public_cfg = _redact_egress_config(cfg)
        # The user picked this route, so the keeper must not undo it later.
        clear_auto_tor()
        note = ""
        if chosen == "tor":
            from tor_manager import find_tor_exe, get_active_tor_target, start_portable_tor

            if not get_active_tor_target():
                threading.Thread(target=start_portable_tor, daemon=True).start()
                note = (
                    " Tor is starting."
                    if find_tor_exe()
                    else " Tor is starting; the first run fetches the Tor bundle, which takes a minute."
                )
        scope = str(cfg.get("warp_scope") or ("tun" if sys.platform == "win32" else "isolated"))
        status = apply_warp_for_egress(chosen, scope, warp_bin=find_warp_cli())
        if chosen in ("warp", "clean") and status == "connect-failed":
            return {
                "ok": False,
                "config": public_cfg,
                "message": f"Egress saved as {chosen.upper()}, but WARP did not connect.",
            }
        self._refresh_egress_async(force=True)
        message = f"Active egress switched to: {chosen.upper()}{note}"
        if chosen in ("tor", "custom"):
            message += " WARP is parked in proxy mode so it cannot capture this route."
        return {"ok": True, "config": public_cfg, "message": message}

    def rotate_tor_circuit(self) -> dict:
        from tor_manager import rotate_tor_circuit
        ok, msg = rotate_tor_circuit()
        return {"ok": ok, "message": msg}

    def toggle_tor_service(self, enable: bool) -> dict:
        from tor_manager import start_portable_tor, stop_portable_tor
        ok, msg = start_portable_tor() if enable else stop_portable_tor()
        return {"ok": ok, "message": msg}

    def rotate_custom_proxy(self) -> dict:
        from proxy_chain import rotate_custom_proxy
        ok, msg = rotate_custom_proxy()
        return {"ok": ok, "message": msg}

    def set_clean_endpoint(self, endpoint: str) -> dict:
        from clean_endpoint import set_custom_endpoint
        ok, msg = set_custom_endpoint(endpoint)
        if ok:
            self._refresh_egress_async(force=True)
        return {"ok": ok, "message": msg}

    def reset_clean_endpoint(self) -> dict:
        from clean_endpoint import reset_custom_endpoint
        ok, msg = reset_custom_endpoint()
        if ok:
            self._refresh_egress_async(force=True)
        return {"ok": ok, "message": msg}

    def test_clean_endpoints(self, timeout: float = 1.2) -> dict:
        import concurrent.futures
        from clean_endpoint import KNOWN_CLEAN_ENDPOINTS, test_endpoint_latency

        def _check(ep: str) -> dict:
            lat = test_endpoint_latency(ep, timeout=timeout)
            return {"endpoint": ep, "latency": lat}

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            res = list(ex.map(_check, KNOWN_CLEAN_ENDPOINTS))
        return {"ok": True, "endpoints": res}

    def warp_connect(self) -> dict:
        warp = find_warp_cli()
        if not warp:
            return {"ok": False, "message": "warp-cli.exe not found."}
        default_scope = "tun" if sys.platform == "win32" else "isolated"
        scope = default_scope
        try:
            from proxy_chain import get_egress_config
            scope = get_egress_config().get("warp_scope", default_scope)
        except Exception:
            pass

        if not warp_registration_healthy(warp):
            if not repair_warp_registration(warp, 3):
                return {
                    "ok": False,
                    "message": "WARP registration could not be created. Check the WARP client and retry.",
                }

        ensure_warp_mode(warp, scope)
        run_warp(["connect"], warp_bin=warp)
        raw = ""
        for _ in range(10):
            time.sleep(1.0)
            conn, _, raw = warp_status(warp, force=True)
            if conn:
                self._refresh_egress_async(force=True)
                return {
                    "ok": True,
                    "message": f"WARP connected ({'App-Only proxy' if scope == 'isolated' else 'Full TUN'}).",
                }

        # Renew the session keys once; the endpoint and registration stay intact.
        run_warp(["tunnel", "rotate-keys"], warp_bin=warp)
        run_warp(["connect"], warp_bin=warp)
        for _ in range(8):
            time.sleep(1.0)
            conn, _, raw = warp_status(warp, force=True)
            if conn:
                self._refresh_egress_async(force=True)
                return {
                    "ok": True,
                    "message": f"WARP session renewed and connected ({'App-Only proxy' if scope == 'isolated' else 'Full TUN'}).",
                }

        detail = (raw or "").strip()
        return {
            "ok": False,
            "message": (
                "WARP could not connect. Restart the Cloudflare WARP client "
                + (f"({detail})" if detail else "and retry.")
            ),
        }

    def warp_disconnect(self) -> dict:
        warp = find_warp_cli()
        if not warp:
            return {"ok": False, "message": "warp-cli.exe not found."}
        rc, msg = run_warp(["disconnect"], warp_bin=warp)
        with self._egress_lock:
            self._egress_v6 = ""
        return {"ok": rc == 0, "message": "WARP disconnected." if rc == 0 else msg}

    def hop_now(self) -> dict:
        if not self._acquire_action_lock(blocking=False):
            return {"ok": False, "message": "Another rotation or setup action is already running."}
        try:
            try:
                from proxy_chain import get_egress_config
                mode = get_egress_config().get("mode", "warp")
            except Exception:
                mode = "warp"
            if mode == "tor":
                from tor_manager import rotate_tor_circuit
                ok, msg = rotate_tor_circuit()
                self._refresh_egress_async(force=True)
                return {"ok": ok, "message": msg}
            if mode == "custom":
                from proxy_chain import rotate_custom_proxy
                ok, msg = rotate_custom_proxy()
                self._refresh_egress_async(force=True)
                return {"ok": ok, "message": msg}

            warp = find_warp_cli()
            if not warp:
                return {"ok": False, "message": "warp-cli.exe not found."}
            old_v6 = self._egress_v6 or (get_warp_local_v6() or "")
            avoid: set[str] = set()
            if GUARD_STATE_FILE.is_file():
                try:
                    st = json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8"))
                    avoid = {str(x) for x in st.get("blacklist", []) if x}
                except Exception:
                    pass
            with keeper_pause_ctx("avatar-ui-hop", seconds=300):
                report = hop_report(
                    warp,
                    max_reg_tries=5,
                    avoid_prefixes=avoid,
                    previous=old_v6,
                )
            new_v6 = report["address"]
            if not new_v6:
                why = {
                    "reused": "WARP came back on the same block",
                    "down": "the tunnel would not come back up",
                    "unreachable": "the tunnel is up but the address probe did not answer",
                }.get(report.get("status", ""), "no fresh block was observed")
                return {
                    "ok": False,
                    "message": f"Rotation failed - {why}. Keeper will retry automatically.",
                }
            with self._egress_lock:
                self._egress_v6 = new_v6
                self._last_egress_ts = time.time()
            # Trigger edge re-roll on persistent proxy
            with file_lock(_edge_override_lock_path()):
                override_path = LANE_DIR / "edge_override.txt"
                if override_path.is_file():
                    ov = override_path.read_text(encoding="utf-8").strip().lower()
                else:
                    ov = "auto"
                if ov == "auto":
                    atomic_write_text(LANE_DIR / "edge_reroll", str(time.time()), encoding="utf-8")
            # Record hop in state.json without clobbering a concurrent guard write.
            with file_lock(_guard_state_lock_path()):
                if GUARD_STATE_FILE.is_file():
                    try:
                        st = json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8"))
                    except Exception:
                        st = {}
                else:
                    st = {}
                st["hops"] = int(st.get("hops", 0) or 0) + 1
                st["last_hop"] = int(time.time())
                st["current"] = new_v6
                # A manual rotation is an explicit request to try again now.
                st["failed_hops"] = 0
                st["backoff_until"] = 0
                st["hop_counted"] = 0
                atomic_write_text(GUARD_STATE_FILE, json.dumps(st), encoding="utf-8")
            old_p = normalize_v6_64(old_v6) or "?"
            new_p = normalize_v6_64(new_v6) or new_v6
            return {"ok": True, "message": f"Rotated /64: {old_p} -> {new_p}"}
        finally:
            self._release_action_lock()

    def toggle_worker(self, name: str, enable: bool) -> dict:
        if name not in ("keeper", "guard"):
            return {"ok": False, "message": "Unknown worker."}
        script_name = "warp_keeper.py" if name == "keeper" else "zen_guard.py"
        task_name = TASK_KEEPER if name == "keeper" else TASK_GUARD
        worker_flag = name

        if not enable:
            if name == "keeper":
                try:
                    atomic_write_text(
                        WORKERS_OFF_FILE, str(int(time.time())), encoding="ascii"
                    )
                except Exception as exc:
                    return {
                        "ok": False,
                        "message": f"Could not record that the lane was stopped: {exc}",
                    }
            # Disable the logon task first so its restart-on-failure policy
            # cannot bring the worker back after the kill below.
            if task_exists(task_name):
                run_hidden(
                    ["schtasks", "/Change", "/TN", task_name, "/DISABLE"], timeout=8.0
                )
            # A Run value left from a denied registration ignores the task
            # state and starts the worker again at logon.
            self._clear_run_entries((task_name,))
            killed, error = _stop_worker_processes(name)
            problems: list[str] = []
            if name == "keeper":
                proxy_res = self.toggle_desktop_service_proxy(False)
                if not proxy_res.get("ok"):
                    problems.append(
                        str(proxy_res.get("message") or "OpenCode service restore failed")
                    )
            if error:
                problems.append(
                    f"{error}. Close OpenCode or run this app as administrator, then try again."
                )
            if task_exists(task_name) and task_enabled(task_name):
                # The disable was refused (usually a task registered by an
                # elevated install). Saying "stopped" here would be a lie: the
                # logon trigger brings it straight back.
                problems.append(
                    f"its logon task is still enabled. Run the app as administrator so it stays off."
                )
            if problems:
                return {
                    "ok": False,
                    "message": (
                        f"Stopped {killed} {name} process{'es' if killed != 1 else ''}, but "
                        + "; ".join(problems)
                    ),
                }
            return {"ok": True, "message": f"Stopped {name} ({killed} process{'es' if killed != 1 else ''})."}

        _deploy_scripts_and_shims()
        self._clear_run_entries((task_name,))
        if task_exists(task_name):
            run_hidden(
                ["schtasks", "/Change", "/TN", task_name, "/ENABLE"], timeout=8.0
            )
            res = run_hidden(["schtasks", "/Run", "/TN", task_name], timeout=8.0)
            if res.returncode == 0:
                time.sleep(1.0)
                if name == "keeper":
                    WORKERS_OFF_FILE.unlink(missing_ok=True)
                return {"ok": True, "message": f"Started {name} via Scheduled Task."}

        pyw = _find_pythonw()
        if pyw and (SCRIPTS_DIR / script_name).is_file():
            proc = subprocess.Popen(
                [pyw, str(SCRIPTS_DIR / script_name)],
                creationflags=CREATE_NO_WINDOW | DETACHED_PROCESS,
                close_fds=True,
                env=clean_child_env(),
            )
            assign_process_to_job(proc, _get_worker_job())
            time.sleep(1.0)
            if name == "keeper":
                WORKERS_OFF_FILE.unlink(missing_ok=True)
            return {"ok": True, "message": f"Started {name} background daemon."}

        if getattr(sys, "frozen", False):
            proc = subprocess.Popen(
                [sys.executable, "--worker", worker_flag],
                creationflags=CREATE_NO_WINDOW | DETACHED_PROCESS,
                close_fds=True,
                env=clean_child_env(reset_pyinstaller=True),
            )
            assign_process_to_job(proc, _get_worker_job())
            time.sleep(1.0)
            if name == "keeper":
                WORKERS_OFF_FILE.unlink(missing_ok=True)
            return {"ok": True, "message": f"Started bundled {name} daemon."}

        return {"ok": False, "message": f"Could not launch {name}."}

    def toggle_desktop_service_proxy(self, enable: bool) -> dict:
        proxy_url = f"http://127.0.0.1:{SERVICE_PROXY_PORT}"
        cfg_file = Path.home() / ".config" / "opencode" / "service.json"

        # 1. If enabling, ensure keeper is running to host port 41987
        if enable:
            if not _port_open(SERVICE_PROXY_PORT):
                self.toggle_worker("keeper", True)
                for _ in range(20):
                    if _port_open(SERVICE_PROXY_PORT):
                        break
                    time.sleep(0.3)
            if not _port_open(SERVICE_PROXY_PORT):
                return {"ok": False, "message": f"Proxy port {SERVICE_PROXY_PORT} is not listening. Check WARP Keeper."}

        # 2. Update service.json directly so unrelated keys such as the
        #    service password are preserved. A damaged file is never treated as
        #    empty: overwriting it would silently drop the user's settings.
        cfg: dict = {}
        if cfg_file.is_file():
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
            except Exception as exc:
                return {
                    "ok": False,
                    "message": (
                        f"service.json is not valid JSON; left unchanged ({exc}). "
                        "Fix or remove the file, then try again."
                    ),
                }
            if not isinstance(loaded, dict):
                return {
                    "ok": False,
                    "message": "service.json is not a JSON object; left unchanged.",
                }
            cfg = loaded
        raw_env = cfg.get("env")
        env_is_dict = isinstance(raw_env, dict)
        env = raw_env if env_is_dict else {}

        if enable:
            for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
                env[k] = proxy_url
            for k in ("NO_PROXY", "no_proxy"):
                env[k] = "127.0.0.1,localhost,::1"
            cfg["env"] = env
        elif env_is_dict:
            for k in _SERVICE_ENV_KEYS:
                env.pop(k, None)
            if env:
                cfg["env"] = env
            else:
                cfg.pop("env", None)
        try:
            atomic_write_text(cfg_file, json.dumps(cfg, indent=2), encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "message": f"Failed updating service.json: {exc}"}

        # 3. Ask the OpenCode CLI to apply the same settings and restart.
        cli_warnings: list[str] = []
        oc = find_opencode_cli()
        if oc:
            try:
                commands: list[list[str]] = []
                if enable:
                    for key in ("HTTPS_PROXY", "HTTP_PROXY"):
                        commands.append(
                            opencode_command(
                                oc, ["service", "set", "env", key, proxy_url]
                            )
                        )
                    commands.append(
                        opencode_command(
                            oc,
                            [
                                "service",
                                "set",
                                "env",
                                "NO_PROXY",
                                "127.0.0.1,localhost,::1",
                            ],
                        )
                    )
                else:
                    for key in _SERVICE_ENV_KEYS:
                        commands.append(
                            opencode_command(oc, ["service", "unset", "env", key])
                        )
                commands.append(opencode_command(oc, ["service", "restart"]))
                for cmd in commands:
                    try:
                        res = run_hidden(cmd, timeout=15.0 if "restart" in cmd else 4.0)
                        if getattr(res, "returncode", 0) not in (0, None):
                            cli_warnings.append(
                                f"{' '.join(cmd[1:4])} exited {res.returncode}"
                            )
                    except Exception as exc:
                        cli_warnings.append(str(exc))
            except Exception as exc:
                cli_warnings.append(str(exc))

        if not enable:
            ok, detail = _unwire_client_provider(force=True)
            if not ok:
                return {
                    "ok": False,
                    "message": (
                        "OpenCode service proxy removed, but the model provider "
                        f"could not be restored: {detail}"
                    ),
                }

        message = (
            f"OpenCode Desktop service wired to {proxy_url}."
            if enable
            else "OpenCode Desktop service restored to direct egress."
        )
        if cli_warnings:
            message += f" CLI warning: {cli_warnings[0]}."
        return {"ok": True, "message": message}

    # -- autostart bookkeeping -----------------------------------------

    @staticmethod
    def _run_entries(names: tuple[str, ...]) -> list[str]:
        """Logon Run values still present for the given worker names."""
        if sys.platform != "win32":
            return []
        try:
            import winreg
        except Exception:
            return []
        found: list[str] = []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY) as key:
                for name in names:
                    try:
                        winreg.QueryValueEx(key, name)
                    except FileNotFoundError:
                        continue
                    found.append(name)
        except OSError:
            pass
        return found

    def _write_run_entries(self, entries: list[tuple[str, str]]) -> int:
        """Write logon Run values; returns how many were stored.

        Used when scheduled-task registration is refused, which is the normal
        outcome on a standard user account.
        """
        if sys.platform != "win32":
            return 0
        try:
            import winreg
        except Exception:
            return 0
        written = 0
        try:
            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY, 0, winreg.KEY_SET_VALUE
            ) as key:
                for name, command in entries:
                    winreg.SetValueEx(key, name, 0, winreg.REG_SZ, command)
                    written += 1
        except OSError:
            return written
        return written

    def _clear_run_entries(self, names: tuple[str, ...]) -> list[str]:
        """Delete logon Run values an earlier install left behind.

        Task registration is the canonical auto-start, but the installer writes
        HKCU\\...\\Run when registration is denied. Deleting the tasks then
        leaves those values starting the workers at the next logon, which is
        why auto-start looked impossible to turn off.
        """
        if sys.platform != "win32":
            return []
        try:
            import winreg
        except Exception:
            return []
        removed: list[str] = []
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                AUTOSTART_RUN_KEY,
                0,
                winreg.KEY_READ | winreg.KEY_WRITE,
            ) as key:
                for name in names:
                    try:
                        winreg.QueryValueEx(key, name)
                    except FileNotFoundError:
                        continue
                    try:
                        winreg.DeleteValue(key, name)
                        removed.append(name)
                    except OSError:
                        pass
        except OSError:
            pass
        return removed

    @staticmethod
    def _ps_quote(value: object) -> str:
        """Single-quote a value for a PowerShell command string."""
        return "'" + str(value).replace("'", "''") + "'"

    def toggle_autostart(self, enable: bool) -> dict:
        names = (TASK_KEEPER, TASK_GUARD, TASK_WATCHDOG)
        if not enable:
            for tn in (TASK_KEEPER, TASK_GUARD, TASK_WATCHDOG):
                if task_exists(tn):
                    run_hidden(["schtasks", "/Delete", "/TN", tn, "/F"], timeout=8.0)
            cleared = self._clear_run_entries(names)
            left = [tn for tn in (TASK_KEEPER, TASK_GUARD, TASK_WATCHDOG) if task_exists(tn)]
            left += [f"{name} (Run key)" for name in self._run_entries(names)]
            if left:
                return {
                    "ok": False,
                    "message": (
                        "Auto-start is still registered: "
                        + ", ".join(left)
                        + ". Run the app as administrator so the entries can be removed."
                    ),
                }
            detail = f" Cleared {len(cleared)} leftover Run entr{'y' if len(cleared) == 1 else 'ies'}." if cleared else ""
            return {"ok": True, "message": f"Auto-start removed. Nothing starts at logon.{detail}"}

        _deploy_scripts_and_shims()
        # The tasks are the only trigger; a Run value left from a denied
        # registration would start a second copy of each worker.
        self._clear_run_entries(names)
        pyw = _find_pythonw()
        targets = [
            (TASK_KEEPER, "warp_keeper.py", "keeper"),
            (TASK_GUARD, "zen_guard.py", "guard"),
        ]
        if (SCRIPTS_DIR / "ouc_watchdog.py").is_file():
            targets.append((TASK_WATCHDOG, "ouc_watchdog.py", "watchdog"))
        failed: list[str] = []
        commands: list[tuple[str, str]] = []
        for tn, script_name, flag in targets:
            if pyw and (SCRIPTS_DIR / script_name).is_file():
                exe = pyw
                ps_arg = self._ps_quote(f'"{SCRIPTS_DIR / script_name}"')
                command = f'"{pyw}" "{SCRIPTS_DIR / script_name}"'
            else:
                exe = sys.executable
                ps_arg = self._ps_quote(f"--worker {flag}")
                command = f'"{sys.executable}" --worker {flag}'
            commands.append((tn, command))
            ps = (
                f"$a=New-ScheduledTaskAction -Execute {self._ps_quote(exe)} -Argument {ps_arg};"
                f"$t=New-ScheduledTaskTrigger -AtLogOn -User \"$env:USERDOMAIN\\$env:USERNAME\";"
                f"$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                f"-StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 "
                f"-RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew;"
                f"Unregister-ScheduledTask -TaskName {self._ps_quote(tn)} -Confirm:$false -ErrorAction SilentlyContinue;"
                f"Register-ScheduledTask -TaskName {self._ps_quote(tn)} -Action $a -Trigger $t -Settings $s | Out-Null"
            )
            res = run_hidden(["powershell.exe", "-NoProfile", "-Command", ps], timeout=12.0)
            if res.returncode != 0:
                failed.append(tn)
        labels = ", ".join(tn.rsplit("-", 1)[-1] for tn, _script, _flag in targets)
        if failed:
            # Task registration needs elevation. The Run key does not, and it is
            # the same fallback the installer uses. Only the tasks that actually
            # failed are written there; writing all commands would start the
            # tasks that did register a second time as well.
            failed_set = set(failed)
            fallback_entries = [
                (tn, command) for tn, command in commands if tn in failed_set
            ]
            written = self._write_run_entries(fallback_entries)
            if written == len(fallback_entries):
                failed_labels = ", ".join(
                    tn.rsplit("-", 1)[-1] for tn in failed
                )
                if len(failed) == len(targets):
                    return {
                        "ok": True,
                        "message": (
                            f"Logon task was refused, so {failed_labels} start at logon from the "
                            "Run key instead."
                        ),
                    }
                ok_labels = ", ".join(
                    tn.rsplit("-", 1)[-1]
                    for tn, _script, _flag in targets
                    if tn not in failed_set
                )
                return {
                    "ok": True,
                    "message": (
                        f"Logon task registered for {ok_labels}; refused for {failed_labels}, "
                        "which start at logon from the Run key instead."
                    ),
                }
            return {
                "ok": False,
                "message": "Logon task registration and the Run key were both refused.",
            }
        return {"ok": True, "message": f"Registered logon auto-start tasks for {labels}."}

    def toggle_firewall(self, enable: bool) -> dict:
        action = "install" if enable else "remove"
        if is_admin():
            ok, msg = install_killswitch() if enable else remove_killswitch()
            return {"ok": ok, "message": msg}

        py = shutil.which("python.exe")
        if py and "WindowsApps" not in py and (SCRIPTS_DIR / "ouc_firewall.py").is_file():
            exe, params = py, f'"{SCRIPTS_DIR / "ouc_firewall.py"}" {action}'
        else:
            exe, params = sys.executable, f"--firewall {action}"

        prior_reset = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        try:
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 0)
        finally:
            if prior_reset is None:
                os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
            else:
                os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = prior_reset
        if rc <= 32:
            return {"ok": False, "message": "UAC prompt was declined or failed."}
        for _ in range(12):
            time.sleep(0.35)
            if is_killswitch_installed() == enable:
                break
        state_ok = is_killswitch_installed() == enable
        return {
            "ok": state_ok,
            "message": (
                "Firewall kill-switch rule OUC_LEAKGUARD_CLI installed."
                if enable and state_ok
                else "Firewall kill-switch rule removed."
                if not enable and state_ok
                else "Firewall update sent; refresh status in a moment."
            ),
        }

    def _is_auto_resume_active(self) -> bool:
        try:
            from auto_resume import is_auto_resume_enabled
            return is_auto_resume_enabled()
        except Exception:
            return False

    def toggle_auto_resume(self, enable: bool) -> dict:
        try:
            from auto_resume import set_auto_resume
            set_auto_resume(enable)
            return {
                "ok": True,
                "message": (
                    "Auto-resume enabled. A 'continue' prompt is sent after a rotation."
                    if enable
                    else "Auto-resume disabled."
                ),
            }
        except Exception as exc:
            return {"ok": False, "message": f"Failed setting auto-resume: {exc}"}

    def toggle_strict_mode(self, enable: bool) -> dict:
        ensure_dirs()
        flag = LANE_DIR / "strict_proxy.flag"
        if enable:
            atomic_write_text(flag, "1\n", encoding="utf-8")
            return {"ok": True, "message": "Strict fail-closed mode enabled: requests fail when the configured egress is unavailable."}
        flag.unlink(missing_ok=True)
        return {"ok": True, "message": "Resilient fallback enabled: when WARP drops, requests fall back to a direct connection instead of returning 503."}

    def auto_heal_endpoint(self) -> dict:
        try:
            from clean_endpoint import auto_heal_warp_endpoint
            ok, msg = auto_heal_warp_endpoint()
            if ok:
                self._refresh_egress_async(force=True)
            return {"ok": ok, "message": msg}
        except Exception as exc:
            return {"ok": False, "message": f"Auto-heal failed: {exc}"}

    def repair_warp_connection(self) -> dict:
        """Renew the WARP session without deleting a healthy registration."""
        wb = find_warp_cli()
        if not wb:
            return {"ok": False, "message": "warp-cli.exe not found."}
        try:
            default_scope = "tun" if sys.platform == "win32" else "isolated"
            scope = default_scope
            try:
                from proxy_chain import get_egress_config
                scope = get_egress_config().get("warp_scope", default_scope)
            except Exception:
                pass

            try:
                from ouc_common import ensure_warp_protocol
                ensure_warp_protocol("wireguard", warp_bin=wb)
            except Exception:
                pass

            if not warp_registration_healthy(wb):
                if not repair_warp_registration(wb, 3):
                    return {
                        "ok": False,
                        "message": "WARP registration could not be created. Check the WARP client and retry.",
                    }

            run_warp(["tunnel", "rotate-keys"], warp_bin=wb)
            ensure_warp_mode(wb, scope)
            run_warp(["connect"], warp_bin=wb)

            raw = ""
            for _ in range(8):
                time.sleep(1.0)
                conn, _, raw = warp_status(wb, force=True)
                if conn:
                    self._refresh_egress_async(force=True)
                    return {
                        "ok": True,
                        "message": f"WARP session renewed and connected ({'App-Only proxy' if scope == 'isolated' else 'Full TUN'}).",
                    }

            raw_low = (raw or "").lower()
            if "registration missing" in raw_low or "not registered" in raw_low:
                if repair_warp_registration(wb, 3):
                    run_warp(["connect"], warp_bin=wb)
                    for _ in range(6):
                        time.sleep(1.0)
                        conn, _, _ = warp_status(wb, force=True)
                        if conn:
                            self._refresh_egress_async(force=True)
                            return {
                                "ok": True,
                                "message": "WARP registration recreated and connected.",
                            }

            detail = (raw or "").strip()
            return {
                "ok": False,
                "message": (
                    "WARP still cannot connect. Restart the Cloudflare WARP client"
                    + (f" ({detail})." if detail else " and retry.")
                ),
            }
        except Exception as exc:
            return {"ok": False, "message": f"Repair failed: {exc}"}

    def reroll_edge(self) -> dict:
        ensure_dirs()
        with file_lock(_edge_override_lock_path()):
            atomic_write_text(LANE_DIR / "edge_override.txt", "auto\n", encoding="utf-8")
            atomic_write_text(LANE_DIR / "edge_reroll", str(time.time()), encoding="utf-8")
        time.sleep(1.7)
        edge = ""
        if (LANE_DIR / "last_edge.txt").is_file():
            edge = (LANE_DIR / "last_edge.txt").read_text(encoding="utf-8").strip()
        return {"ok": True, "message": f"Re-rolled Cloudflare edge: {edge or 'pending next request'}"}

    def set_edge_override(self, edge: str) -> dict:
        ensure_dirs()
        clean = (edge or "").strip() or "auto"
        with file_lock(_edge_override_lock_path()):
            atomic_write_text(LANE_DIR / "edge_override.txt", clean + "\n", encoding="utf-8")
        time.sleep(1.6)
        return {"ok": True, "message": f"Edge pinning set to: {clean}"}

    def refresh_edge_pool(self) -> dict:
        try:
            result = edge_pool.refresh_pool(lane_dir=LANE_DIR, force=True)
        except Exception as exc:
            health = _edge_health_summary()
            return {
                "ok": False,
                "pool": [],
                "health": health,
                "message": f"Edge validation failed: {exc}",
            }
        pool = list(result.get("healthy") or [])
        self._edge_pool = pool
        health = _edge_health_summary()
        gate = result.get("gate") or {}
        if result.get("refreshed"):
            total = int(result.get("total") or len(pool))
            return {
                "ok": True,
                "pool": pool,
                "health": health,
                "message": (
                    f"Validated {len(pool)}/{total} opencode.ai IPv6 edges "
                    f"({len(pool)} healthy)."
                ),
            }
        if result.get("error"):
            return {
                "ok": False,
                "pool": pool,
                "health": health,
                "message": f"Edge validation failed: {result['error']}",
            }
        label = str(result.get("gate_label") or gate.get("reason") or "validation skipped")
        return {
            "ok": False,
            "pool": pool,
            "health": health,
            "message": f"Edge validation skipped: {label}.",
        }

    def deep_reset_identity(self) -> dict:
        """Deep clean transient caches & rotate network identity without touching user chats/sessions."""
        if not self._acquire_action_lock(blocking=False):
            return {"ok": False, "message": "Another rotation or setup action is already running."}
        try:
            import shutil, tempfile

            cleared: list[str] = []

            # Clear transient client caches only (never touch opencode.db or user chat sessions!)
            base_dir = Path.home() / ".local" / "share" / "opencode"
            if base_dir.is_dir():
                for item_name in ("olliecode-fingerprint.json",):
                    target = base_dir / item_name
                    if target.is_file():
                        try:
                            target.unlink(missing_ok=True)
                            cleared.append(item_name)
                        except Exception:
                            pass

            for extra_cache in [
                Path.home() / ".cache" / "opencode",
                Path.home() / ".local" / "state" / "opencode",
                Path(os.environ.get("LOCALAPPDATA", "")) / "opencode" / "cache" if os.environ.get("LOCALAPPDATA") else None,
                Path(tempfile.gettempdir()) / "opencode",
            ]:
                if extra_cache and extra_cache.is_dir():
                    try:
                        shutil.rmtree(extra_cache, ignore_errors=True)
                        cleared.append(extra_cache.name)
                    except Exception:
                        pass

            # Clear client-side rate limit lockouts from drafts.sqlite
            fl_cleared = clear_opencode_free_limit()
            if fl_cleared > 0:
                cleared.append(f"{fl_cleared} limit entries")

            # Clear guard blacklist and reset edge override
            cleanup_errors: list[str] = []
            try:
                bl_res = self.clear_blacklist()
                if not isinstance(bl_res, dict) or not bl_res.get("ok", False):
                    cleanup_errors.append(
                        f"blacklist: {(bl_res or {}).get('message', 'failed') if isinstance(bl_res, dict) else 'failed'}"
                    )
            except Exception as exc:
                cleanup_errors.append(f"blacklist: {exc}")
            try:
                edge_res = self.set_edge_override("auto")
                if not isinstance(edge_res, dict) or not edge_res.get("ok", False):
                    cleanup_errors.append(
                        f"edge override: {(edge_res or {}).get('message', 'failed') if isinstance(edge_res, dict) else 'failed'}"
                    )
            except Exception as exc:
                cleanup_errors.append(f"edge override: {exc}")

            rot_ok = False
            rot_msg = ""
            try:
                from proxy_chain import get_egress_config
                mode = get_egress_config().get("mode", "warp")
                if mode == "tor":
                    from tor_manager import rotate_tor_circuit
                    rot_ok, rot_msg = rotate_tor_circuit()
                    rot_ok = bool(rot_ok)
                elif mode == "custom":
                    from proxy_chain import rotate_custom_proxy
                    rot_ok, rot_msg = rotate_custom_proxy()
                    rot_ok = bool(rot_ok)
                else:
                    wbin = find_warp_cli()
                    if wbin:
                        with keeper_pause_ctx("avatar-ui-deep-reset", seconds=300):
                            new_ip = hop_once(wbin, previous=getattr(self, "_egress_v6", ""))
                        if new_ip:
                            rot_ok = True
                            rot_msg = f"Rotated WARP IP: {new_ip}"
                        else:
                            rot_msg = "WARP reconnect failed"
                    else:
                        rot_msg = "warp-cli.exe not found"
            except Exception as exc:
                rot_ok = False
                rot_msg = f"Rotation failed: {exc}"

            base = (
                f"Deep reset {'complete' if rot_ok else 'finished with rotation failure'}. "
                f"Cleared cache: {', '.join(cleared) or 'clean'}. Sessions preserved."
            )
            if cleanup_errors:
                base += f" Cleanup warnings: {'; '.join(cleanup_errors)}."
            return {
                "ok": bool(rot_ok and not cleanup_errors),
                "message": f"{base} {rot_msg}".strip(),
            }
        finally:
            self._release_action_lock()

    def clear_blacklist(self) -> dict:
        with file_lock(_guard_state_lock_path()):
            if not GUARD_STATE_FILE.is_file():
                return {"ok": True, "message": "Blacklist already empty."}
            try:
                st = json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8"))
                if not isinstance(st, dict):
                    st = {}
            except Exception:
                st = {}
            st["blacklist"] = []
            try:
                atomic_write_text(GUARD_STATE_FILE, json.dumps(st), encoding="utf-8")
            except Exception as exc:
                return {"ok": False, "message": f"Could not clear blacklist: {exc}"}
        return {"ok": True, "message": "Cleared /64 blacklist."}

    # ------------------------------------------------------------------ #
    # Update orchestration (version 6.0+)
    # ------------------------------------------------------------------ #

    def _get_update_paths(self) -> updater.UpdatePaths:
        paths = getattr(self, "_update_paths", None)
        if isinstance(paths, updater.UpdatePaths):
            return paths
        return _resolve_update_paths()

    def _ensure_update_locks(self) -> tuple[threading.Lock, threading.Lock]:
        op_lock = getattr(self, "_update_lock", None)
        if op_lock is None:
            op_lock = threading.Lock()
            self._update_lock = op_lock
        job_lock = getattr(self, "_update_job_lock", None)
        if job_lock is None:
            job_lock = threading.Lock()
            self._update_job_lock = job_lock
        return op_lock, job_lock

    def _update_job_active_unlocked(self) -> bool:
        if getattr(self, "_update_job_running", False):
            return True
        thread = getattr(self, "_update_job_thread", None)
        return bool(thread is not None and thread.is_alive())

    def _update_job_active(self) -> bool:
        lock = getattr(self, "_update_job_lock", None)
        if lock is None:
            return self._update_job_active_unlocked()
        with lock:
            return self._update_job_active_unlocked()

    def _update_job_snapshot(self) -> dict:
        lock = getattr(self, "_update_job_lock", None)
        if lock is None:
            return {
                "running": bool(getattr(self, "_update_job_running", False)),
                "kind": str(getattr(self, "_update_job_kind", "") or ""),
                "message": str(getattr(self, "_update_job_message", "") or ""),
                "ok": getattr(self, "_update_job_ok", None),
                "started_at": int(getattr(self, "_update_job_started_at", 0) or 0),
                "finished_at": int(getattr(self, "_update_job_finished_at", 0) or 0),
                "result": None,
            }
        with lock:
            result = getattr(self, "_update_job_result", None)
            safe_result = None
            if isinstance(result, dict):
                safe_result = {
                    key: value for key, value in result.items() if key != "token"
                }
            return {
                "running": bool(getattr(self, "_update_job_running", False)),
                "kind": str(getattr(self, "_update_job_kind", "") or ""),
                "message": str(getattr(self, "_update_job_message", "") or ""),
                "ok": getattr(self, "_update_job_ok", None),
                "started_at": int(getattr(self, "_update_job_started_at", 0) or 0),
                "finished_at": int(getattr(self, "_update_job_finished_at", 0) or 0),
                "result": safe_result,
            }

    def _startup_update_snapshot(self) -> dict:
        data = getattr(self, "_startup_update_check", None)
        if isinstance(data, dict):
            return dict(data)
        return {"state": "skipped"}

    def _update_state_for_display(self) -> dict:
        """Read-only update snapshot for the polled get_state payload.

        Instances constructed through ``object.__new__`` in tests have no
        explicit update paths; they get in-memory defaults so polling never
        opens lock files under a real %LOCALAPPDATA% root.
        """
        if not isinstance(getattr(self, "_update_paths", None), updater.UpdatePaths):
            snapshot = _default_update_snapshot()
            snapshot["job"] = self._update_job_snapshot()
            snapshot["startup_check"] = self._startup_update_snapshot()
            return snapshot
        try:
            snapshot = updater.public_update_state(self._update_paths)
        except Exception as exc:
            snapshot = _default_update_snapshot()
            snapshot["last_error"] = f"Update status unavailable: {exc}"
        snapshot["job"] = self._update_job_snapshot()
        snapshot["startup_check"] = self._startup_update_snapshot()
        return snapshot

    def get_update_state(self) -> dict:
        """Read-only update status for the dashboard and tests."""
        try:
            data = updater.public_update_state(self._get_update_paths())
        except Exception as exc:
            data = _default_update_snapshot()
            data["last_error"] = f"Update status unavailable: {exc}"
        data["job"] = self._update_job_snapshot()
        data["startup_check"] = self._startup_update_snapshot()
        return data

    def set_update_channel(self, channel: str) -> dict:
        try:
            normalized = versioning.normalize_channel(channel)
        except Exception:
            return {
                "ok": False,
                "message": "Unknown release channel. Choose stable or beta.",
            }
        paths = self._get_update_paths()
        _op_lock, job_lock = self._ensure_update_locks()
        with job_lock:
            if self._update_job_active_unlocked():
                return {
                    "ok": False,
                    "message": (
                        "Wait for the current update task to finish before "
                        "changing the channel."
                    ),
                }
            try:
                current_settings = updater.read_settings(paths)
            except Exception:
                current_settings = {"channel": getattr(versioning, "APP_CHANNEL", "stable")}
            if current_settings.get("channel") == normalized:
                return {
                    "ok": True,
                    "channel": normalized,
                    "message": f"Release channel is already set to {normalized}.",
                }
            try:
                state = updater.read_update_state(paths)
            except Exception:
                state = {}
            status = str(state.get("status") or "idle")
            if status in updater.ACTIVE_STATUSES:
                return {
                    "ok": False,
                    "message": (
                        "An update is currently being installed. Changing the "
                        "channel is disabled until it finishes."
                    ),
                }
            try:
                updater.write_settings(normalized, paths)
            except Exception as exc:
                return {
                    "ok": False,
                    "message": f"Could not save update channel: {exc}",
                }
            self._update_check = None
            needs_reset = bool(
                status == updater.STAGED_STATUS
                or state.get("available")
                or state.get("available_version")
                or state.get("staged_dir")
                or state.get("target_version")
                or state.get("manifest_raw")
                or state.get("last_checked_at")
                or state.get("last_check_error")
            )
            cleared = False
            if needs_reset:
                try:
                    shutil.rmtree(paths.staging_root, ignore_errors=True)
                    shutil.rmtree(paths.downloads_dir, ignore_errors=True)
                except Exception:
                    pass
                try:
                    updater.transition_state(
                        paths,
                        status="idle",
                        message=(
                            f"Release channel set to {normalized}. "
                            "Check for updates."
                        ),
                        available=None,
                        available_version="",
                        target_version="",
                        staged_dir="",
                        manifest=None,
                        manifest_raw="",
                        manifest_sig="",
                        bundle_sha256="",
                        bundle_size=0,
                        downloaded_bytes=0,
                        apply_token="",
                        health_token="",
                        helper_pid=0,
                        last_error="",
                        last_check_error="",
                        last_checked_at=0,
                        channel=normalized,
                    )
                    cleared = True
                except Exception as exc:
                    return {
                        "ok": False,
                        "channel": normalized,
                        "message": (
                            "Channel saved, but clearing the previous update "
                            f"state failed: {exc}"
                        ),
                    }
            message = f"Release channel set to {normalized}."
            if cleared:
                message += " Discarded the previous channel's update."
            return {"ok": True, "channel": normalized, "message": message}

    def _update_check_worker(self, paths: updater.UpdatePaths) -> dict:
        channel = updater.read_settings(paths)["channel"]
        check = updater.check_for_update(paths=paths, channel=channel)
        _op_lock, job_lock = self._ensure_update_locks()
        with job_lock:
            self._update_check = check if check.available else None
        version_text = (
            check.manifest.version_text if check.manifest is not None else ""
        )
        if check.available:
            return {
                "ok": True,
                "available": True,
                "version": version_text,
                "message": f"Update {version_text} is available.",
            }
        return {
            "ok": True,
            "available": False,
            "version": version_text,
            "message": check.reason or "Switchback is up to date.",
        }

    def _update_download_worker(self, paths: updater.UpdatePaths) -> dict:
        channel = updater.read_settings(paths)["channel"]
        _op_lock, job_lock = self._ensure_update_locks()
        with job_lock:
            check = getattr(self, "_update_check", None)
            usable = (
                isinstance(check, updater.UpdateCheck)
                and bool(check.available)
                and check.channel == channel
                and check.manifest is not None
            )
        if not usable:
            check = updater.check_for_update(paths=paths, channel=channel)
            with job_lock:
                self._update_check = check if check.available else None
        if not check.available or check.manifest is None:
            return {
                "ok": False,
                "available": False,
                "message": check.reason or "No update is available.",
            }
        state = updater.stage_update(check, paths=paths, channel=channel)
        version_text = check.manifest.version_text
        status = str(state.get("status") or "") if isinstance(state, dict) else ""
        if status != updater.STAGED_STATUS:
            message = (
                str(state.get("message") or "Update was not staged.")
                if isinstance(state, dict)
                else "Update was not staged."
            )
            return {"ok": False, "version": version_text, "message": message}
        return {
            "ok": True,
            "version": version_text,
            "message": f"Update {version_text} downloaded and verified.",
        }

    def _update_install_worker(self, paths: updater.UpdatePaths) -> dict:
        result = updater.spawn_apply_helper(paths, relaunch=True)
        if not isinstance(result, dict):
            result = {"ok": False, "message": "Unexpected update helper result."}
        if result.get("ok"):
            return {
                "ok": True,
                "pid": int(result.get("pid") or 0),
                "token": str(result.get("token") or ""),
                "message": str(
                    result.get("message")
                    or "Update helper started. Switchback will close and restart."
                ),
            }
        return {
            "ok": False,
            "message": str(
                result.get("message") or "Could not start the update helper."
            ),
        }

    def _schedule_dashboard_close(self) -> None:
        callback = getattr(self, "_close_window", None)
        if not callable(callback):
            window = getattr(self, "_window", None)
            callback = getattr(window, "destroy", None)
        if not callable(callback):
            return
        try:
            delay = float(getattr(self, "_update_close_delay", 0.8) or 0.0)
        except (TypeError, ValueError):
            delay = 0.8

        def _close() -> None:
            try:
                callback()
            except Exception:
                pass

        try:
            timer = threading.Timer(max(0.0, delay), _close)
            timer.daemon = True
            timer.start()
        except Exception:
            _close()

    def _start_update_job(
        self,
        kind: str,
        worker,
        start_message: str,
        *,
        close_on_success: bool = False,
    ) -> dict:
        paths = self._get_update_paths()
        op_lock, job_lock = self._ensure_update_locks()
        with job_lock:
            thread = getattr(self, "_update_job_thread", None)
            if getattr(self, "_update_job_running", False) or (
                thread is not None and thread.is_alive()
            ):
                return {
                    "ok": False,
                    "message": "An update task is already running.",
                }
            self._update_job_running = True
            self._update_job_kind = kind
            self._update_job_message = start_message
            self._update_job_ok = None
            self._update_job_result = None
            self._update_job_started_at = int(time.time())
            self._update_job_finished_at = 0

            def run() -> None:
                result: dict = {
                    "ok": False,
                    "message": "Update task ended unexpectedly.",
                }
                try:
                    with op_lock:
                        outcome = worker(paths)
                    if isinstance(outcome, dict):
                        result = outcome
                    else:
                        result = {"ok": bool(outcome), "message": ""}
                except Exception as exc:
                    result = {"ok": False, "message": str(exc)}
                with job_lock:
                    self._update_job_result = result
                    self._update_job_ok = bool(result.get("ok"))
                    self._update_job_message = str(result.get("message") or "")
                    self._update_job_running = False
                    self._update_job_finished_at = int(time.time())
                    if close_on_success and result.get("ok"):
                        self._schedule_dashboard_close()

            thread = threading.Thread(
                target=run, daemon=True, name=f"switchback-update-{kind}"
            )
            self._update_job_thread = thread
            thread.start()
            started_at = int(self._update_job_started_at or 0)
        return {
            "ok": True,
            "started": True,
            "kind": kind,
            "message": start_message,
            "started_at": started_at,
        }

    def check_update(self) -> dict:
        return self._start_update_job(
            "check",
            self._update_check_worker,
            "Checking for updates...",
        )

    def download_update(self) -> dict:
        return self._start_update_job(
            "download",
            self._update_download_worker,
            "Downloading update...",
        )

    def install_update(self) -> dict:
        return self._start_update_job(
            "install",
            self._update_install_worker,
            "Starting update helper...",
            close_on_success=True,
        )

    def get_diagnostics(self) -> dict:
        """Collect a compact diagnostic snapshot for 1-click clipboard copy."""
        from zen_relay import get_relay_budget
        from proxy_chain import get_egress_config

        def _tail(path: Path, lines: int = 15) -> list[str]:
            try:
                if path.is_file():
                    tail = path.read_text(encoding="utf-8", errors="ignore").splitlines()[-lines:]
                    return [redact_proxy_credentials(line) for line in tail]
            except Exception:
                pass
            return []

        def _redact_value(value):
            if isinstance(value, str):
                return redact_proxy_credentials(value)
            if isinstance(value, dict):
                return {k: _redact_value(v) for k, v in value.items()}
            if isinstance(value, (list, tuple)):
                return [_redact_value(v) for v in value]
            return value

        egress = _redact_value(get_egress_config())
        budget = _redact_value(get_relay_budget())
        snapshot = {
            "version": _version_state(),
            "update": _redact_value(self._update_state_for_display()),
            "egress_mode": egress.get("mode"),
            "egress": egress,
            "service_proxy_port_open": _port_open(SERVICE_PROXY_PORT),
            "relay_port_open": _port_open(RELAY_PORT),
            "desktop_path": find_opencode_desktop(),
            "cli_path": find_opencode_cli(),
            "relay_budget": budget,
            "edge_health": _redact_value(_edge_health_summary()),
            "keeper_log_tail": _tail(KEEPER_LOG_FILE),
            "guard_log_tail": _tail(GUARD_LOG_FILE),
        }
        text = redact_proxy_credentials(json.dumps(snapshot, indent=2))
        return {"ok": True, "text": text}

    def _ensure_proxy_ready(self, timeout: float = 5.0) -> bool:
        """Ensure the local service proxy port is listening before launching a client."""
        if _port_open(SERVICE_PROXY_PORT):
            return True
        self.toggle_worker("keeper", True)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if _port_open(SERVICE_PROXY_PORT):
                return True
            time.sleep(0.2)
        return _port_open(SERVICE_PROXY_PORT)

    def launch_desktop(self) -> dict:
        desktop = find_opencode_desktop()
        if not desktop:
            return {"ok": False, "message": "OpenCode.exe Desktop app not found."}

        # Clear any client-side rate limit lockouts
        clear_opencode_free_limit()

        if not self._ensure_proxy_ready(timeout=5.0):
            return {
                "ok": False,
                "message": f"Service proxy on 127.0.0.1:{SERVICE_PROXY_PORT} is not ready.",
            }
        already_wired = service_proxy_wired()
        if not already_wired:
            self.toggle_desktop_service_proxy(True)
        proxy_url = f"http://127.0.0.1:{SERVICE_PROXY_PORT}"
        env = clean_child_env(
            {
                "HTTPS_PROXY": proxy_url,
                "HTTP_PROXY": proxy_url,
                "NO_PROXY": "127.0.0.1,localhost,::1",
            }
        )
        flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) if sys.platform == "win32" else 0
        try:
            subprocess.Popen(
                [desktop, f"--proxy-server={proxy_url}", "--proxy-bypass-list=127.0.0.1;localhost;::1;*.local"],
                env=env,
                creationflags=flags,
                close_fds=False if sys.platform == "win32" else True,
            )
        except Exception as exc:
            return {"ok": False, "message": f"Could not launch OpenCode Desktop: {exc}"}
        return {"ok": True, "message": "Launched OpenCode Desktop through WARP IPv6 lane."}

    def fix_opencode_service(self) -> dict:
        """Restart the OpenCode background service without killing the Desktop app."""
        cli = find_opencode_cli()
        if not cli:
            return {
                "ok": False,
                "message": "OpenCode CLI not found. Install OpenCode or run install.bat first.",
            }

        fl_cleared = clear_opencode_free_limit()

        try:
            run_hidden(opencode_command(cli, ["service", "stop"]), timeout=10.0)
            time.sleep(0.5)
        except Exception:
            pass

        status = run_hidden(opencode_command(cli, ["service", "status"]), timeout=8.0)
        status_text = (status.stdout or "") + (status.stderr or "")
        healthy = status.returncode == 0 and "127.0.0.1:" in status_text

        if not healthy:
            result = run_hidden(
                opencode_command(cli, ["service", "restart"]), timeout=20.0
            )
            if result.returncode != 0:
                result = run_hidden(
                    opencode_command(cli, ["service", "start"]), timeout=15.0
                )
            time.sleep(1.0)
        else:
            run_hidden(opencode_command(cli, ["service", "restart"]), timeout=20.0)
            time.sleep(1.0)

        status = run_hidden(opencode_command(cli, ["service", "status"]), timeout=8.0)
        status_text = ((status.stdout or "") + (status.stderr or "")).strip()
        healthy = status.returncode == 0 and "127.0.0.1:" in status_text

        if not _port_open(SERVICE_PROXY_PORT):
            self.toggle_worker("keeper", True)
            for _ in range(20):
                if _port_open(SERVICE_PROXY_PORT):
                    break
                time.sleep(0.3)

        if _port_open(SERVICE_PROXY_PORT):
            self.toggle_desktop_service_proxy(True)
        else:
            self.toggle_desktop_service_proxy(False)

        extra = f" Cleared {fl_cleared} limit rows." if fl_cleared > 0 else ""
        if healthy:
            return {
                "ok": True,
                "message": f"OpenCode service restarted at {status_text}.{extra}",
            }
        return {
            "ok": False,
            "message": (
                "OpenCode service did not report a listening address. "
                f"Close OpenCode, then retry.{extra}"
            ),
        }

    def launch_cli(self) -> dict:
        _deploy_scripts_and_shims()
        shim = BIN_DIR / "opencode.cmd"
        if not shim.is_file():
            return {"ok": False, "message": "opencode CLI shim not ready; run Install / Repair first."}
        wt = shutil.which("wt.exe")
        use_close_fds = False if sys.platform == "win32" else True
        env = clean_child_env()
        if wt:
            subprocess.Popen(
                [wt, "cmd.exe", "/k", str(shim)],
                close_fds=use_close_fds,
                env=env,
            )
        else:
            subprocess.Popen(
                ["cmd.exe", "/c", "start", "Switchback CLI", "cmd.exe", "/k", str(shim)],
                shell=False,
                close_fds=use_close_fds,
                env=env,
            )
        return {"ok": True, "message": "Opened OpenCode CLI terminal via Zen Lane."}

    def install_or_repair(self) -> dict:
        if not self._acquire_action_lock(blocking=False):
            return {"ok": False, "message": "Another setup action is in progress."}
        try:
            if not find_warp_cli():
                return {"ok": False, "message": "Cloudflare WARP (warp-cli.exe) not found. Install WARP from https://1.1.1.1/ or run install.bat first."}
            if not find_opencode_cli():
                return {"ok": False, "message": "OpenCode CLI not found. Install OpenCode from https://opencode.ai or run install.bat first."}
            failures: list[str] = []

            def _step_result(label: str, fn) -> dict:
                try:
                    res = fn()
                except Exception as exc:
                    failures.append(f"{label}: {exc}")
                    return {"ok": False, "message": str(exc)}
                if not isinstance(res, dict) or not res.get("ok", False):
                    message = res.get("message") if isinstance(res, dict) else "unexpected result"
                    failures.append(f"{label}: {message or 'failed'}")
                    return res if isinstance(res, dict) else {"ok": False, "message": str(res)}
                return res

            try:
                for item in _ensure_frozen_install_integration():
                    failures.append(item)
            except Exception as exc:
                failures.append(f"install integration: {exc}")
            try:
                deployed = _deploy_scripts_and_shims()
                if not isinstance(deployed, dict) or not deployed.get("bin_dir"):
                    failures.append("script/shim deployment: no shim directory reported")
            except Exception as exc:
                failures.append(f"script/shim deployment: {exc}")
            try:
                if not _update_user_path(True):
                    failures.append("PATH update failed")
            except Exception as exc:
                failures.append(f"PATH update: {exc}")
            _step_result("auto-start", lambda: self.toggle_autostart(True))
            _step_result("keeper start", lambda: self.toggle_worker("keeper", True))
            _step_result("guard start", lambda: self.toggle_worker("guard", True))
            _step_result("WARP connect", lambda: self.warp_connect())
            _step_result("Desktop service", lambda: self.toggle_desktop_service_proxy(True))
            try:
                self._refresh_egress_async(force=True)
            except Exception as exc:
                failures.append(f"egress refresh: {exc}")
            if failures:
                return {
                    "ok": False,
                    "message": "Install/repair incomplete: " + "; ".join(failures),
                    "failed": failures,
                }
            return {"ok": True, "message": "Installed/repaired shims, PATH, tasks, WARP in the selected scope, and Desktop service."}
        finally:
            self._release_action_lock()

    def uninstall_all(self) -> dict:
        if not self._acquire_action_lock(blocking=False):
            return {"ok": False, "message": "Another setup action is in progress."}
        try:
            failures: list[str] = []

            def _step(label: str, fn) -> None:
                try:
                    res = fn()
                except Exception as exc:
                    failures.append(f"{label}: {exc}")
                    return
                if isinstance(res, dict) and not res.get("ok", False):
                    failures.append(f"{label}: {res.get('message') or 'failed'}")

            # Mark the lane as intentionally stopped before tasks and workers
            # are torn down so a watchdog tick cannot bring them back.
            try:
                atomic_write_text(
                    WORKERS_OFF_FILE, str(int(time.time())), encoding="ascii"
                )
            except Exception as exc:
                failures.append(f"stop flag: {exc}")

            _step("auto-start removal", lambda: self.toggle_autostart(False))
            _step("watchdog stop", lambda: self._stop_worker_checked("watchdog"))
            _step("guard stop", lambda: self.toggle_worker("guard", False))
            _step("keeper stop", lambda: self.toggle_worker("keeper", False))
            _step(
                "service proxy restore",
                lambda: self.toggle_desktop_service_proxy(False),
            )
            # toggle_desktop_service_proxy(False) unwires too; repeat explicitly
            # so an exception or partial failure above can never leave the
            # client pointed at a dead relay.
            try:
                ok, detail = _unwire_client_provider(force=True)
                if not ok:
                    failures.append(f"model provider restore: {detail}")
            except Exception as exc:
                failures.append(f"model provider restore: {exc}")
            if is_killswitch_installed():
                _step("firewall removal", lambda: self.toggle_firewall(False))
            try:
                if not _update_user_path(False):
                    failures.append("PATH cleanup failed")
            except Exception as exc:
                failures.append(f"PATH cleanup: {exc}")
            warp = find_warp_cli()
            if warp:
                try:
                    rc, msg = run_warp(["disconnect"], warp_bin=warp)
                    if rc not in (0, None):
                        failures.append(f"WARP disconnect: {msg or rc}")
                except Exception as exc:
                    failures.append(f"WARP disconnect: {exc}")
            if getattr(sys, "frozen", False):
                for problem in _remove_switchback_shortcuts():
                    failures.append(f"shortcut removal: {problem}")
            updates_dir = DEST_DIR / "updates"
            if updates_dir.is_dir():
                shutil.rmtree(updates_dir, ignore_errors=True)
            if DEST_DIR.is_dir():
                preserve: Path | None = None
                if getattr(sys, "frozen", False):
                    try:
                        running = Path(sys.executable).resolve()
                        root = DEST_DIR.resolve()
                        if running.parent == root:
                            preserve = running
                    except OSError:
                        preserve = None
                if preserve is None:
                    shutil.rmtree(DEST_DIR, ignore_errors=True)
                    if DEST_DIR.exists():
                        failures.append(f"could not remove {DEST_DIR}")
                else:
                    # The running frozen exe cannot delete itself; remove
                    # everything else so a fresh install starts clean.
                    for child in DEST_DIR.iterdir():
                        try:
                            if child.resolve() == preserve:
                                continue
                            if child.is_dir() and not child.is_symlink():
                                shutil.rmtree(child, ignore_errors=True)
                            else:
                                child.unlink()
                        except OSError as exc:
                            failures.append(f"could not remove {child}: {exc}")
            with self._egress_lock:
                self._egress_v6 = ""
            if failures:
                return {
                    "ok": False,
                    "message": "Uninstall incomplete: " + "; ".join(failures),
                }
            return {"ok": True, "message": "Uninstalled background tasks, shims, proxy overrides, and state."}
        finally:
            self._release_action_lock()

    @staticmethod
    def _stop_worker_checked(name: str) -> dict:
        killed, error = _stop_worker_processes(name)
        if error:
            return {
                "ok": False,
                "message": f"stopped {killed} {name} process(es), but {error}",
            }
        return {"ok": True, "message": ""}

    def open_logs_folder(self) -> dict:
        ensure_dirs()
        os.startfile(str(DEST_DIR))  # type: ignore[attr-defined]
        return {"ok": True, "message": f"Opened {DEST_DIR}"}

    def copy_text(self, text: str) -> dict:
        """Put text on the Windows clipboard without a console flicker.

        clip.exe reads UTF-16LE when fed bytes, which keeps non-ASCII log lines
        intact; text mode would encode them with the console code page.
        """
        if not text:
            return {"ok": False, "message": "Nothing to copy yet."}
        try:
            subprocess.run(
                ["clip.exe"],
                input=text.encode("utf-16-le"),
                creationflags=CREATE_NO_WINDOW,
                timeout=3.0,
                check=True,
                env=clean_child_env(),
            )
        except Exception as exc:
            return {"ok": False, "message": f"Clipboard write failed: {exc}"}
        lines = text.count("\n") + 1
        return {"ok": True, "message": f"Copied {lines} line{'s' if lines != 1 else ''}."}

    def open_external_url(self, url: str) -> dict:
        if not isinstance(url, str) or not url or url != url.strip():
            return {"ok": False, "message": "Only https:// links can be opened."}
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            return {"ok": False, "message": "Only https:// links can be opened."}
        try:
            parsed = urllib.parse.urlparse(url)
        except Exception:
            return {"ok": False, "message": "Only https:// links can be opened."}
        if (
            parsed.scheme.lower() != "https"
            or not parsed.netloc
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return {"ok": False, "message": "Only https:// links can be opened."}
        try:
            opened = webbrowser.open(url)
            if opened is False:
                return {"ok": False, "message": "Could not open the link."}
            return {"ok": True, "url": url}
        except Exception as exc:
            return {"ok": False, "message": str(exc)}


def _attach_parent_console() -> None:
    try:
        # Preserve redirected stdout/stderr (for example when the release
        # wizard captures ``Switchback.exe --version``). Only fill missing
        # streams from the parent console.
        missing_in = sys.stdin is None
        missing_out = sys.stdout is None
        missing_err = sys.stderr is None
        if not (missing_in or missing_out or missing_err):
            return
        if ctypes.windll.kernel32.AttachConsole(-1):
            if missing_in:
                sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
            if missing_out:
                sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
            if missing_err:
                sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
    except Exception:
        pass


def _ensure_std_streams() -> None:
    """Give windowed builds writable streams so CLI helpers never crash."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name, None) is None:
            try:
                setattr(
                    sys,
                    name,
                    open(os.devnull, "w", encoding="utf-8", errors="replace"),
                )
            except Exception:
                pass


def _update_check_enabled() -> bool:
    if getattr(versioning, "APP_BUILD_KIND", "release") == "dev":
        return False
    raw = os.environ.get("OUC_DISABLE_UPDATE_CHECK", "")
    return raw.strip().lower() not in ("1", "true", "yes", "on")


def _scheduled_update_check_once(
    paths: updater.UpdatePaths, *, force: bool = False
) -> dict | None:
    """Run one auto-check; never raises and skips active apply states."""
    try:
        state = updater.read_update_state(paths)
    except Exception:
        state = {}
    if str(state.get("status") or "idle") in updater.ACTIVE_STATUSES:
        return None
    channel = ""
    try:
        if not force and not updater.update_check_due(paths):
            return None
        channel = updater.read_settings(paths)["channel"]
        check = updater.check_for_update(paths=paths, channel=channel)
    except Exception as exc:
        return {
            "ok": False,
            "available": False,
            "error": str(exc),
            "channel": channel,
            "current_version": getattr(versioning, "APP_VERSION", ""),
            "notes": "",
            "bundle_size": 0,
            "requires_admin": False,
        }
    version_text = (
        check.manifest.version_text if check.manifest is not None else ""
    )
    info = check.available_info() if check.available else None
    return {
        "ok": True,
        "available": bool(check.available),
        "version": version_text,
        "channel": check.channel,
        "reason": check.reason,
        "current_version": check.current_version,
        "checked_at": check.checked_at,
        "notes": str((info or {}).get("notes") or ""),
        "bundle_size": int((info or {}).get("bundle_size") or 0),
        "requires_admin": bool((info or {}).get("requires_admin", False)),
    }


def _startup_update_summary(result: dict | None) -> dict:
    """Shape the first-launch check result for the dashboard prompt."""
    if not isinstance(result, dict):
        return {"state": "skipped"}
    ok = bool(result.get("ok"))
    return {
        "state": "done",
        "ok": ok,
        "available": bool(result.get("available")) if ok else False,
        "version": str(result.get("version") or ""),
        "channel": str(result.get("channel") or ""),
        "reason": str(result.get("reason") or ""),
        "error": str(result.get("error") or ""),
        "current_version": str(
            result.get("current_version")
            or getattr(versioning, "APP_VERSION", "")
        ),
        "checked_at": int(result.get("checked_at") or time.time()),
        "notes": str(result.get("notes") or ""),
        "bundle_size": int(result.get("bundle_size") or 0),
        "requires_admin": bool(result.get("requires_admin", False)),
    }


def _start_update_scheduler(
    api: "AvatarControlApi",
    *,
    wake_interval: float = 300.0,
) -> threading.Thread | None:
    """Check once on every launch, then keep the 24h background check alive."""
    if not _update_check_enabled():
        try:
            api._startup_update_check = {"state": "disabled"}
        except Exception:
            pass
        return None
    paths = api._get_update_paths()
    op_lock, _job_lock = api._ensure_update_locks()
    stop = threading.Event()
    api._update_scheduler_stop = stop
    try:
        api._startup_update_check = {"state": "pending"}
    except Exception:
        pass

    def check_once(*, force: bool = False) -> dict | None:
        if api._update_job_active():
            return None
        with op_lock:
            if api._update_job_active():
                return None
            return _scheduled_update_check_once(paths, force=force)

    def loop() -> None:
        interval = max(5.0, float(wake_interval))
        force = True
        while not stop.is_set():
            result: dict | None = None
            try:
                result = check_once(force=force)
            except Exception as exc:
                result = {
                    "ok": False,
                    "available": False,
                    "error": str(exc),
                    "current_version": getattr(versioning, "APP_VERSION", ""),
                    "notes": "",
                    "bundle_size": 0,
                    "requires_admin": False,
                }
            if force:
                try:
                    api._startup_update_check = _startup_update_summary(result)
                except Exception:
                    pass
                force = False
            if stop.is_set():
                break
            stop.wait(interval)

    thread = threading.Thread(
        target=loop, daemon=True, name="switchback-update-check"
    )
    api._update_scheduler_thread = thread
    thread.start()
    return thread


def _run_cli_mode(argv: list[str]) -> int | None:
    if argv and argv[0] in ("--version", "-V"):
        _attach_parent_console()
        try:
            print(versioning.version_summary())
        except Exception:
            pass
        return 0
    if argv and argv[0] in ("--check-update", "--apply-update", "--update-health"):
        _attach_parent_console()
        _ensure_std_streams()
        return updater._cli(argv)
    if len(argv) >= 2 and argv[0] == "--worker":
        role = argv[1].lower()
        if role == "keeper":
            import warp_keeper
            return warp_keeper.main()
        if role == "guard":
            import zen_guard
            return zen_guard.main()
        if role == "watchdog":
            import ouc_watchdog
            return ouc_watchdog.main()
    if len(argv) >= 2 and argv[0] == "--firewall":
        ok, msg = install_killswitch() if argv[1] == "install" else remove_killswitch()
        print(msg)
        return 0 if ok else 1
    if argv and argv[0] == "--lane":
        _attach_parent_console()
        import zen_lane
        sys.argv = ["zen_lane.py", *argv[1:]]
        return zen_lane.main()
    if argv and argv[0] == "--hop":
        _attach_parent_console()
        import zen_hop
        return zen_hop.main()
    if argv and argv[0] == "--doctor":
        _attach_parent_console()
        import doctor
        return doctor.main()
    return None


def _is_webview2_available() -> bool:
    """Check registry for installed Microsoft Edge WebView2 Runtime or Edge Canary/Beta/Dev."""
    try:
        import winreg
        keys = (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}"),
        )
        for hive, subkey in keys:
            try:
                with winreg.OpenKey(hive, subkey) as k:
                    val, _ = winreg.QueryValueEx(k, "pv")
                    if val and str(val).strip() not in ("0.0.0.0", "0"):
                        return True
            except Exception:
                continue
    except Exception:
        pass
    return False


def _prompt_webview2_install() -> None:
    """Prompt user to download official Microsoft Edge WebView2 runtime if missing."""
    import webbrowser
    MB_YESNO = 0x00000004
    MB_ICONEXCLAMATION = 0x00000030
    IDYES = 6
    msg = (
        "Microsoft Edge WebView2 Runtime is required to run the Switchback UI.\n\n"
        "It was not detected on this Windows installation (this commonly occurs on "
        "older Windows 10 versions or stripped/lite/gaming Windows editions).\n\n"
        "Would you like to open the official Microsoft WebView2 installer download page now?"
    )
    ans = ctypes.windll.user32.MessageBoxW(
        None,
        msg,
        "Switchback - WebView2 required",
        MB_YESNO | MB_ICONEXCLAMATION,
    )
    if ans == IDYES:
        webbrowser.open("https://go.microsoft.com/fwlink/p/?LinkId=2124703")


def _load_ui_html() -> str:
    """Load index.html from bundle or adjacent filesystem paths."""
    candidates = (
        _BUNDLE / "src" / "ui" / "index.html",
        _BUNDLE / "windows" / "ui" / "index.html",
        _BUNDLE / "ui" / "index.html",
        Path(__file__).resolve().parent / "ui" / "index.html",
        Path(__file__).resolve().parent / "src" / "ui" / "index.html",
        Path(__file__).resolve().parent / "windows" / "ui" / "index.html",
        DEST_DIR / "ui" / "index.html",
    )
    for p in candidates:
        if p.is_file():
            try:
                txt = p.read_text(encoding="utf-8")
                if txt.strip():
                    return txt
            except Exception:
                pass
    raise FileNotFoundError("Could not find index.html in application bundle or local folders.")


def _log_startup_error(exc: Exception) -> None:
    """Log startup exceptions to disk and present an informative dialog."""
    import traceback
    err_text = traceback.format_exc()
    try:
        log_dir = DEST_DIR / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "avatar_ui_error.log").write_text(err_text, encoding="utf-8")
    except Exception:
        pass
    MB_OK = 0x00000000
    MB_ICONERROR = 0x00000010
    ctypes.windll.user32.MessageBoxW(
        None,
        f"Failed to start the Switchback UI:\n\n{exc}\n\n"
        f"Details have been written to:\n{DEST_DIR}\\logs\\avatar_ui_error.log",
        "Switchback - Startup error",
        MB_OK | MB_ICONERROR,
    )


def main() -> int:
    # Detach the onefile _MEI DLL directory before spawning WebView2, workers,
    # OpenCode, or any other long-lived child. Environment cleaning does not
    # clear the separately inherited ProcessParameters->DllPath.
    clear_pyinstaller_dll_directory()
    cli_rc = _run_cli_mode(sys.argv[1:])
    if cli_rc is not None:
        return cli_rc

    _instance_mutex = acquire_single_instance_mutex("SwitchbackDashboardMutex")
    if _instance_mutex is None:
        focus_existing_window(WINDOW_TITLE)
        return 0

    if not _is_webview2_available():
        _prompt_webview2_install()
        return 1

    # A previous run may have left the client pointed at the relay after the
    # lane was switched off. Clearing that before the window opens means the
    # user never has to delete a config to get OpenCode working again.
    _restore_client_provider()

    api_token = secrets.token_hex(24)
    try:
        html_content = _inject_api_token(_load_ui_html(), api_token)
    except Exception as exc:
        _log_startup_error(exc)
        return 1

    ico_path = Path()
    for candidate_ico in (
        _BUNDLE / "src" / "assets" / "avatar.ico",
        _BUNDLE / "windows" / "assets" / "avatar.ico",
        _BUNDLE / "assets" / "avatar.ico",
        Path(__file__).resolve().parent / "assets" / "avatar.ico",
    ):
        if candidate_ico.is_file():
            ico_path = candidate_ico
            break

    cache_dir = DEST_DIR / "webview_cache"
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass

    api = AvatarControlApi()
    guarded_api = ApiTokenGuard(api, api_token)
    window = webview.create_window(
        WINDOW_TITLE,
        html=html_content,
        js_api=guarded_api,
        width=1180,
        height=790,
        min_size=(980, 680),
        background_color="#070b14",
        text_select=True,
    )
    window.events.shown += _enable_dark_titlebar
    api._window = window
    api._close_window = getattr(window, "destroy", None)
    start_kwargs: dict = {
        "gui": "edgechromium",
        "debug": False,
        "storage_path": str(cache_dir),
        "private_mode": False,
    }
    if ico_path.is_file():
        start_kwargs["icon"] = str(ico_path)

    _start_update_scheduler(api)
    try:
        webview.start(**start_kwargs)
    except TypeError:
        # pywebview 5.x does not accept an icon argument.
        start_kwargs.pop("icon", None)
        try:
            webview.start(**start_kwargs)
        except Exception as exc:
            _log_startup_error(exc)
            return 1
    except Exception as exc:
        _log_startup_error(exc)
        return 1
    finally:
        stop = getattr(api, "_update_scheduler_stop", None)
        if stop is not None:
            try:
                stop.set()
            except Exception:
                pass
        # Leaving the lane hosting the relay? Keep the patch. Closing it with
        # the workers stopped? Hand the provider back so the client still runs.
        _restore_client_provider()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
