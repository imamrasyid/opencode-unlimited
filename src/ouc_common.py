"""Shared paths, process helpers, WARP controls, and IPv6 utilities."""

from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterator

BRAND = "opencode-unlimited"
CREATE_NO_WINDOW = 0x08000000


def _default_data_root() -> Path:
    """Return the per-user state root for this platform."""
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))


LOCAL_APPDATA = _default_data_root()
DEST_DIR = LOCAL_APPDATA / BRAND
SCRIPTS_DIR = DEST_DIR / "scripts"
BIN_DIR = (
    DEST_DIR / "bin"
    if sys.platform == "win32"
    else Path(os.environ.get("XDG_BIN_HOME", Path.home() / ".local" / "bin"))
)
GUARD_DIR = DEST_DIR / "guard"
KEEPER_DIR = DEST_DIR / "keeper"
LANE_DIR = DEST_DIR / "lane"

PAUSE_FILE = DEST_DIR / "keeper.pause"
GUARD_STATE_FILE = GUARD_DIR / "state.json"
GUARD_LOG_FILE = GUARD_DIR / "guard.log"
KEEPER_LOG_FILE = KEEPER_DIR / "keeper.log"
OPENCODE_LOG_FILE = Path.home() / ".local" / "share" / "opencode" / "log" / "opencode.log"

TASK_KEEPER = "OpencodeUnlimited-Keeper"
TASK_GUARD = "OpencodeUnlimited-Guard"
TASK_WATCHDOG = "OpencodeUnlimited-Watchdog"
# The installer falls back to these Run values when task registration is
# denied. They are not removed by the task commands, so every teardown path
# has to clear them or the workers start again at the next logon.
AUTOSTART_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
FW_RULE_PREFIX = "OUC_LEAKGUARD_"
SERVICE_PROXY_PORT = int(os.environ.get("OUC_SERVICE_PROXY_PORT", "41987"))
# The relay the client's provider entry points at. It is a plain HTTP server on
# loopback that dials the inference host through the selected egress, because
# the client itself ignores proxy environment variables.
RELAY_PORT = int(os.environ.get("OUC_RELAY_PORT", "41988"))
RELAY_BASE_URL = f"http://127.0.0.1:{RELAY_PORT}/v1"
CLIENT_CONFIG_FILE = Path.home() / ".config" / "opencode" / "opencode.json"
# The OpenCode background service reads its proxy from this file and rewrites
# it on its own, so either spelling of a key can be in there.
SERVICE_FILE = Path.home() / ".config" / "opencode" / "service.json"
SERVICE_PROXY_KEYS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")

_WARP_CANDIDATES = (
    Path(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe"),
    Path(r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe"),
    LOCAL_APPDATA / "Cloudflare" / "Cloudflare WARP" / "warp-cli.exe",
)

_OPENCODE_CANDIDATES = (
    LOCAL_APPDATA / "Programs" / "ai.opencode.desktop" / "resources" / "opencode-cli.exe",
    Path.home() / ".opencode" / "bin" / "opencode.exe",
    LOCAL_APPDATA / "opencode" / "opencode.exe",
    Path.home() / ".bun" / "bin" / "opencode.exe",
    Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "npm" / "opencode.cmd",
)

_FALLBACK_OPENCODE_AAAA = (
    "2606:4700::6810:7f60",
    "2606:4700::6810:8060",
    "2606:4700::6810:84e5",
    "2606:4700::6810:85e5",
    "2606:4700::6811:d209",
    "2606:4700::6812:a42",
    "2606:4700::6812:b42",
    "2606:4700:10::6814:2011",
    "2606:4700:10::6814:2111",
    "2606:4700:10::6814:2211",
    "2606:4700:10::6814:2311",
    "2606:4700:10::ac42:ad95",
    "2606:4700:10::ac42:ad96",
    "2606:4700:10::ac42:ad97",
    "2606:4700:10::ac42:ad98",
    "2606:4700:20::681a:641",
    "2606:4700:20::681a:741",
    "2606:4700:20::681a:841",
    "2606:4700:20::681a:941",
    "2606:4700:30::6818:101",
    "2606:4700:30::6818:201",
    "2606:4700:30::6818:301",
    "2606:4700:30::6818:401",
    "2606:4700:30::ac43:8001",
    "2606:4700:30::ac43:8002",
    "2606:4700:30::ac43:9001",
    "2606:4700:30::ac43:9002",
    "2606:4700:30::ac43:a001",
    "2606:4700:30::ac43:a002",
    "2606:4700:31::a29f:8001",
    "2606:4700:31::a29f:8002",
    "2606:4700:31::a29f:9001",
    "2606:4700:31::a29f:9002",
    "2606:4700:e0::ac40:9001",
    "2606:4700:e0::ac40:9002",
)

_IPV6_RE = re.compile(r"\b([0-9a-fA-F:]+:[0-9a-fA-F:]+)\b")
_PROXY_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@]+)@")
_PROXY_BARE_USERINFO_RE = re.compile(
    r"(^|[\s,;=\"'(\[])([^\s@,;=\"'()\[\]/]+:[^\s@,;=\"'()\[\]/]*)@(?=[A-Za-z0-9\[])"
)


def _mask_proxy_userinfo(prefix: str, userinfo: str) -> str:
    if ":" in userinfo:
        user = userinfo.split(":", 1)[0]
        if user:
            return f"{prefix}{user}:***@"
    return f"{prefix}***@"


def redact_proxy_credentials(text: str) -> str:
    """Hide inline proxy credentials in display text, logs and diagnostics.

    Covers both URLs (``scheme://user:pass@host``) and pool entries
    (``user:pass@host:port``) while leaving the host/port readable.
    """
    if not isinstance(text, str):
        return ""
    if "@" not in text:
        return text
    redacted = _PROXY_URL_USERINFO_RE.sub(
        lambda match: _mask_proxy_userinfo(match.group(1), match.group(2)), text
    )

    def _bare(match: re.Match[str]) -> str:
        separator, userinfo = match.group(1), match.group(2)
        return separator + _mask_proxy_userinfo("", userinfo)

    return _PROXY_BARE_USERINFO_RE.sub(_bare, redacted)


def service_proxy_wired(port: int | None = None) -> bool:
    """True when OpenCode's service env sends HTTPS through the local proxy."""
    port = SERVICE_PROXY_PORT if port is None else port
    try:
        cfg = json.loads(SERVICE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    env = cfg.get("env") if isinstance(cfg, dict) else None
    if not isinstance(env, dict):
        return False
    needle = f"127.0.0.1:{port}"
    return any(needle in str(env.get(key, "")) for key in SERVICE_PROXY_KEYS)


def model_relay_wired(port: int | None = None) -> bool:
    """True when the client's provider entry sends model calls to the relay."""
    port = RELAY_PORT if port is None else port
    try:
        cfg = json.loads(CLIENT_CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    providers = cfg.get("provider") if isinstance(cfg, dict) else None
    if not isinstance(providers, dict):
        return False
    needle = f"127.0.0.1:{port}"
    for entry in providers.values():
        if not isinstance(entry, dict):
            continue
        options = entry.get("options")
        if isinstance(options, dict) and needle in str(options.get("baseURL", "")):
            return True
    return False


def ensure_dirs() -> None:
    """Create state and log directories if missing."""
    for d in (DEST_DIR, SCRIPTS_DIR, BIN_DIR, GUARD_DIR, KEEPER_DIR, LANE_DIR):
        d.mkdir(parents=True, exist_ok=True)


def _is_pyinstaller_mei_path(entry: str, meipass: str = "") -> bool:
    if not entry:
        return False
    if meipass:
        try:
            base = os.path.normcase(os.path.abspath(meipass))
            candidate = os.path.normcase(os.path.abspath(entry))
            if candidate == base or candidate.startswith(base + os.sep):
                return True
        except OSError:
            pass
    try:
        parts = Path(entry).parts
    except (OSError, ValueError):
        return False
    temp = os.path.normcase(os.path.abspath(tempfile.gettempdir()))
    for index, part in enumerate(parts):
        if not re.fullmatch(r"_MEI[0-9A-Za-z]{4,}", part) or index == 0:
            continue
        prefix = os.path.normcase(os.path.abspath(str(Path(*parts[:index]))))
        if prefix == temp:
            return True
    return False


_MEI_DLL_DIRECTORY_HANDLE: object | None = None


def clear_pyinstaller_dll_directory() -> bool:
    """Stop the onefile bootloader's DLL directory from leaking to children.

    PyInstaller's Windows onefile bootloader calls ``SetDllDirectoryW`` with
    the ``_MEI`` directory in the runtime child. Windows copies that process
    DLL directory into every child's ``ProcessParameters->DllPath`` at
    ``CreateProcess`` time, even when ``Popen`` receives a cleaned
    environment. Long-lived children (OpenCode Desktop, opencode-cli,
    ``rust-anything.exe`` MCP servers, WebView2, terminals, workers) then
    resolve DLLs such as ``VCRUNTIME140.dll`` from Switchback's ``_MEI``
    directory and keep them mapped after the dashboard exits, which makes
    the bootloader fail to remove its temporary directory.

    Clear the inherited DLL directory in our own process and register
    ``_MEIPASS`` as a process-local user DLL directory so lazy imports of
    bundled modules keep working. Children launched afterwards inherit an
    empty DllPath; the user DLL directory is not inherited.
    """
    global _MEI_DLL_DIRECTORY_HANDLE
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return False
    ok = False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        set_dll_directory = kernel32.SetDllDirectoryW
        set_dll_directory.argtypes = [ctypes.c_wchar_p]
        set_dll_directory.restype = ctypes.c_int
        ok = bool(set_dll_directory(None))
    except Exception:
        ok = False
    meipass = str(getattr(sys, "_MEIPASS", "") or "")
    if meipass and _MEI_DLL_DIRECTORY_HANDLE is None:
        try:
            _MEI_DLL_DIRECTORY_HANDLE = os.add_dll_directory(meipass)
        except Exception:
            pass
    return ok


def clean_child_env(
    extra: dict[str, str] | None = None,
    *,
    reset_pyinstaller: bool = False,
) -> dict[str, str]:
    """Build an environment for independent child processes.

    PyInstaller onefile apps inject ``_PYI_*`` variables and add their
    temporary ``_MEI*`` directory to PATH. Those values must not leak into
    long-lived children (OpenCode Desktop/service, workers, terminals):
    the children can load DLLs from ``_MEI`` and block onefile cleanup,
    which makes the bootloader show its "Failed to remove temporary
    directory" warning. Stale variables also confuse nested onefile apps.

    Environment cleaning alone is not enough on Windows: the process DLL
    directory is also inherited separately via ``ProcessParameters.DllPath``;
    see :func:`clear_pyinstaller_dll_directory`.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("_PYI_")
        and key not in ("_MEIPASS2", "PYINSTALLER_RESET_ENVIRONMENT")
    }
    meipass = (
        str(getattr(sys, "_MEIPASS", "") or "")
        if getattr(sys, "frozen", False)
        else ""
    )
    for key in ("PATH", "Path"):
        if key not in env:
            continue
        env[key] = os.pathsep.join(
            entry
            for entry in env[key].split(os.pathsep)
            if entry and not _is_pyinstaller_mei_path(entry, meipass)
        )
    if reset_pyinstaller:
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    if extra:
        env.update(extra)
    return env


def run_hidden(
    args: list[str],
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess without spawning a visible console window on Windows."""
    kwargs: dict[str, object] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=clean_child_env(),
        **kwargs,
    )


def find_warp_cli() -> str | None:
    """Locate Cloudflare warp-cli.exe."""
    env_bin = os.environ.get("OUC_WARP_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which("warp-cli")
    if on_path:
        return on_path
    for candidate in _WARP_CANDIDATES:
        if candidate.is_file():
            return str(candidate)
    return None


def find_opencode_cli() -> str | None:
    """Locate the OpenCode CLI binary, skipping the Desktop GUI executable."""
    env_bin = os.environ.get("OUC_REAL_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin

    # The Desktop GUI also runs as OpenCode.exe. Only accept a running
    # opencode-cli/host CLI process, or an opencode.exe outside the Desktop
    # installation directory.
    try:
        import psutil
        for p in psutil.process_iter(["name", "exe"]):
            try:
                name = (p.info["name"] or "").lower()
                exe = p.info["exe"] or ""
                low = exe.lower()
                if not exe or BRAND in low:
                    continue
                if "opencode-cli" in name:
                    if Path(exe).is_file():
                        return str(exe)
                elif name == "opencode.exe" and "ai.opencode.desktop" not in low:
                    if Path(exe).is_file():
                        return str(exe)
            except Exception:
                pass
    except Exception:
        pass

    # Desktop-managed CLI versions live under Roaming\ai.opencode.desktop\cli.
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    cli_dir = appdata / "ai.opencode.desktop" / "cli"
    if cli_dir.is_dir():
        found: list[Path] = []
        for p in cli_dir.rglob("opencode-cli.exe"):
            try:
                if p.is_file():
                    found.append(p)
            except OSError:
                pass
        if found:
            return str(max(found, key=lambda p: p.stat().st_mtime))

    for candidate in _OPENCODE_CANDIDATES:
        if candidate.is_file():
            return str(candidate)

    for name in ("opencode.exe", "opencode"):
        found = shutil.which(name)
        if not found:
            continue
        low = found.lower()
        if BRAND in low or "opencode-infinite" in low or "unlimited" in low:
            continue
        if "ai.opencode.desktop" in low and not low.endswith("opencode-cli.exe"):
            continue
        return found
    return None


def opencode_command(exe: str, args: list[str]) -> list[str]:
    """Return an executable argument list that also works for .cmd shims."""
    if exe.lower().endswith((".cmd", ".bat")):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", exe, *args]
    return [exe, *args]


def find_opencode_service_port() -> int | None:
    """Return the port of the running OpenCode background service, if any."""
    exe = find_opencode_cli()
    if not exe:
        return None
    try:
        res = run_hidden(opencode_command(exe, ["service", "status"]), timeout=6.0)
        text = (res.stdout or "") + (res.stderr or "")
        match = re.search(r"127\.0\.0\.1:(\d{2,5})", text)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return None


def find_opencode_desktop() -> str | None:
    """Locate the OpenCode Desktop GUI executable if installed."""
    exe_names = ("opencode-desktop.exe", "OpenCode.exe")
    exe_names_lower = tuple(name.lower() for name in exe_names)

    try:
        import psutil
        for p in psutil.process_iter(["name", "exe"]):
            try:
                name = (p.info["name"] or "").lower()
                exe = p.info["exe"] or ""
                if name in exe_names_lower and "ai.opencode.desktop" in exe.lower():
                    if Path(exe).is_file():
                        return str(exe)
            except Exception:
                pass
    except Exception:
        pass

    candidate_dirs = (
        LOCAL_APPDATA / "Programs" / "ai.opencode.desktop",
        LOCAL_APPDATA / "Programs" / "OpenCode",
        LOCAL_APPDATA / "OpenCode",
        Path(r"C:\Program Files\OpenCode"),
        Path(r"C:\Program Files\ai.opencode.desktop"),
        Path(r"C:\Program Files (x86)\OpenCode"),
        Path(r"C:\Program Files (x86)\ai.opencode.desktop"),
    )
    for base_dir in candidate_dirs:
        for exe_name in exe_names:
            candidate = base_dir / exe_name
            if candidate.is_file():
                return str(candidate)

    try:
        import win32com.client
        shell = win32com.client.Dispatch("WScript.Shell")
        shortcut_dirs = (
            Path.home() / "Desktop",
            Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
        )
        for sdir in shortcut_dirs:
            if sdir.is_dir():
                for lnk in sdir.rglob("*opencode*.lnk"):
                    if "unlimited" in lnk.name.lower() or "infinite" in lnk.name.lower():
                        continue
                    try:
                        sc = shell.CreateShortCut(str(lnk))
                        target_path = sc.Targetpath
                        if (
                            target_path
                            and Path(target_path).is_file()
                            and Path(target_path).name.lower() in exe_names_lower
                        ):
                            return str(target_path)
                    except Exception:
                        pass
    except Exception:
        pass

    return None


_WARP_STATUS_CACHE: dict[str, tuple[float, tuple[bool, str, str]]] = {}
_WARP_STATUS_LOCK = threading.Lock()
_WARP_MODE_CACHE: dict[str, tuple[float, tuple[str, str]]] = {}

_WARP_STATE_ARGS = {
    "connect",
    "disconnect",
    "registration",
    "mode",
    "tunnel",
    "proxy",
    "settings",
}


def run_warp(
    args: list[str],
    warp_bin: str | None = None,
    timeout: float = 15.0,
) -> tuple[int, str]:
    """Invoke warp-cli.exe, probing --accept-tos first then falling back."""
    exe = warp_bin or find_warp_cli()
    if not exe:
        return 1, "warp-cli.exe not found"

    out = ""
    rc = 1
    for attempt in ([exe, "--accept-tos", *args], [exe, *args]):
        try:
            res = run_hidden(attempt, timeout=timeout)
            out = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
            rc = res.returncode
            if rc == 0:
                break
        except Exception as exc:
            out = str(exc)
            rc = 1

    if rc == 0 and any(a in _WARP_STATE_ARGS for a in args):
        with _WARP_STATUS_LOCK:
            _WARP_STATUS_CACHE.clear()
            _WARP_MODE_CACHE.clear()
    return rc, out.strip()


def warp_mode_info(warp_bin: str | None = None) -> tuple[str, str]:
    """Return ``(operation_mode, source)`` reported by warp-cli.

    ``source`` tells which layer owns the setting; the Cloudflare WARP app
    reports ``consumer_overrides`` when its GUI pins the mode. Older clients do
    not report sources, so it stays empty there.
    """
    exe = warp_bin or find_warp_cli() or ""
    now = time.monotonic()
    with _WARP_STATUS_LOCK:
        cached = _WARP_MODE_CACHE.get(exe)
        if cached and now - cached[0] < 5.0:
            return cached[1]

    mode = ""
    source = ""
    rc, out = run_warp(["-j", "settings", "list"], warp_bin=warp_bin, timeout=6.0)
    if rc == 0 and "{" in out:
        try:
            data = json.loads(out[out.find("{"): out.rfind("}") + 1])
            settings = data.get("settings") or {}
            op = settings.get("operation_mode") or data.get("operation_mode")
            if isinstance(op, str):
                mode = op.strip().lower()
            elif isinstance(op, dict):
                mode = ",".join(op.keys()).strip().lower()
            sources = data.get("sources") or {}
            if isinstance(sources, dict):
                raw_source = sources.get("operation_mode", "")
                if isinstance(raw_source, str):
                    source = raw_source.strip().lower()
        except Exception:
            pass
    if not mode:
        rc2, out2 = run_warp(["settings"], warp_bin=warp_bin, timeout=5.0)
        if rc2 == 0:
            for line in out2.splitlines():
                if "mode" in line.lower() and ":" in line:
                    value = line.rsplit(":", 1)[1].strip().lower()
                    if value in ("warp", "proxy", "dns_only", "tunnel_only"):
                        mode = value
                        break
    result = (mode, source)
    with _WARP_STATUS_LOCK:
        _WARP_MODE_CACHE[exe] = (time.monotonic(), result)
    return result


def warp_mode(warp_bin: str | None = None) -> str:
    """Return the current WARP operation mode (warp or proxy)."""
    return warp_mode_info(warp_bin=warp_bin)[0]


def get_warp_protocol(warp_bin: str | None = None) -> str:
    """Return current WARP protocol (e.g. 'wireguard' or 'masque') in lowercase."""
    rc, out = run_warp(["-j", "settings"], warp_bin=warp_bin, timeout=5.0)
    if rc == 0 and "{" in out:
        try:
            data = json.loads(out[out.find("{"): out.rfind("}") + 1])
            proto = (
                data.get("settings", {})
                .get("warp_tunnel_protocol", "")
                .lower()
                .strip()
            )
            if proto:
                return proto
        except Exception:
            pass
    rc2, out2 = run_warp(["settings"], warp_bin=warp_bin, timeout=5.0)
    if rc2 == 0 and out2:
        for line in out2.splitlines():
            if "protocol" in line.lower():
                if "wireguard" in line.lower():
                    return "wireguard"
                if "masque" in line.lower():
                    return "masque"
    return ""


def ensure_warp_protocol(desired: str = "wireguard", warp_bin: str | None = None) -> bool:
    """Set the WARP tunnel protocol only when it differs from the requested one."""
    want = desired.strip().lower()
    if want not in ("wireguard", "masque"):
        return False
    current = get_warp_protocol(warp_bin=warp_bin)
    if current == want:
        return True
    label = "WireGuard" if want == "wireguard" else "MASQUE"
    rc, _ = run_warp(["tunnel", "protocol", "set", label], warp_bin=warp_bin, timeout=10.0)
    if rc == 0:
        with _WARP_STATUS_LOCK:
            _WARP_MODE_CACHE.clear()
    return rc == 0


def warp_status(warp_bin: str | None = None, force: bool = False) -> tuple[bool, str, str]:
    """Return (is_connected, mode_name, status_text) for WARP."""
    exe = warp_bin or find_warp_cli() or ""
    now = time.monotonic()
    if not force:
        with _WARP_STATUS_LOCK:
            cached = _WARP_STATUS_CACHE.get(exe)
            if cached and now - cached[0] < 1.0:
                return cached[1]

    connected = False
    mode = ""
    status_text = "Disconnected"
    rc, out = run_warp(["-j", "status"], warp_bin=warp_bin, timeout=6.0)
    if rc == 0 and "{" in out:
        try:
            data = json.loads(out[out.find("{"): out.rfind("}") + 1])
            status_text = str(data.get("status", "")).strip() or status_text
            connected = status_text.lower() == "connected"
            reason = data.get("reason")
            if isinstance(reason, dict):
                current = reason.get("SettingsChanged")
                if isinstance(current, dict) and isinstance(current.get("current"), dict):
                    op_mode = current["current"].get("operation_mode")
                    if isinstance(op_mode, str):
                        mode = op_mode
                    elif isinstance(op_mode, dict):
                        mode = ",".join(op_mode.keys())
            if not mode:
                mode = warp_mode(warp_bin=warp_bin)
            if not connected and reason:
                detail = reason if isinstance(reason, str) else json.dumps(reason, ensure_ascii=True)
                status_text = f"{status_text}: {detail}"
        except Exception:
            pass
    else:
        rc2, out2 = run_warp(["status"], warp_bin=warp_bin, timeout=6.0)
        first = ""
        for line in (out2 or "").splitlines():
            line_s = line.strip()
            if not line_s:
                continue
            low = line_s.lower()
            if "status" in low or "connected" in low:
                if not first:
                    first = line_s
                if "connected" in low and "disconnected" not in low:
                    connected = True
                    first = line_s
                    break
        if first:
            status_text = first
        mode = warp_mode(warp_bin=warp_bin)

    result = (connected, mode, status_text)
    with _WARP_STATUS_LOCK:
        _WARP_STATUS_CACHE[exe] = (time.monotonic(), result)
    return result


def is_cloudflare_v6(addr: str) -> bool:
    """Return True if IPv6 address belongs to Cloudflare/WARP global ranges."""
    try:
        ip = ipaddress.IPv6Address(addr.split("%", 1)[0])
    except ValueError:
        return False
    if ip.is_link_local or ip.is_loopback or ip.is_multicast or ip.is_private:
        return False
    low = ip.exploded.lower()
    return low.startswith(("2606:", "2a09:"))


def get_warp_local_v6() -> str | None:
    """Return the active WARP adapter global IPv6 address, or None."""
    # Adapter names are localized on some Windows installs; match the
    # interface by its owner (Cloudflare/WARP) instead of a fixed label.
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            low = name.lower()
            if "warp" not in low and "cloudflare" not in low:
                continue
            for addr in addrs:
                if addr.family != socket.AF_INET6:
                    continue
                cand = str(addr.address).split("%", 1)[0]
                try:
                    ip = ipaddress.IPv6Address(cand)
                except ValueError:
                    continue
                if ip.is_link_local or ip.is_loopback or ip.is_multicast:
                    continue
                return str(ip)
    except Exception:
        pass

    # Fallback for systems without psutil or with a renamed adapter.
    try:
        res = run_hidden(
            ["netsh", "interface", "ipv6", "show", "addresses"],
            timeout=5.0,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                m = _IPV6_RE.search(line)
                if not m:
                    continue
                cand = m.group(1).split("%", 1)[0]
                try:
                    ip = ipaddress.IPv6Address(cand)
                except ValueError:
                    continue
                if ip.is_link_local or ip.is_loopback or ip.is_multicast:
                    continue
                if is_cloudflare_v6(str(ip)):
                    return str(ip)
    except Exception:
        pass
    return None


_EGRESS_ENDPOINTS = (
    # Measured first because it is the host the model traffic goes to. A trace
    # from another Cloudflare host can take a different route and report an
    # address that the inference path never uses.
    "https://opencode.ai/cdn-cgi/trace",
    "https://api64.ipify.org",
    "https://cloudflare.com/cdn-cgi/trace",
    "https://1.1.1.1/cdn-cgi/trace",
)


def _valid_public_ip(text: str) -> str:
    """Return a normalized public IP address from text, or an empty string."""
    cand = text.strip().split("%", 1)[0]
    if not cand or len(cand) > 64 or any(ch in cand for ch in " <>\"'"):
        return ""
    try:
        ip = ipaddress.ip_address(cand)
    except ValueError:
        return ""
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return ""
    return str(ip)


def _parse_egress_body(text: str) -> str:
    """Extract an address from ipify output or a Cloudflare trace body."""
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("ip="):
            found = _valid_public_ip(line.split("=", 1)[1])
            if found:
                return found
    return _valid_public_ip(text or "")


def _curl_egress(curl: str, proxy: str, ipv6: bool, timeout: float, insecure: bool = False) -> str:
    """Probe a public IP echo service, optionally through a proxy."""
    for endpoint in _EGRESS_ENDPOINTS:
        args = [curl, "-sS", "--max-time", str(max(2, int(timeout)))]
        if ipv6:
            args.append("-6")
        if proxy:
            args.extend(["-x", proxy])
            if insecure and proxy.lower().startswith("https://"):
                args.append("--proxy-insecure")
        args.append(endpoint)
        try:
            res = run_hidden(args, timeout=timeout + 1.5)
        except Exception:
            continue
        found = _parse_egress_body(res.stdout)
        if found:
            return found
    return ""


def _proxy_url(
    host: str,
    port: int,
    proxy_type: str = "socks5",
    username: str = "",
    password: str = "",
    use_tls: bool = False,
) -> str:
    """Build a curl proxy URL, including credentials when configured."""
    from urllib.parse import quote

    if proxy_type.lower().startswith("socks"):
        scheme = "socks5h"
    else:
        scheme = "https" if use_tls else "http"
    auth = ""
    if username:
        auth = f"{quote(username, safe='')}:{quote(password, safe='')}@"
    return f"{scheme}://{auth}{host}:{port}"


def probe_proxy_egress(proxy_url: str, timeout: float = 6.0, insecure: bool = False) -> str:
    """Return the public address seen through ``proxy_url``, or an empty string.

    Used when the exit has to be confirmed against a specific pool node, not
    whichever node the persisted index happens to point at.
    """
    if not proxy_url:
        return ""
    curl = shutil.which("curl.exe") or shutil.which("curl")
    if not curl:
        return ""
    return _curl_egress(curl, proxy_url, False, timeout, insecure)


def get_egress_ip(timeout: float = 6.0) -> str:
    """Return the public egress IP of the active route, or an empty string."""
    mode = "warp"
    scope = "tun" if sys.platform == "win32" else "isolated"
    try:
        from proxy_chain import get_egress_config

        cfg = get_egress_config()
        mode = str(cfg.get("mode", "warp"))
        scope = str(cfg.get("warp_scope", scope))
    except Exception:
        pass

    curl = shutil.which("curl.exe") or shutil.which("curl")
    if curl:
        if mode == "tor":
            ports: list[int] = []
            try:
                from tor_manager import get_active_tor_target

                target = get_active_tor_target()
                if target:
                    ports.append(int(target[1]))
            except Exception:
                pass
            for port in [*ports, 9050, 9150]:
                found = _curl_egress(
                    curl, f"socks5h://127.0.0.1:{port}", False, timeout
                )
                if found:
                    return found
        elif mode == "custom":
            proxy = ""
            insecure = False
            try:
                from proxy_chain import get_current_proxy_spec, relay_tls_insecure

                spec = get_current_proxy_spec()
                proxy = _proxy_url(
                    spec.get("host", "127.0.0.1"),
                    int(spec.get("port", 10808)),
                    str(spec.get("type", "socks5")),
                    str(spec.get("username", "")),
                    str(spec.get("password", "")),
                    bool(spec.get("tls")),
                )
                insecure = bool(spec.get("tls")) and relay_tls_insecure()
            except Exception:
                proxy = ""
            if proxy:
                found = _curl_egress(curl, proxy, False, timeout, insecure)
                if found:
                    return found
        else:
            if scope == "isolated":
                found = _curl_egress(
                    curl, "socks5h://127.0.0.1:40000", False, timeout
                )
                if found:
                    return found
            found = _curl_egress(curl, "", True, timeout)
            if found:
                return found

    # Direct HTTP fallback is only valid for a native WARP tunnel.
    if mode in ("warp", "clean") and scope != "isolated":
        for endpoint in _EGRESS_ENDPOINTS:
            try:
                req = urllib.request.Request(
                    endpoint, headers={"User-Agent": "curl/8.0"}
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    found = _parse_egress_body(
                        resp.read().decode("utf-8", errors="replace")
                    )
                if found:
                    return found
            except Exception:
                pass
    return ""


def get_egress_v6(timeout: float = 6.0) -> str:
    """Return the public IPv6 egress address for WARP, or an empty string."""
    mode = "warp"
    try:
        from proxy_chain import get_egress_config

        mode = str(get_egress_config().get("mode", "warp"))
    except Exception:
        pass
    if mode not in ("warp", "clean"):
        return ""

    egress = get_egress_ip(timeout=timeout)
    if ":" in egress:
        return egress

    local = get_warp_local_v6()
    if local and is_cloudflare_v6(local):
        return local
    return ""


def get_public_v6(timeout: float = 6.0) -> str:
    """Return the public IPv6 address the far side sees, or an empty string.

    The WARP adapter keeps its IPv6 address when the tunnel stops carrying
    traffic, so the adapter address is not proof that IPv6 works. Rotation must
    be confirmed with the address observed from outside; otherwise a failed hop
    looks successful while every request quietly leaves over IPv4.
    """
    egress = get_egress_ip(timeout=timeout)
    return egress if ":" in egress else ""


def normalize_v6_64(addr: str) -> str:
    """Normalize an IPv6 address to its /64 network prefix string."""
    clean = addr.strip().split("%", 1)[0]
    if not clean or ":" not in clean:
        return ""
    try:
        net = ipaddress.IPv6Network(f"{clean}/64", strict=False)
        return str(net.network_address)
    except ValueError:
        return ""


def _pause_lock_path() -> Path:
    """Lock file derived at call time so tests can redirect PAUSE_FILE."""
    return Path(str(PAUSE_FILE) + ".lock")


def _pause_payload_token(data: object) -> str | None:
    if not isinstance(data, dict):
        return None
    token = data.get("token")
    return str(token) if isinstance(token, str) and token else None


def is_keeper_paused() -> bool:
    """Check if zen-guard or zen-hop currently holds a valid pause lock."""
    if not PAUSE_FILE.is_file():
        return False
    try:
        data = json.loads(PAUSE_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return False
        until = float(data.get("until", 0))
        if time.time() < until:
            return True
        token = _pause_payload_token(data)
    except Exception:
        return False
    # Clean up an expired file only when the same owner is still there. The
    # short timeout avoids blocking a request behind an active rotation.
    try:
        with file_lock(_pause_lock_path(), timeout=0.05):
            current = json.loads(PAUSE_FILE.read_text(encoding="utf-8"))
            if (
                isinstance(current, dict)
                and _pause_payload_token(current) == token
                and current.get("until") == data.get("until")
            ):
                PAUSE_FILE.unlink(missing_ok=True)
    except Exception:
        pass
    return False


_PAUSE_CTX_STATE = threading.local()


@contextlib.contextmanager
def keeper_pause_ctx(reason: str, seconds: int = 180) -> Iterator[None]:
    """Temporarily pause warp-keeper ticks while rotating WARP registration.

    Rotations are serialized across threads and processes with a shared file
    lock, and the pause file records a per-rotation token so cleanup never
    removes a pause owned by another caller. Nested calls on the same thread
    share the outer ownership so the pause stays in place until the outermost
    rotation finishes.
    """
    ensure_dirs()
    lock_path = _pause_lock_path()
    lock_key = os.path.normcase(os.path.abspath(str(lock_path)))
    timeout = max(FILE_LOCK_TIMEOUT, float(seconds) + 30.0)
    with file_lock(lock_path, timeout=timeout):
        states = getattr(_PAUSE_CTX_STATE, "states", None)
        if states is None:
            states = {}
            _PAUSE_CTX_STATE.states = states
        state = states.get(lock_key)
        if state is None:
            token = uuid.uuid4().hex
            payload = {
                "until": time.time() + seconds,
                "reason": reason,
                "pid": os.getpid(),
                "token": token,
            }
            try:
                atomic_write_text(PAUSE_FILE, json.dumps(payload), encoding="utf-8")
            except Exception:
                token = None
            state = [1, token]
            states[lock_key] = state
        else:
            state[0] += 1
        try:
            yield
        finally:
            state[0] -= 1
            if state[0] <= 0:
                states.pop(lock_key, None)
                token = state[1]
                if token is not None:
                    try:
                        data = json.loads(PAUSE_FILE.read_text(encoding="utf-8"))
                        if (
                            isinstance(data, dict)
                            and _pause_payload_token(data) == token
                            and data.get("pid") == os.getpid()
                        ):
                            PAUSE_FILE.unlink(missing_ok=True)
                    except FileNotFoundError:
                        pass
                    except Exception:
                        pass


def acquire_mutex(name: str) -> int | None:
    """Acquire a named Windows mutex; returns handle if newly owned, else None."""
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, f"Local\\{name}")
    if not handle:
        return None
    err = kernel32.GetLastError()
    ERROR_ALREADY_EXISTS = 183
    if err == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return None
    return int(handle)


def is_mutex_held(name: str) -> bool:
    """True while another process owns a worker mutex.

    Liveness of the keeper and guard is defined by their named mutex: the
    process takes it on start and Windows drops it when the process ends, so it
    cannot go stale the way a heartbeat file can.
    """
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    handle = kernel32.OpenMutexW(0x00100000, False, f"Local\\{name}")
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return True
    return False


def task_exists(task_name: str) -> bool:
    """True when a scheduled task with this name is registered."""
    try:
        res = run_hidden(["schtasks", "/Query", "/TN", task_name], timeout=5.0)
        return res.returncode == 0
    except Exception:
        return False


def task_enabled(task_name: str) -> bool:
    """True only for a registered task that is not disabled.

    Auto-repair and the watchdog use this so a worker the user deliberately
    turned off is never started behind their back.
    """
    try:
        res = run_hidden(["schtasks", "/Query", "/TN", task_name, "/XML"], timeout=5.0)
    except Exception:
        return False
    if res.returncode != 0:
        return False
    # schtasks writes UTF-16, which run_hidden may decode as single-byte text.
    # Removing NULs recovers the ASCII XML we need on every Windows locale.
    text = (res.stdout or "").replace("\x00", "")
    return not re.search(r"<enabled>\s*false\s*</enabled>", text, re.IGNORECASE)


def is_admin() -> bool:
    """Return True if the current process has administrator/root privileges."""
    if sys.platform != "win32":
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def atomic_write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Write a whole file through a same-directory temp file and replace.

    A crash or a second reader never sees a half-written state/config file:
    either the old content is still there or the complete new content is.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp = Path(tmp_name)
    try:
        try:
            fh = os.fdopen(fd, "w", encoding=encoding, newline="")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


_FILE_LOCKS: dict[str, threading.RLock] = {}
_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCK_DEPTH = threading.local()
FILE_LOCK_TIMEOUT = 120.0


@contextlib.contextmanager
def file_lock(path: Path, timeout: float | None = None) -> Iterator[None]:
    """Serialize read-modify-write work across threads and processes.

    ``path`` is the lock file itself, normally a sibling of the state/config
    file it protects. The lock is reentrant on the same thread and process, so
    nested callers do not deadlock themselves.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.path.normcase(os.path.abspath(str(path)))
    with _FILE_LOCKS_GUARD:
        thread_lock = _FILE_LOCKS.get(key)
        if thread_lock is None:
            thread_lock = threading.RLock()
            _FILE_LOCKS[key] = thread_lock
    with thread_lock:
        depths = getattr(_FILE_LOCK_DEPTH, "depths", None)
        if depths is None:
            depths = {}
            _FILE_LOCK_DEPTH.depths = depths
        depth = int(depths.get(key, 0))
        if depth > 0:
            depths[key] = depth + 1
            try:
                yield
            finally:
                depths[key] = depth
            return
        handle = None
        locked = False
        try:
            handle = path.open("a+b")
            if sys.platform == "win32":
                import msvcrt

                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                deadline = time.monotonic() + (
                    FILE_LOCK_TIMEOUT if timeout is None else timeout
                )
                while True:
                    try:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"timed out waiting for lock: {path}")
                        time.sleep(0.02)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                locked = True
            depths[key] = 1
            try:
                yield
            finally:
                depths[key] = 0
        finally:
            if handle is not None:
                try:
                    if locked:
                        if sys.platform == "win32":
                            import msvcrt

                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    handle.close()
                except Exception:
                    pass


_LOG_LOCKS: dict[str, threading.RLock] = {}
_LOG_LOCKS_GUARD = threading.Lock()


def _thread_log_lock(path: Path) -> threading.RLock:
    key = os.path.normcase(os.path.abspath(str(path)))
    with _LOG_LOCKS_GUARD:
        lock = _LOG_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOG_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def _append_log_guard(path: Path) -> Iterator[None]:
    """Serialize rotation + append across threads and worker processes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with _thread_log_lock(path):
        lock_path = path.with_name(path.name + ".lock")
        handle = None
        locked = False
        try:
            handle = lock_path.open("a+b")
            try:
                if sys.platform == "win32":
                    import msvcrt

                    if handle.seek(0, os.SEEK_END) == 0:
                        handle.write(b"\0")
                        handle.flush()
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                    locked = True
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    locked = True
            except Exception:
                locked = False
            yield
        finally:
            if handle is not None:
                if locked:
                    try:
                        if sys.platform == "win32":
                            import msvcrt

                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    except Exception:
                        pass
                try:
                    handle.close()
                except Exception:
                    pass


def append_log(path: Path, message: str, max_bytes: int = 1_048_576) -> None:
    """Append timestamped log line with simple single-backup rotation."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with _append_log_guard(path):
            try:
                if path.is_file() and path.stat().st_size > max_bytes:
                    bak = path.with_suffix(path.suffix + ".1")
                    if bak.is_file():
                        bak.unlink()
                    path.rename(bak)
            except Exception:
                pass
            stamp = time.strftime("%m-%d %H:%M:%S")
            try:
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(f"{stamp} {message}\n")
            except Exception:
                pass
    except Exception:
        pass


def _doh_aaaa(doh_url: str) -> set[str]:
    found: set[str] = set()
    try:
        req = urllib.request.Request(doh_url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        for ans in data.get("Answer", []):
            if ans.get("type") == 28:
                ip = str(ipaddress.IPv6Address(str(ans.get("data", "")).strip()))
                found.add(ip)
    except Exception:
        pass
    return found


def fetch_opencode_aaaa_pool(include_seed: bool = False) -> list[str]:
    """Gather live opencode.ai IPv6 addresses via DoH and system DNS.

    The fixed seed list is not trusted pool content; callers that only need
    bootstrap candidates must opt in with ``include_seed=True``.
    """
    pool: set[str] = set()
    doh_urls = (
        "https://1.1.1.1/dns-query?name=opencode.ai&type=AAAA",
        "https://1.0.0.1/dns-query?name=opencode.ai&type=AAAA",
        "https://dns.google/resolve?name=opencode.ai&type=AAAA",
    )
    try:
        with ThreadPoolExecutor(max_workers=len(doh_urls)) as executor:
            for found in executor.map(_doh_aaaa, doh_urls):
                pool.update(found)
    except Exception:
        pass

    for host in ("opencode.ai", "api.opencode.ai"):
        try:
            for info in socket.getaddrinfo(host, 443, socket.AF_INET6, socket.SOCK_STREAM):
                ip = str(ipaddress.IPv6Address(info[4][0].split("%", 1)[0]))
                pool.add(ip)
        except Exception:
            pass

    if include_seed:
        pool.update(_FALLBACK_OPENCODE_AAAA)
    return sorted(pool)


def _current_warp_scope() -> str:
    default_scope = "tun" if sys.platform == "win32" else "isolated"
    try:
        from proxy_chain import get_egress_config

        return str(get_egress_config().get("warp_scope", default_scope))
    except Exception:
        return default_scope


def ensure_warp_mode(warp_bin: str, scope: str) -> bool:
    """Put warp-cli into the operation mode required by the selected scope.

    Returns False when the requested mode did not take effect. A mode owned by
    the Cloudflare WARP client (``consumer_overrides``) is left untouched: the
    CLI write returns success, but it tears the tunnel down and the client
    immediately flips the mode back, which turns every keeper tick into a
    reconnect.
    """
    desired = "proxy" if scope == "isolated" else "warp"
    current, source = warp_mode_info(warp_bin=warp_bin)
    if current == desired:
        return True
    if source == "consumer_overrides":
        return False
    if desired == "proxy":
        run_warp(["proxy", "port", "40000"], warp_bin=warp_bin, timeout=10.0)
    rc, _ = run_warp(["mode", desired], warp_bin=warp_bin, timeout=10.0)
    if rc != 0:
        return False
    return warp_mode(warp_bin=warp_bin) == desired


def warp_registration_healthy(warp_bin: str) -> bool:
    """Return True when warp-cli reports an existing device registration."""
    rc, _ = run_warp(["registration", "show"], warp_bin=warp_bin, timeout=8.0)
    return rc == 0


# Cloudflare refuses new registrations in bursts, typically for a few seconds.
# Waiting the same two seconds every try burns the whole budget inside one
# refusal window, so each retry waits longer than the one before it.
REGISTRATION_BACKOFF = (0.0, 2.0, 4.0, 8.0, 12.0, 16.0)
# Deleting the device registration is the only rotation that cannot reuse the
# old /64, and the only one that can leave WARP unregistered for a while. One
# reset every ten minutes is enough to unstick a rotation without turning a
# Cloudflare refusal into an outage.
REG_RESET_COOLDOWN = 600.0
_LAST_REG_RESET = 0.0


def repair_warp_registration(warp_bin: str, max_tries: int = 3) -> bool:
    """Recreate a broken registration without touching a healthy one."""
    if warp_registration_healthy(warp_bin):
        return True
    for attempt in range(max(1, max_tries)):
        wait = REGISTRATION_BACKOFF[min(attempt, len(REGISTRATION_BACKOFF) - 1)]
        if wait:
            time.sleep(wait)
        rc, out = run_warp(["registration", "new"], warp_bin=warp_bin, timeout=30.0)
        if rc == 0:
            return True
        if "old registration" in out.lower():
            run_warp(["registration", "delete"], warp_bin=warp_bin, timeout=20.0)
    return False


def _rotated_egress(
    warp_bin: str, avoid: set[str], timeout: float = 2.5
) -> str:
    """Return the observed IPv6 egress when it is outside every avoided /64."""
    connected, _, _ = warp_status(warp_bin=warp_bin, force=True)
    if not connected:
        return ""
    candidate = get_public_v6(timeout=timeout)
    prefix = normalize_v6_64(candidate)
    if not candidate or not prefix or prefix in avoid:
        return ""
    return candidate


def _full_registration_reset(warp_bin: str, scope: str) -> bool:
    """Last resort when key rotation keeps landing on the same /64.

    Deleting the registration is the one rotation that cannot reuse the old
    block, but it is also the one that can leave WARP without a device if
    Cloudflare refuses the new one. A long cooldown keeps a stuck guard from
    repeating it on every attempt.
    """
    global _LAST_REG_RESET
    now = time.time()
    if now - _LAST_REG_RESET < REG_RESET_COOLDOWN:
        return False
    _LAST_REG_RESET = now

    run_warp(["disconnect"], warp_bin=warp_bin, timeout=10.0)
    run_warp(["registration", "delete"], warp_bin=warp_bin, timeout=20.0)
    # The delete returns before the daemon lets go of the old registration.
    for _ in range(15):
        if not warp_registration_healthy(warp_bin):
            break
        time.sleep(0.3)
    if not repair_warp_registration(warp_bin, 4):
        return False
    ensure_warp_mode(warp_bin, scope)
    run_warp(["connect"], warp_bin=warp_bin, timeout=15.0)
    return True


def hop_report(
    warp_bin: str,
    max_reg_tries: int = 3,
    avoid_prefixes: set[str] | None = None,
    previous: str = "",
) -> dict:
    """Rotate the WARP session and return the outcome of the attempt.

    Four outcomes are possible:

    ``fresh``       a block outside every avoided /64 was observed;
    ``reused``      the tunnel stayed up but came back on a block already in
                    use, which a caller must not treat as a rotation;
    ``down``        the tunnel did not come back up;
    ``unreachable`` the tunnel reports connected but the probe did not return.

    ``address`` holds the observed egress on ``fresh`` and is empty otherwise.
    """
    avoid: set[str] = set()
    for value in avoid_prefixes or ():
        prefix = normalize_v6_64(value)
        if prefix:
            avoid.add(prefix)
    old_prefix = normalize_v6_64(previous)
    if old_prefix:
        avoid.add(old_prefix)

    scope = _current_warp_scope()
    ensure_warp_mode(warp_bin, scope)
    ensure_warp_protocol("wireguard", warp_bin=warp_bin)

    seen = ""
    # A disconnected tunnel cannot produce a /64. Reconnecting a few times is
    # fine, but rotate-keys/disconnect/connect in a loop only cuts live
    # sessions without changing anything.
    connected, _, _ = warp_status(warp_bin=warp_bin, force=True)
    if not connected:
        run_warp(["connect"], warp_bin=warp_bin, timeout=15.0)
        for _ in range(4):
            time.sleep(1.5)
            connected, _, _ = warp_status(warp_bin=warp_bin, force=True)
            if connected:
                break
        if not connected:
            return {
                "status": "down",
                "address": "",
                "block": "",
                "previous_block": old_prefix,
                "detail": "the tunnel would not come back up",
            }

    for _rotation in range(3):
        # rotate-keys keeps the device registration and only renews the
        # WireGuard session, so Cloudflare assigns a new client /64.
        run_warp(["tunnel", "rotate-keys"], warp_bin=warp_bin, timeout=15.0)
        run_warp(["disconnect"], warp_bin=warp_bin, timeout=10.0)
        time.sleep(0.8)
        run_warp(["connect"], warp_bin=warp_bin, timeout=15.0)

        for _ in range(6):
            time.sleep(1.5)
            candidate = _rotated_egress(warp_bin, avoid)
            if candidate:
                return {
                    "status": "fresh",
                    "address": candidate,
                    "block": normalize_v6_64(candidate),
                    "previous_block": old_prefix,
                    "detail": "",
                }
        # Record the block the tunnel came back on. Read once per rotation:
        # polling it every second only makes a failing path slower.
        observed = get_public_v6(timeout=2.5)
        if observed:
            seen = observed

        connected, _, _raw = warp_status(warp_bin=warp_bin, force=True)
        if not connected:
            if repair_warp_registration(warp_bin, max_reg_tries):
                ensure_warp_mode(warp_bin, scope)
                run_warp(["connect"], warp_bin=warp_bin, timeout=15.0)

    # Key rotation reused its block every time. A full registration reset is the
    # only step left that cannot hand back the same /64.
    if _full_registration_reset(warp_bin, scope):
        for _ in range(6):
            time.sleep(1.5)
            candidate = _rotated_egress(warp_bin, avoid)
            if candidate:
                return {
                    "status": "fresh",
                    "address": candidate,
                    "block": normalize_v6_64(candidate),
                    "previous_block": old_prefix,
                    "detail": "",
                }
            observed = get_public_v6(timeout=2.5)
            if observed:
                seen = observed

    connected, _, _ = warp_status(warp_bin=warp_bin, force=True)
    if not connected:
        return {
            "status": "down",
            "address": "",
            "block": "",
            "previous_block": old_prefix,
            "detail": "the tunnel dropped and would not reconnect",
        }
    if seen:
        return {
            "status": "reused",
            "address": "",
            "block": normalize_v6_64(seen),
            "previous_block": old_prefix,
            "detail": "the tunnel came back on the block it was already using",
        }
    return {
        "status": "unreachable",
        "address": "",
        "block": "",
        "previous_block": old_prefix,
        "detail": "the tunnel is connected but the address probe never answered",
    }


def hop_once(
    warp_bin: str,
    max_reg_tries: int = 3,
    avoid_prefixes: set[str] | None = None,
    previous: str = "",
) -> str:
    """Rotate the WARP session until an unused public /64 is observed.

    Returns an address whose /64 differs from the previous egress and from
    every prefix in ``avoid_prefixes``. Returns an empty string when the
    tunnel cannot produce a fresh block; use :func:`hop_report` to learn which
    of the four ways it happened.
    """
    return hop_report(
        warp_bin,
        max_reg_tries=max_reg_tries,
        avoid_prefixes=avoid_prefixes,
        previous=previous,
    )["address"]


def create_kill_on_close_job() -> int | None:
    """Create a Windows Job Object configured to kill assigned processes on close.

    Returns the raw Win32 handle (int) on Windows, or ``None`` on other platforms
    or if creation fails.
    """
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
        JobObjectExtendedLimitInformation = 9

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(job)
            return None
        return int(job)
    except Exception:
        return None


def assign_process_to_job(proc, job_handle: int | None) -> bool:
    """Assign a ``subprocess.Popen`` (or PID) to a Windows Job Object."""
    if sys.platform != "win32" or not job_handle or proc is None:
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = getattr(proc, "_handle", None)
        if handle:
            return bool(kernel32.AssignProcessToJobObject(job_handle, int(handle)))
        pid = getattr(proc, "pid", None) or (proc if isinstance(proc, int) else None)
        if not pid:
            return False
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        h_proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
        if not h_proc:
            return False
        try:
            return bool(kernel32.AssignProcessToJobObject(job_handle, h_proc))
        finally:
            kernel32.CloseHandle(h_proc)
    except Exception:
        return False


def acquire_single_instance_mutex(name: str = "SwitchbackDashboardMutex") -> int | None:
    """Acquire a named Windows mutex for single-instance enforcement.

    Returns the mutex handle if this process is the first instance, ``None`` if
    another instance already holds it, or ``0`` on non-Windows platforms.
    """
    if sys.platform != "win32":
        return 0
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ERROR_ALREADY_EXISTS = 183
        handle = kernel32.CreateMutexW(None, False, f"Local\\{name}")
        if not handle:
            return 0
        if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            return None
        return int(handle)
    except Exception:
        return 0


def focus_existing_window(title_substring: str = "Switchback") -> bool:
    """Bring an existing top-level window matching ``title_substring`` to front."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        user32 = ctypes.windll.user32
        found_hwnd: list[int] = []
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def _cb(hwnd, _lparam):
            if user32.IsWindowVisible(hwnd):
                length = user32.GetWindowTextLengthW(hwnd)
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    user32.GetWindowTextW(hwnd, buf, length + 1)
                    if title_substring.lower() in buf.value.lower():
                        found_hwnd.append(hwnd)
                        return False
            return True

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        if not found_hwnd:
            return False
        hwnd = found_hwnd[0]
        SW_RESTORE = 9
        user32.ShowWindow(hwnd, SW_RESTORE)
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False
