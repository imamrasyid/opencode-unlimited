"""Signed update manifests, staging, and transactional Windows apply/rollback.

The updater is deliberately split into small, testable stages:

* ``verify_and_parse_manifest`` trusts only bytes signed by an embedded RSA key.
* ``check_for_update`` fetches ``<channel>.json`` + ``.sig`` directly over
  HTTPS (ignoring proxy environment variables and the local lane), verifies the
  signature before parsing, and applies the versioning compatibility rules.
* ``stage_update`` downloads the release zip, verifies its size/hash, checks
  every entry and its hash, rejects unsafe paths, and extracts it into
  ``updates/staging/<version>``.
* ``apply_staged_update`` runs in a helper process after the dashboard exits:
  it suspends workers, backs up the current bundle, swaps files, runs a health
  check with the new executable, and rolls back on failure.

Only Python's standard library is used for signature verification; signing is
done offline with OpenSSL via ``scripts/release_tool.py``.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

import ouc_common
import update_trust
import versioning
from ouc_common import (
    CREATE_NO_WINDOW,
    TASK_GUARD,
    TASK_KEEPER,
    TASK_WATCHDOG,
    append_log,
    atomic_write_text,
    clean_child_env,
    file_lock,
    run_hidden,
    task_enabled,
    task_exists,
)

DETACHED_PROCESS = 0x00000008

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

DEFAULT_MANIFEST_BASE_URL = (
    "https://github.com/imamrasyid/opencode-unlimited/releases/latest/download"
)
MANIFEST_BASE_URL_ENV = "OUC_UPDATE_BASE_URL"

MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_BUNDLE_BYTES = 256 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_BUNDLE_FILES = 2048
MAX_NOTES_LENGTH = 16_000
MAX_URL_LENGTH = 2048

HTTP_TIMEOUT = 20.0
DOWNLOAD_TIMEOUT = 180.0
AUTO_CHECK_INTERVAL = 24 * 60 * 60
STATE_HISTORY_LIMIT = 25
APPLY_WAIT_TIMEOUT = 90.0
HEALTH_TIMEOUT = 45.0

STATE_SCHEMA = 1
MANIFEST_SCHEMA = 1

ACTIVE_STATUSES = ("applying", "pending_health")
APPLYING_STATUS = "applying"
PENDING_HEALTH_STATUS = "pending_health"
STAGED_STATUS = "staged"
COMMITTED_STATUS = "committed"
ROLLED_BACK_STATUS = "rolled_back"
FAILED_STATUS = "failed"

REQUIRED_BUNDLE_PATHS = (
    "Switchback.exe",
    "VERSION",
    "build_info.json",
    "scripts/VERSION",
    "scripts/build_info.json",
    "scripts/ouc_common.py",
    "scripts/versioning.py",
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SCRIPT_PATH_RE = re.compile(r"^scripts/[A-Za-z0-9_][A-Za-z0-9_.-]*\.py$")
_RESERVED_WINDOWS_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_ALLOWED_MANIFEST_KEYS = frozenset(
    {
        "schema",
        "version",
        "channel",
        "state_schema",
        "min_app",
        "published_at",
        "key_id",
        "bundle",
        "notes",
        "requires_admin",
    }
)
_REQUIRED_MANIFEST_KEYS = (
    "schema",
    "version",
    "channel",
    "state_schema",
    "key_id",
    "bundle",
)
_ALLOWED_BUNDLE_KEYS = frozenset({"url", "size", "sha256", "files"})
_ALLOWED_FILE_KEYS = frozenset({"path", "size", "sha256"})
_DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
_RSA_ENCRYPTION_OID = bytes.fromhex("2a864886f70d010101")
_USER_AGENT = f"Switchback/{versioning.APP_VERSION}"


# --------------------------------------------------------------------------- #
# Errors and paths
# --------------------------------------------------------------------------- #


class UpdateError(RuntimeError):
    """Base class for updater failures."""


class ManifestError(UpdateError):
    """A manifest or its metadata is malformed or unsafe."""


class SignatureError(UpdateError):
    """A detached manifest signature did not verify."""


class BundleError(UpdateError):
    """A release bundle failed integrity or layout checks."""


class ApplyError(UpdateError):
    """Applying or rolling back a staged release failed."""


@dataclass(frozen=True)
class UpdatePaths:
    """All filesystem locations the updater touches for one install."""

    dest_dir: Path
    lane_dir: Path

    @property
    def updates_dir(self) -> Path:
        return self.dest_dir / "updates"

    @property
    def state_file(self) -> Path:
        return self.updates_dir / "state.json"

    @property
    def state_lock_file(self) -> Path:
        return self.updates_dir / "state.lock"

    @property
    def settings_file(self) -> Path:
        return self.updates_dir / "settings.json"

    @property
    def staging_root(self) -> Path:
        return self.updates_dir / "staging"

    @property
    def downloads_dir(self) -> Path:
        return self.updates_dir / "downloads"

    @property
    def backup_root(self) -> Path:
        return self.updates_dir / "backup"

    @property
    def helper_dir(self) -> Path:
        return self.updates_dir / "helper"

    @property
    def health_file(self) -> Path:
        return self.updates_dir / "health.json"

    @property
    def apply_lock_file(self) -> Path:
        return self.updates_dir / "apply.lock"

    @property
    def log_file(self) -> Path:
        return self.lane_dir / "update.log"

    @property
    def canonical_exe(self) -> Path:
        return self.dest_dir / "Switchback.exe"

    @property
    def scripts_dir(self) -> Path:
        return self.dest_dir / "scripts"

    @property
    def version_file(self) -> Path:
        return self.dest_dir / versioning.VERSION_FILE

    @property
    def build_info_file(self) -> Path:
        return self.dest_dir / versioning.BUILD_INFO_FILE

    @property
    def installed_info_file(self) -> Path:
        return self.dest_dir / versioning.INSTALLED_INFO_FILE

    @property
    def workers_off_file(self) -> Path:
        return self.lane_dir / "workers_off.flag"


def default_paths(
    dest_dir: Path | str | None = None, lane_dir: Path | str | None = None
) -> UpdatePaths:
    """Resolve update locations dynamically from ouc_common or explicit roots."""
    dest = Path(dest_dir) if dest_dir is not None else Path(ouc_common.DEST_DIR)
    lane = Path(lane_dir) if lane_dir is not None else Path(ouc_common.LANE_DIR)
    return UpdatePaths(dest_dir=dest, lane_dir=lane)


def log_update(paths: UpdatePaths, message: str) -> None:
    try:
        append_log(paths.log_file, message)
    except Exception:
        pass


def _now() -> int:
    return int(time.time())


def _safe_version_name(version: str) -> str:
    cleaned = re.sub(r"[^0-9A-Za-z._-]", "_", version)
    return cleaned[:80] or "unknown"


# --------------------------------------------------------------------------- #
# Settings and state store
# --------------------------------------------------------------------------- #


def _default_channel() -> str:
    channel = getattr(versioning, "APP_CHANNEL", "stable")
    return channel if channel in versioning.CHANNELS else versioning.DEFAULT_CHANNEL


def _default_settings() -> dict[str, Any]:
    return {"schema": 1, "channel": _default_channel()}


def read_settings(paths: UpdatePaths | None = None) -> dict[str, Any]:
    paths = paths or default_paths()
    result = _default_settings()
    try:
        if paths.settings_file.is_file():
            data = json.loads(paths.settings_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                channel = data.get("channel")
                if isinstance(channel, str):
                    try:
                        result["channel"] = versioning.normalize_channel(channel)
                    except versioning.InvalidChannel:
                        pass
    except (OSError, ValueError):
        pass
    return result


def write_settings(channel: str, paths: UpdatePaths | None = None) -> dict[str, Any]:
    paths = paths or default_paths()
    normalized = versioning.normalize_channel(channel)
    payload = {"schema": 1, "channel": normalized}
    paths.settings_file.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(paths.state_lock_file, timeout=10.0):
        atomic_write_text(
            paths.settings_file,
            json.dumps(payload, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    log_update(paths, f"channel preference set to {normalized}")
    return payload


def _default_state() -> dict[str, Any]:
    return {
        "schema": STATE_SCHEMA,
        "status": "idle",
        "current_version": versioning.APP_VERSION,
        "channel": _default_channel(),
        "available_version": "",
        "available": None,
        "target_version": "",
        "previous_version": "",
        "message": "",
        "last_error": "",
        "last_checked_at": 0,
        "last_check_error": "",
        "manifest": None,
        "manifest_raw": "",
        "manifest_sig": "",
        "staged_dir": "",
        "bundle_sha256": "",
        "bundle_size": 0,
        "downloaded_bytes": 0,
        "apply_token": "",
        "health_token": "",
        "helper_pid": 0,
        "updated_at": 0,
        "history": [],
    }


def _load_state_unlocked(paths: UpdatePaths) -> dict[str, Any]:
    state = _default_state()
    try:
        if paths.state_file.is_file():
            data = json.loads(paths.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for key, default in _default_state().items():
                    value = data.get(key, default)
                    if key == "history":
                        if isinstance(value, list):
                            state[key] = value[-STATE_HISTORY_LIMIT:]
                    elif key in ("available", "manifest"):
                        if isinstance(value, dict) or value is None:
                            state[key] = value
                    elif isinstance(value, type(default)) or default is None:
                        state[key] = value
                    elif isinstance(default, int) and isinstance(value, int) and not isinstance(value, bool):
                        state[key] = value
    except (OSError, ValueError):
        pass
    return state


def read_update_state(paths: UpdatePaths | None = None) -> dict[str, Any]:
    paths = paths or default_paths()
    lock_file = paths.state_lock_file
    if lock_file.parent.is_dir():
        try:
            with file_lock(lock_file, timeout=5.0):
                return _load_state_unlocked(paths)
        except Exception:
            pass
    return _load_state_unlocked(paths)


def _write_state_unlocked(paths: UpdatePaths, state: dict[str, Any]) -> None:
    paths.state_file.parent.mkdir(parents=True, exist_ok=True)
    history = state.get("history")
    if isinstance(history, list) and len(history) > STATE_HISTORY_LIMIT:
        state["history"] = history[-STATE_HISTORY_LIMIT:]
    atomic_write_text(
        paths.state_file,
        json.dumps(state, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def transition_state(
    paths: UpdatePaths,
    *,
    status: str | None = None,
    message: str | None = None,
    log: bool = True,
    **fields: Any,
) -> dict[str, Any]:
    """Atomically update the update state, recording bounded transitions."""
    paths = paths or default_paths()
    with file_lock(paths.state_lock_file, timeout=15.0):
        state = _load_state_unlocked(paths)
        old_status = str(state.get("status") or "idle")
        if status is not None:
            state["status"] = status
            if status != old_status:
                entry = {
                    "at": _now(),
                    "from": old_status,
                    "to": status,
                    "target_version": str(
                        fields.get("target_version")
                        or state.get("target_version")
                        or state.get("available_version")
                        or ""
                    ),
                }
                if message is not None:
                    entry["message"] = str(message)
                history = state.get("history")
                if not isinstance(history, list):
                    history = []
                history.append(entry)
                state["history"] = history[-STATE_HISTORY_LIMIT:]
        if message is not None:
            state["message"] = str(message)
        state.update(fields)
        state["updated_at"] = _now()
        _write_state_unlocked(paths, state)
    if log and message:
        log_update(paths, f"{status or old_status}: {message}")
    return state


def read_apply_manifest(
    state: Mapping[str, Any],
    *,
    public_keys: Mapping[str, str] | None = None,
) -> tuple["Manifest", bytes, bytes]:
    """Re-verify the signed manifest stored in state before applying it."""
    raw_text = state.get("manifest_raw")
    sig_text = state.get("manifest_sig")
    if not isinstance(raw_text, str) or not isinstance(sig_text, str) or not raw_text or not sig_text:
        raise ManifestError("staged update has no signed manifest in state")
    try:
        raw = base64.b64decode(raw_text.encode("ascii"), validate=True)
        sig = base64.b64decode(sig_text.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ManifestError(f"staged manifest encoding is invalid: {exc}") from exc
    manifest, _key_id = verify_and_parse_manifest(raw, sig, public_keys=public_keys)
    return manifest, raw, sig


def update_check_due(paths: UpdatePaths | None = None) -> bool:
    paths = paths or default_paths()
    state = read_update_state(paths)
    last = state.get("last_checked_at")
    if not isinstance(last, int) or isinstance(last, bool) or last <= 0:
        return True
    return (_now() - last) >= AUTO_CHECK_INTERVAL


def public_update_state(
    paths: UpdatePaths | None = None,
    *,
    installed_version: str | None = None,
) -> dict[str, Any]:
    """Read-only summary for the dashboard, doctor, and diagnostics."""
    paths = paths or default_paths()
    settings = read_settings(paths)
    state = read_update_state(paths)
    current = installed_version or versioning.APP_VERSION
    status = str(state.get("status") or "idle")
    available = state.get("available")
    available_version = str(state.get("available_version") or "")
    available_info: dict[str, Any] = {}
    if isinstance(available, dict):
        available_info = {
            "version": str(available.get("version") or available_version),
            "channel": str(available.get("channel") or ""),
            "notes": str(available.get("notes") or ""),
            "bundle_size": int(available.get("bundle_size") or 0),
            "requires_admin": bool(available.get("requires_admin", False)),
            "min_app": available.get("min_app"),
            "state_schema": available.get("state_schema"),
            "published_at": available.get("published_at"),
        }
    target_version = str(state.get("target_version") or "")
    staged = (
        status == STAGED_STATUS
        and bool(state.get("staged_dir"))
        and bool(target_version)
    )
    can_install = staged and (not available_version or target_version == available_version)
    update_available = False
    if available_version:
        try:
            update_available = versioning.parse_version(available_version) > versioning.parse_version(current)
        except versioning.VersionError:
            update_available = False
    if status in (PENDING_HEALTH_STATUS, APPLYING_STATUS):
        update_available = True
    return {
        "current_version": current,
        "channel": settings["channel"],
        "installed_channel": getattr(versioning, "APP_CHANNEL", "stable"),
        "status": status,
        "available_version": available_version,
        "available": available_info,
        "update_available": update_available,
        "target_version": target_version,
        "previous_version": str(state.get("previous_version") or ""),
        "staged": staged,
        "can_install": can_install,
        "bundle_size": int(state.get("bundle_size") or available_info.get("bundle_size") or 0),
        "downloaded_bytes": int(state.get("downloaded_bytes") or 0),
        "message": str(state.get("message") or ""),
        "last_error": str(state.get("last_error") or ""),
        "last_check_error": str(state.get("last_check_error") or ""),
        "last_checked_at": int(state.get("last_checked_at") or 0),
        "updated_at": int(state.get("updated_at") or 0),
        "history": list(state.get("history") or [])[-8:],
    }


# --------------------------------------------------------------------------- #
# HTTPS fetching (proxy-free, HTTPS-only)
# --------------------------------------------------------------------------- #


def validate_https_url(value: str) -> str:
    if not isinstance(value, str):
        raise UpdateError("URL must be a string")
    if not value or len(value) > MAX_URL_LENGTH or not value.isascii():
        raise UpdateError("URL is empty, too long, or contains non-ASCII characters")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in value):
        raise UpdateError("URL contains whitespace or control characters")
    try:
        parsed = urllib.parse.urlparse(value)
    except ValueError as exc:
        raise UpdateError(f"invalid URL: {exc}") from exc
    if parsed.scheme.lower() != "https":
        raise UpdateError("only https:// URLs are allowed for updates")
    if not parsed.netloc or not parsed.hostname:
        raise UpdateError("URL has no host")
    if parsed.username is not None or parsed.password is not None:
        raise UpdateError("URL must not contain credentials")
    try:
        parsed.port
    except ValueError as exc:
        raise UpdateError(f"invalid URL port: {exc}") from exc
    host = parsed.hostname.rstrip(".").lower()
    if not host:
        raise UpdateError("URL has no host")
    if host == "localhost" or host.endswith(".localhost"):
        raise UpdateError("URL host must be public")
    try:
        import ipaddress

        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not ip.is_global:
        raise UpdateError("URL host must be a public address")
    return value


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 8

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        cleaned = str(newurl).strip().replace("\r", "").replace("\n", "")
        validate_https_url(cleaned)
        return super().redirect_request(req, fp, code, msg, headers, cleaned)


def _direct_opener() -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        _HttpsOnlyRedirectHandler(),
    )


def _open_direct(url: str, timeout: float):
    validate_https_url(url)
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": _USER_AGENT,
            "Accept": "application/json, application/octet-stream, */*",
            "Cache-Control": "no-cache",
        },
        method="GET",
    )
    opener = _direct_opener()
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"HTTPS request failed: HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise UpdateError(f"HTTPS request failed: {exc.reason}") from exc
    except OSError as exc:
        raise UpdateError(f"HTTPS request failed: {exc}") from exc
    try:
        final_url = response.geturl() if hasattr(response, "geturl") else url
    except Exception:
        final_url = url
    try:
        validate_https_url(str(final_url))
    except UpdateError:
        response.close()
        raise
    status = getattr(response, "status", None)
    if status is not None and status != 200:
        response.close()
        raise UpdateError(f"HTTPS request failed: HTTP {status}")
    return response


def fetch_bytes(
    url: str,
    max_bytes: int = MAX_MANIFEST_BYTES,
    timeout: float = HTTP_TIMEOUT,
) -> bytes:
    response = _open_direct(url, timeout)
    try:
        header = response.headers.get("Content-Length") if hasattr(response, "headers") else None
        if header:
            try:
                declared = int(header)
            except (TypeError, ValueError):
                declared = 0
            if declared > max_bytes:
                raise UpdateError(f"response is larger than {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise UpdateError(f"response is larger than {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    except UpdateError:
        raise
    except OSError as exc:
        raise UpdateError(f"download failed: {exc}") from exc
    finally:
        response.close()


def download_file(
    url: str,
    dest: Path | str,
    max_bytes: int,
    *,
    timeout: float = DOWNLOAD_TIMEOUT,
    expected_size: int | None = None,
    progress: Callable[[int], None] | None = None,
) -> int:
    target = Path(dest)
    target.parent.mkdir(parents=True, exist_ok=True)
    limit = max_bytes if expected_size is None else min(max_bytes, expected_size)
    response = _open_direct(url, timeout)
    total = 0
    try:
        header = response.headers.get("Content-Length") if hasattr(response, "headers") else None
        if header:
            try:
                declared = int(header)
            except (TypeError, ValueError):
                declared = 0
            if declared > max_bytes or (expected_size is not None and declared != expected_size):
                raise UpdateError("bundle size from server does not match the signed manifest")
        with target.open("wb") as handle:
            while True:
                chunk = response.read(128 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise UpdateError("bundle download exceeded its declared size")
                handle.write(chunk)
                if progress is not None:
                    try:
                        progress(total)
                    except Exception:
                        pass
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        if expected_size is not None and total != expected_size:
            raise UpdateError(
                f"bundle download size mismatch: expected {expected_size}, got {total}"
            )
        return total
    except BaseException:
        try:
            target.unlink()
        except OSError:
            pass
        raise
    finally:
        response.close()


# --------------------------------------------------------------------------- #
# RSA PKCS#1 v1.5 SHA-256 verification (stdlib only)
# --------------------------------------------------------------------------- #


class _DerError(ValueError):
    pass


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise _DerError("truncated DER value")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise _DerError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise _DerError("invalid DER length")
        length = 0
        for _ in range(count):
            length = (length << 8) | data[offset]
            offset += 1
        if length < 0x80:
            raise _DerError("non-minimal DER length")
    end = offset + length
    if end > len(data):
        raise _DerError("truncated DER content")
    return tag, data[offset:end], end


def _der_expect(data: bytes, tag: int) -> tuple[bytes, bytes]:
    actual, value, end = _der_read_tlv(data, 0)
    if actual != tag:
        raise _DerError(f"unexpected DER tag 0x{actual:02x}")
    if end != len(data):
        raise _DerError("trailing bytes after DER value")
    return value, data[end:]


def _parse_rsa_public_key(pem_text: str) -> tuple[int, int, int]:
    if not isinstance(pem_text, str) or "BEGIN PUBLIC KEY" not in pem_text:
        raise SignatureError("public key must be a PEM SubjectPublicKeyInfo")
    lines = [
        line.strip()
        for line in pem_text.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    try:
        der = base64.b64decode("".join(lines), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise SignatureError(f"public key PEM is invalid: {exc}") from exc
    try:
        outer, _ = _der_expect(der, 0x30)
        alg_tag, alg_body, alg_end = _der_read_tlv(outer, 0)
        if alg_tag != 0x30:
            raise _DerError("missing AlgorithmIdentifier")
        oid_tag, oid_value, pos = _der_read_tlv(alg_body, 0)
        if oid_tag != 0x06 or oid_value != _RSA_ENCRYPTION_OID:
            raise _DerError("public key is not RSA")
        if pos < len(alg_body):
            null_tag, null_value, pos = _der_read_tlv(alg_body, pos)
            if null_tag != 0x05 or null_value:
                raise _DerError("malformed RSA algorithm parameters")
        if pos != len(alg_body):
            raise _DerError("trailing AlgorithmIdentifier bytes")
        bit_tag, bit_value, end = _der_read_tlv(outer, alg_end)
        if bit_tag != 0x03 or not bit_value or bit_value[0] != 0:
            raise _DerError("missing public key BIT STRING")
        if end != len(outer):
            raise _DerError("trailing bytes in SubjectPublicKeyInfo")
        rsa_der = bit_value[1:]
        rsa_seq, _ = _der_expect(rsa_der, 0x30)
        n_tag, n_bytes, pos = _der_read_tlv(rsa_seq, 0)
        if n_tag != 0x02 or not n_bytes:
            raise _DerError("missing RSA modulus")
        e_tag, e_bytes, pos = _der_read_tlv(rsa_seq, pos)
        if e_tag != 0x02 or not e_bytes or pos != len(rsa_seq):
            raise _DerError("malformed RSA exponent")
        modulus = int.from_bytes(n_bytes, "big", signed=False)
        exponent = int.from_bytes(e_bytes, "big", signed=False)
    except (_DerError, IndexError) as exc:
        raise SignatureError(f"public key DER is invalid: {exc}") from exc
    if modulus.bit_length() < 2048 or modulus % 2 == 0:
        raise SignatureError("public key modulus is too small or even")
    if exponent < 3 or exponent % 2 == 0:
        raise SignatureError("public key exponent is invalid")
    return modulus, exponent, (modulus.bit_length() + 7) // 8


@lru_cache(maxsize=16)
def _cached_public_key(pem_text: str) -> tuple[int, int, int]:
    return _parse_rsa_public_key(pem_text)


def _decode_signature(signature: bytes | str, key_size: int) -> bytes:
    if isinstance(signature, str):
        raw = signature.encode("ascii", errors="strict")
    else:
        raw = bytes(signature)
    if not raw or len(raw) > MAX_SIGNATURE_BYTES:
        raise SignatureError("manifest signature is empty or too large")
    candidates: list[bytes] = []
    if len(raw) == key_size:
        candidates.append(raw)
    stripped = raw.strip()
    if stripped:
        try:
            decoded = base64.b64decode(stripped, validate=True)
        except (ValueError, binascii.Error):
            decoded = b""
        if len(decoded) == key_size:
            candidates.append(decoded)
    if not candidates:
        raise SignatureError(
            f"manifest signature length does not match RSA key size ({key_size} bytes)"
        )
    return candidates[0]


def _rsa_pkcs1_sha256_valid(
    modulus: int, exponent: int, key_size: int, signature: bytes, digest: bytes
) -> bool:
    if len(signature) != key_size:
        return False
    value = int.from_bytes(signature, "big", signed=False)
    if value <= 0 or value >= modulus:
        return False
    encoded = pow(value, exponent, modulus).to_bytes(key_size, "big", signed=False)
    tail = _DIGEST_INFO_SHA256 + digest
    if key_size < len(tail) + 11:
        return False
    expected = b"\x00\x01" + (b"\xff" * (key_size - len(tail) - 3)) + b"\x00" + tail
    return hmac.compare_digest(encoded, expected)


def verify_manifest_signature(
    manifest_bytes: bytes,
    signature: bytes | str,
    *,
    public_keys: Mapping[str, str] | None = None,
    expected_key_id: str | None = None,
) -> str:
    """Return the key id whose embedded RSA key signed ``manifest_bytes``."""
    if not isinstance(manifest_bytes, (bytes, bytearray)) or not manifest_bytes:
        raise SignatureError("manifest bytes are empty")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise SignatureError("manifest is larger than the allowed size")
    keys = public_keys if public_keys is not None else update_trust.UPDATE_PUBLIC_KEYS
    if not keys:
        raise SignatureError("no update signing keys are embedded")
    if expected_key_id is not None:
        if expected_key_id not in keys:
            raise SignatureError(f"signing key {expected_key_id!r} is not trusted")
        keys = {expected_key_id: keys[expected_key_id]}
    digest = hashlib.sha256(bytes(manifest_bytes)).digest()
    last_error = "no embedded key verified the signature"
    for key_id, pem_text in keys.items():
        try:
            modulus, exponent, key_size = _cached_public_key(pem_text)
            raw_sig = _decode_signature(signature, key_size)
        except SignatureError as exc:
            last_error = str(exc)
            continue
        except Exception as exc:
            last_error = str(exc)
            continue
        if _rsa_pkcs1_sha256_valid(modulus, exponent, key_size, raw_sig, digest):
            return key_id
    raise SignatureError(last_error)


def _json_loads_strict(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError("manifest is not valid UTF-8") from exc

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ManifestError(f"manifest has duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ManifestError(f"manifest contains non-standard JSON constant {value!r}")

    try:
        return json.loads(
            text, object_pairs_hook=no_duplicates, parse_constant=reject_constant
        )
    except ManifestError:
        raise
    except ValueError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc


# --------------------------------------------------------------------------- #
# Manifest model and validation
# --------------------------------------------------------------------------- #


def validate_bundle_path(value: Any) -> str:
    """Validate a bundle-internal path and return it unchanged.

    Bundle paths are always forward-slash relative paths inside the allowlist
    (top-level files plus ``scripts/*.py``). Traversal, absolute paths, device
    names, alternate separators, and trailing dots/spaces are rejected.
    """
    if not isinstance(value, str) or not value:
        raise ManifestError("bundle path must be a non-empty string")
    if len(value) > 220:
        raise ManifestError("bundle path is too long")
    if "\\" in value or "\x00" in value or value != value.strip():
        raise ManifestError(f"unsafe bundle path {value!r}")
    if value.startswith("/") or value.endswith("/") or "//" in value:
        raise ManifestError(f"unsafe bundle path {value!r}")
    if re.match(r"^[A-Za-z]:", value):
        raise ManifestError(f"bundle path must be relative: {value!r}")
    parts = value.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise ManifestError(f"bundle path contains traversal: {value!r}")
        if len(part) > 120:
            raise ManifestError(f"bundle path component is too long: {value!r}")
        if part.endswith(".") or part.endswith(" "):
            raise ManifestError(f"bundle path component ends with dot/space: {value!r}")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
            raise ManifestError(f"bundle path contains control characters: {value!r}")
        if any(ch in '<>:"|?*' for ch in part):
            raise ManifestError(f"bundle path contains forbidden characters: {value!r}")
        if part.split(".", 1)[0].upper() in _RESERVED_WINDOWS_NAMES:
            raise ManifestError(f"bundle path uses a reserved Windows name: {value!r}")
    if len(parts) == 1:
        if value not in ("Switchback.exe", "VERSION", "build_info.json"):
            raise ManifestError(f"bundle contains a top-level file outside the allowlist: {value!r}")
    elif len(parts) == 2 and parts[0] == "scripts":
        if value not in ("scripts/VERSION", "scripts/build_info.json") and not _SCRIPT_PATH_RE.fullmatch(value):
            raise ManifestError(f"bundle script path is not allowed: {value!r}")
    else:
        raise ManifestError(f"bundle path is outside the allowed layout: {value!r}")
    return value


@dataclass(frozen=True)
class BundleFile:
    path: str
    size: int
    sha256: str

    @classmethod
    def from_dict(cls, data: Any) -> "BundleFile":
        if not isinstance(data, dict):
            raise ManifestError("bundle file entry must be an object")
        if set(data) != _ALLOWED_FILE_KEYS:
            raise ManifestError("bundle file entry has unexpected keys")
        path = validate_bundle_path(data.get("path"))
        size = data.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ManifestError(f"bundle file {path} has an invalid size")
        if size > MAX_BUNDLE_BYTES:
            raise ManifestError(f"bundle file {path} is too large")
        sha256 = data.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise ManifestError(f"bundle file {path} has an invalid sha256")
        return cls(path=path, size=size, sha256=sha256)

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "size": self.size, "sha256": self.sha256}


@dataclass(frozen=True)
class BundleInfo:
    url: str
    size: int
    sha256: str
    files: tuple[BundleFile, ...]

    @classmethod
    def from_dict(cls, data: Any) -> "BundleInfo":
        if not isinstance(data, dict):
            raise ManifestError("bundle must be a JSON object")
        if set(data) != _ALLOWED_BUNDLE_KEYS:
            raise ManifestError("bundle has unexpected or missing keys")
        try:
            url = validate_https_url(data.get("url"))
        except UpdateError as exc:
            raise ManifestError(f"bundle url is invalid: {exc}") from exc
        size = data.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ManifestError("bundle size must be a positive integer")
        if size > MAX_BUNDLE_BYTES:
            raise ManifestError("bundle size exceeds the allowed maximum")
        sha256 = data.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise ManifestError("bundle sha256 is invalid")
        files_raw = data.get("files")
        if not isinstance(files_raw, list) or not files_raw:
            raise ManifestError("bundle files must be a non-empty list")
        if len(files_raw) > MAX_BUNDLE_FILES:
            raise ManifestError("bundle contains too many files")
        files: list[BundleFile] = []
        seen: dict[str, str] = {}
        total = 0
        for item in files_raw:
            entry = BundleFile.from_dict(item)
            folded = entry.path.casefold()
            if folded in seen:
                raise ManifestError(
                    f"bundle has duplicate paths (case-insensitive): {seen[folded]!r} and {entry.path!r}"
                )
            seen[folded] = entry.path
            files.append(entry)
            total += entry.size
        if total > MAX_EXTRACTED_BYTES:
            raise ManifestError("bundle extracted size exceeds the allowed maximum")
        paths = {entry.path for entry in files}
        missing = [path for path in REQUIRED_BUNDLE_PATHS if path not in paths]
        if missing:
            raise ManifestError("bundle is missing required files: " + ", ".join(missing))
        return cls(url=url, size=size, sha256=sha256, files=tuple(files))

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "size": self.size,
            "sha256": self.sha256,
            "files": [entry.to_dict() for entry in self.files],
        }


@dataclass(frozen=True)
class Manifest:
    schema: int
    version: versioning.SemVer
    version_text: str
    channel: str
    state_schema: int
    min_app: versioning.SemVer | None
    published_at: str | None
    key_id: str
    bundle: BundleInfo
    notes: str = ""
    requires_admin: bool = False

    @classmethod
    def from_dict(cls, data: Any, *, verified_key_id: str | None = None) -> "Manifest":
        if not isinstance(data, dict):
            raise ManifestError("manifest must be a JSON object")
        unknown = set(data) - _ALLOWED_MANIFEST_KEYS
        if unknown:
            raise ManifestError("manifest has unexpected keys: " + ", ".join(sorted(unknown)))
        missing = [key for key in _REQUIRED_MANIFEST_KEYS if key not in data]
        if missing:
            raise ManifestError("manifest is missing keys: " + ", ".join(missing))
        schema = data.get("schema")
        if isinstance(schema, bool) or schema != MANIFEST_SCHEMA:
            raise ManifestError(f"unsupported manifest schema {schema!r}")
        version_text = data.get("version")
        if not isinstance(version_text, str) or not version_text:
            raise ManifestError("manifest version must be a non-empty string")
        try:
            version = versioning.parse_version(version_text)
        except versioning.InvalidVersion as exc:
            raise ManifestError(f"manifest version is invalid: {exc}") from exc
        if str(version) != version_text:
            raise ManifestError("manifest version must use canonical SemVer formatting")
        channel_raw = data.get("channel")
        if not isinstance(channel_raw, str):
            raise ManifestError("manifest channel must be a string")
        try:
            channel = versioning.normalize_channel(channel_raw)
        except versioning.InvalidChannel as exc:
            raise ManifestError(f"manifest channel is invalid: {exc}") from exc
        if channel_raw != channel:
            raise ManifestError("manifest channel must be lowercase 'stable' or 'beta'")
        state_schema = data.get("state_schema")
        if isinstance(state_schema, bool) or not isinstance(state_schema, int) or state_schema < 1:
            raise ManifestError("manifest state_schema must be a positive integer")
        min_app_raw = data.get("min_app")
        min_app: versioning.SemVer | None = None
        if min_app_raw is not None:
            if not isinstance(min_app_raw, str):
                raise ManifestError("manifest min_app must be a string or null")
            try:
                min_app = versioning.parse_version(min_app_raw)
            except versioning.InvalidVersion as exc:
                raise ManifestError(f"manifest min_app is invalid: {exc}") from exc
        key_id = data.get("key_id")
        if not isinstance(key_id, str) or not key_id or len(key_id) > 64:
            raise ManifestError("manifest key_id is invalid")
        if verified_key_id is not None and key_id != verified_key_id:
            raise SignatureError(
                f"manifest key_id {key_id!r} does not match verified key {verified_key_id!r}"
            )
        published_at = data.get("published_at")
        if published_at is not None:
            if not isinstance(published_at, str) or not (1 <= len(published_at) <= 64):
                raise ManifestError("manifest published_at must be an ISO timestamp string")
            normalized = published_at[:-1] + "+00:00" if published_at.endswith("Z") else published_at
            try:
                datetime.fromisoformat(normalized)
            except ValueError as exc:
                raise ManifestError(f"manifest published_at is invalid: {exc}") from exc
        notes = data.get("notes", "")
        if not isinstance(notes, str) or len(notes) > MAX_NOTES_LENGTH:
            raise ManifestError("manifest notes must be a bounded string")
        requires_admin = data.get("requires_admin", False)
        if not isinstance(requires_admin, bool):
            raise ManifestError("manifest requires_admin must be a boolean")
        bundle = BundleInfo.from_dict(data.get("bundle"))
        return cls(
            schema=schema,
            version=version,
            version_text=version_text,
            channel=channel,
            state_schema=state_schema,
            min_app=min_app,
            published_at=published_at,
            key_id=key_id,
            bundle=bundle,
            notes=notes,
            requires_admin=requires_admin,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": self.schema,
            "version": self.version_text,
            "channel": self.channel,
            "state_schema": self.state_schema,
            "min_app": str(self.min_app) if self.min_app is not None else None,
            "published_at": self.published_at,
            "key_id": self.key_id,
            "bundle": self.bundle.to_dict(),
            "notes": self.notes,
            "requires_admin": self.requires_admin,
        }
        return payload


def verify_and_parse_manifest(
    manifest_bytes: bytes,
    signature: bytes | str,
    *,
    public_keys: Mapping[str, str] | None = None,
    expected_key_id: str | None = None,
) -> tuple[Manifest, str]:
    """Verify the detached RSA signature *before* parsing manifest JSON."""
    key_id = verify_manifest_signature(
        manifest_bytes,
        signature,
        public_keys=public_keys,
        expected_key_id=expected_key_id,
    )
    data = _json_loads_strict(bytes(manifest_bytes))
    manifest = Manifest.from_dict(data, verified_key_id=key_id)
    return manifest, key_id


def evaluate_manifest_compatibility(
    manifest: Manifest,
    channel: str,
    installed_version: str | versioning.SemVer | None = None,
) -> tuple[bool, str]:
    """Check channel, version shape, schema, min_app, and upgrade direction."""
    try:
        requested = versioning.normalize_channel(channel)
    except versioning.InvalidChannel:
        return False, "unknown release channel"
    expected_shape = versioning.version_channel(manifest.version)
    if manifest.channel != expected_shape:
        return False, (
            f"manifest channel {manifest.channel!r} does not match the version "
            f"shape ({expected_shape})"
        )
    current = installed_version if installed_version is not None else versioning.APP_VERSION
    return versioning.validate_update_compatibility(
        current,
        manifest.version,
        channel=requested,
        state_schema=manifest.state_schema,
        min_app=manifest.min_app,
    )


@dataclass(frozen=True)
class UpdateCheck:
    available: bool
    reason: str
    current_version: str
    channel: str
    checked_at: int
    manifest: Manifest | None = None
    manifest_raw: bytes = b""
    manifest_signature: bytes = b""
    key_id: str = ""

    def available_info(self) -> dict[str, Any] | None:
        manifest = self.manifest
        if manifest is None or not self.available:
            return None
        return {
            "version": manifest.version_text,
            "channel": manifest.channel,
            "notes": manifest.notes,
            "bundle_size": manifest.bundle.size,
            "requires_admin": manifest.requires_admin,
            "min_app": str(manifest.min_app) if manifest.min_app is not None else None,
            "state_schema": manifest.state_schema,
            "published_at": manifest.published_at,
        }


def _manifest_base_url(base_url: str | None = None) -> str:
    value = base_url
    if value is None:
        value = os.environ.get(MANIFEST_BASE_URL_ENV) or DEFAULT_MANIFEST_BASE_URL
    return str(value).rstrip("/")


def manifest_urls(channel: str, base_url: str | None = None) -> tuple[str, str]:
    normalized = versioning.normalize_channel(channel)
    base = _manifest_base_url(base_url)
    manifest_url = f"{base}/{normalized}.json"
    signature_url = manifest_url + ".sig"
    validate_https_url(manifest_url)
    validate_https_url(signature_url)
    return manifest_url, signature_url


def _append_history(
    state: dict[str, Any], old_status: str, new_status: str, message: str = ""
) -> None:
    if old_status == new_status:
        return
    history = state.get("history")
    if not isinstance(history, list):
        history = []
    entry = {
        "at": _now(),
        "from": old_status,
        "to": new_status,
        "target_version": str(
            state.get("target_version") or state.get("available_version") or ""
        ),
    }
    if message:
        entry["message"] = message[:500]
    history.append(entry)
    state["history"] = history[-STATE_HISTORY_LIMIT:]


def _record_check_success(paths: UpdatePaths, check: UpdateCheck) -> None:
    with file_lock(paths.state_lock_file, timeout=15.0):
        state = _load_state_unlocked(paths)
        old_status = str(state.get("status") or "idle")
        state["last_checked_at"] = check.checked_at
        state["last_check_error"] = ""
        state["channel"] = check.channel
        state["current_version"] = check.current_version
        state["updated_at"] = _now()
        info = check.available_info()
        if check.available and info is not None:
            target = info["version"]
            state["available_version"] = target
            state["available"] = info
            if old_status == STAGED_STATUS and state.get("target_version") == target:
                state["message"] = f"Update {target} is staged and ready to install."
            elif old_status in ACTIVE_STATUSES:
                pass
            else:
                if old_status == STAGED_STATUS:
                    state["target_version"] = ""
                    state["staged_dir"] = ""
                    state["manifest"] = None
                    state["manifest_raw"] = ""
                    state["manifest_sig"] = ""
                    state["apply_token"] = ""
                    state["health_token"] = ""
                    state["downloaded_bytes"] = 0
                state["status"] = "idle"
                state["message"] = f"Update {target} is available."
                state["last_error"] = ""
                _append_history(state, old_status, "idle", state["message"])
            log_update(paths, f"check: update {target} available for {check.channel}")
        else:
            state["available_version"] = ""
            state["available"] = None
            if old_status in ("idle", STAGED_STATUS):
                if old_status == STAGED_STATUS:
                    state["target_version"] = ""
                    state["staged_dir"] = ""
                    state["manifest"] = None
                    state["manifest_raw"] = ""
                    state["manifest_sig"] = ""
                    state["apply_token"] = ""
                    state["health_token"] = ""
                    state["downloaded_bytes"] = 0
                state["status"] = "idle"
                state["message"] = check.reason
                if old_status == STAGED_STATUS:
                    _append_history(state, old_status, "idle", check.reason)
            # Keep committed/rolled_back/failed visible until the next action.
            log_update(paths, f"check: no update ({check.reason})")
        _write_state_unlocked(paths, state)


def _record_check_failure(paths: UpdatePaths, channel: str, error: str) -> None:
    with file_lock(paths.state_lock_file, timeout=15.0):
        state = _load_state_unlocked(paths)
        old_status = str(state.get("status") or "idle")
        state["last_checked_at"] = _now()
        state["last_check_error"] = error
        state["channel"] = channel
        state["updated_at"] = _now()
        if old_status not in ACTIVE_STATUSES and old_status != STAGED_STATUS:
            state["message"] = f"Update check failed: {error}"
        _write_state_unlocked(paths, state)
    log_update(paths, f"check failed ({channel}): {error}")


def check_for_update(
    *,
    channel: str | None = None,
    base_url: str | None = None,
    installed_version: str | None = None,
    paths: UpdatePaths | None = None,
    public_keys: Mapping[str, str] | None = None,
    expected_key_id: str | None = None,
    fetch: Callable[[str, int], bytes] | None = None,
    persist: bool = True,
) -> UpdateCheck:
    """Fetch, verify, and evaluate the latest manifest for a channel."""
    paths = paths or default_paths()
    settings = read_settings(paths)
    try:
        requested = versioning.normalize_channel(channel or settings["channel"])
    except versioning.InvalidChannel as exc:
        raise UpdateError(str(exc)) from exc
    current = installed_version or versioning.APP_VERSION
    now = _now()
    try:
        manifest_url, signature_url = manifest_urls(requested, base_url)
        fetch_fn = fetch or fetch_bytes
        raw = fetch_fn(manifest_url, MAX_MANIFEST_BYTES)
        signature = fetch_fn(signature_url, MAX_SIGNATURE_BYTES)
        if not isinstance(raw, (bytes, bytearray)) or not isinstance(
            signature, (bytes, bytearray)
        ):
            raise UpdateError("update fetch returned non-bytes data")
        raw = bytes(raw)
        signature = bytes(signature)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise UpdateError("manifest is larger than the allowed size")
        if len(signature) > MAX_SIGNATURE_BYTES:
            raise UpdateError("manifest signature is larger than the allowed size")
        manifest, key_id = verify_and_parse_manifest(
            raw,
            signature,
            public_keys=public_keys,
            expected_key_id=expected_key_id,
        )
        compatible, reason = evaluate_manifest_compatibility(
            manifest, requested, current
        )
        if compatible:
            reason = f"Update {manifest.version_text} is available."
        check = UpdateCheck(
            available=compatible,
            reason=reason,
            current_version=current,
            channel=requested,
            checked_at=now,
            manifest=manifest,
            manifest_raw=raw,
            manifest_signature=signature,
            key_id=key_id,
        )
        if persist:
            _record_check_success(paths, check)
        return check
    except Exception as exc:
        if persist:
            _record_check_failure(paths, requested, str(exc))
        if isinstance(exc, UpdateError):
            raise
        raise UpdateError(str(exc)) from exc


# --------------------------------------------------------------------------- #
# Bundle verification and staging
# --------------------------------------------------------------------------- #


def _read_small_text(path: Path, limit: int = 4096) -> str:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise BundleError(f"cannot read {path.name}: {exc}") from exc
    if len(data) > limit:
        raise BundleError(f"{path.name} is unexpectedly large")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BundleError(f"{path.name} is not valid UTF-8") from exc


def _validate_identity(root: Path, manifest: Manifest) -> None:
    version_text = _read_small_text(root / versioning.VERSION_FILE).strip()
    if version_text != manifest.version_text:
        raise BundleError(
            f"bundle VERSION {version_text!r} does not match manifest {manifest.version_text!r}"
        )
    build_path = root / versioning.BUILD_INFO_FILE
    try:
        build_data = json.loads(_read_small_text(build_path))
        build = versioning.BuildInfo.from_dict(build_data)
    except BundleError:
        raise
    except Exception as exc:
        raise BundleError(f"bundle build_info.json is invalid: {exc}") from exc
    if str(build.version) != manifest.version_text:
        raise BundleError("bundle build_info.json version does not match the manifest")
    if build.channel != manifest.channel:
        raise BundleError("bundle build_info.json channel does not match the manifest")
    if build.state_schema != manifest.state_schema:
        raise BundleError("bundle build_info.json state_schema does not match the manifest")
    if build.build_kind != "release":
        raise BundleError("bundle build_info.json is not a release build")

    for name in (versioning.VERSION_FILE, versioning.BUILD_INFO_FILE):
        root_file = root / name
        script_file = root / "scripts" / name
        if not script_file.is_file():
            raise BundleError(f"bundle is missing scripts/{name}")
        try:
            same = root_file.read_bytes() == script_file.read_bytes()
        except OSError as exc:
            raise BundleError(f"cannot compare bundle {name}: {exc}") from exc
        if not same:
            raise BundleError(f"scripts/{name} does not match the top-level {name}")


def _extract_bundle(zip_path: Path, manifest: Manifest, dest_dir: Path) -> Path:
    expected = {entry.path: entry for entry in manifest.bundle.files}
    dest_dir.mkdir(parents=True, exist_ok=False)
    root = dest_dir.resolve()
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_BUNDLE_FILES:
                raise BundleError("bundle zip contains too many entries")
            seen: dict[str, str] = {}
            by_path: dict[str, zipfile.ZipInfo] = {}
            for info in infos:
                name = info.filename
                try:
                    validate_bundle_path(name)
                except ManifestError as exc:
                    raise BundleError(f"unsafe zip entry: {exc}") from exc
                folded = name.casefold()
                if folded in seen:
                    raise BundleError(f"zip contains duplicate entry {name!r}")
                seen[folded] = name
                if name not in expected:
                    raise BundleError(f"zip contains an unexpected entry {name!r}")
                if info.flag_bits & 0x1:
                    raise BundleError(f"zip entry {name!r} is encrypted")
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise BundleError(f"zip entry {name!r} uses unsupported compression")
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise BundleError(f"zip entry {name!r} is a symlink")
                if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                    raise BundleError(f"zip entry {name!r} is not a regular file")
                entry = expected[name]
                if info.file_size != entry.size:
                    raise BundleError(
                        f"zip entry {name!r} size {info.file_size} != manifest size {entry.size}"
                    )
                if entry.size > MAX_BUNDLE_BYTES:
                    raise BundleError(f"zip entry {name!r} is too large")
                by_path[name] = info
            missing = [path for path in expected if path not in by_path]
            if missing:
                raise BundleError("bundle zip is missing entries: " + ", ".join(missing))

            total = 0
            for entry in manifest.bundle.files:
                info = by_path[entry.path]
                target = root.joinpath(*entry.path.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                resolved = target.resolve()
                try:
                    resolved.relative_to(root)
                except ValueError as exc:
                    raise BundleError(f"bundle entry escapes staging directory: {entry.path!r}") from exc
                digest = hashlib.sha256()
                written = 0
                try:
                    with zf.open(info, "r") as src, target.open("xb") as dst:
                        while True:
                            chunk = src.read(64 * 1024)
                            if not chunk:
                                break
                            written += len(chunk)
                            total += len(chunk)
                            if written > entry.size or total > MAX_EXTRACTED_BYTES:
                                raise BundleError(f"zip entry {entry.path!r} exceeds its declared size")
                            digest.update(chunk)
                            dst.write(chunk)
                        dst.flush()
                        try:
                            os.fsync(dst.fileno())
                        except OSError:
                            pass
                except BundleError:
                    raise
                except (OSError, zipfile.BadZipFile, RuntimeError, EOFError) as exc:
                    raise BundleError(f"failed extracting {entry.path!r}: {exc}") from exc
                if written != entry.size:
                    raise BundleError(
                        f"zip entry {entry.path!r} extracted {written} bytes, expected {entry.size}"
                    )
                if digest.hexdigest() != entry.sha256:
                    raise BundleError(f"zip entry {entry.path!r} SHA-256 mismatch")
        _validate_identity(root, manifest)
        return root
    except BaseException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise


def verify_staged_update(manifest: Manifest, staged_dir: Path | str) -> Path:
    """Re-verify every staged file against the signed manifest before apply."""
    root = Path(staged_dir)
    if not root.is_dir():
        raise BundleError(f"staged update directory is missing: {root}")
    expected = {entry.path: entry for entry in manifest.bundle.files}
    found: dict[str, Path] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in list(dirnames):
            candidate = current_path / name
            if candidate.is_symlink():
                raise BundleError(f"staged update contains a symlink: {candidate}")
        for name in filenames:
            candidate = current_path / name
            if candidate.is_symlink():
                raise BundleError(f"staged update contains a symlink: {candidate}")
            rel = candidate.relative_to(root).as_posix()
            try:
                validate_bundle_path(rel)
            except ManifestError as exc:
                raise BundleError(f"staged update has an unexpected file: {exc}") from exc
            if rel in found:
                raise BundleError(f"staged update has duplicate file {rel!r}")
            found[rel] = candidate
    if set(found) != set(expected):
        missing = sorted(set(expected) - set(found))
        extra = sorted(set(found) - set(expected))
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing[:5]))
        if extra:
            detail.append("extra " + ", ".join(extra[:5]))
        raise BundleError("staged update file set mismatch: " + "; ".join(detail))
    for path, entry in expected.items():
        target = found[path]
        try:
            size = target.stat().st_size
        except OSError as exc:
            raise BundleError(f"cannot stat staged {path}: {exc}") from exc
        if size != entry.size:
            raise BundleError(f"staged {path} size {size} != expected {entry.size}")
        try:
            digest = versioning.file_sha256(target)
        except OSError as exc:
            raise BundleError(f"cannot hash staged {path}: {exc}") from exc
        if digest != entry.sha256:
            raise BundleError(f"staged {path} SHA-256 mismatch")
    _validate_identity(root, manifest)
    return root


def stage_update(
    check: UpdateCheck,
    *,
    paths: UpdatePaths | None = None,
    installed_version: str | None = None,
    channel: str | None = None,
    public_keys: Mapping[str, str] | None = None,
    download: Callable[..., int] | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Download and verify a release bundle, leaving it staged for apply."""
    if not isinstance(check, UpdateCheck) or not check.available or check.manifest is None:
        reason = getattr(check, "reason", "no update available")
        raise UpdateError(f"cannot stage update: {reason}")
    paths = paths or default_paths()
    settings = read_settings(paths)
    requested = versioning.normalize_channel(channel or check.channel or settings["channel"])
    current = installed_version or versioning.APP_VERSION
    try:
        manifest, key_id = verify_and_parse_manifest(
            check.manifest_raw,
            check.manifest_signature,
            public_keys=public_keys,
        )
    except UpdateError:
        raise
    except Exception as exc:
        raise ManifestError(f"staged manifest failed re-verification: {exc}") from exc
    if manifest.version != check.manifest.version or key_id != check.key_id:
        raise ManifestError("update check does not match its signed manifest")
    ok, reason = evaluate_manifest_compatibility(manifest, requested, current)
    if not ok:
        raise ManifestError(f"update is not compatible: {reason}")

    paths.staging_root.mkdir(parents=True, exist_ok=True)
    paths.downloads_dir.mkdir(parents=True, exist_ok=True)
    existing = read_update_state(paths)
    if str(existing.get("status") or "") in ACTIVE_STATUSES:
        raise UpdateError("another update is already being applied")

    manifest_raw_b64 = base64.b64encode(check.manifest_raw).decode("ascii")
    manifest_sig_b64 = base64.b64encode(check.manifest_signature).decode("ascii")
    available_info = check.available_info()
    transition_state(
        paths,
        status="downloading",
        message=f"Downloading update {manifest.version_text}...",
        target_version=manifest.version_text,
        available_version=manifest.version_text,
        available=available_info,
        current_version=current,
        channel=requested,
        manifest=manifest.to_dict(),
        manifest_raw=manifest_raw_b64,
        manifest_sig=manifest_sig_b64,
        bundle_sha256=manifest.bundle.sha256,
        bundle_size=manifest.bundle.size,
        downloaded_bytes=0,
        staged_dir="",
        last_error="",
        apply_token="",
        health_token="",
        helper_pid=0,
    )
    tmp_zip = paths.downloads_dir / (
        f"{_safe_version_name(manifest.version_text)}-{secrets.token_hex(5)}.part"
    )
    tmp_extract = paths.staging_root / (
        f".extract-{_safe_version_name(manifest.version_text)}-{secrets.token_hex(5)}"
    )
    final_dir = paths.staging_root / _safe_version_name(manifest.version_text)
    last_progress = [0.0]

    def on_bytes(count: int) -> None:
        now = time.monotonic()
        if now - last_progress[0] < 0.4 and count != manifest.bundle.size:
            return
        last_progress[0] = now
        try:
            transition_state(
                paths,
                downloaded_bytes=int(count),
                log=False,
            )
        except Exception:
            pass
        if progress is not None:
            try:
                progress(int(count), manifest.bundle.size)
            except Exception:
                pass

    try:
        download_fn = download or download_file
        download_fn(
            manifest.bundle.url,
            tmp_zip,
            MAX_BUNDLE_BYTES,
            expected_size=manifest.bundle.size,
            progress=on_bytes,
        )
        if not tmp_zip.is_file():
            raise BundleError("download did not produce a bundle file")
        size = tmp_zip.stat().st_size
        if size != manifest.bundle.size:
            raise BundleError(
                f"bundle size mismatch: expected {manifest.bundle.size}, got {size}"
            )
        digest = versioning.file_sha256(tmp_zip)
        if digest != manifest.bundle.sha256:
            raise BundleError("bundle SHA-256 does not match the signed manifest")
        log_update(
            paths,
            f"downloaded {manifest.version_text} ({size} bytes, sha256 {digest[:12]}...)",
        )
        extracted = _extract_bundle(tmp_zip, manifest, tmp_extract)
        try:
            tmp_zip.unlink()
        except OSError:
            pass
        if final_dir.exists():
            shutil.rmtree(final_dir, ignore_errors=True)
        if final_dir.exists():
            raise BundleError(f"could not replace existing staging directory {final_dir}")
        os.replace(extracted, final_dir)
        state = transition_state(
            paths,
            status=STAGED_STATUS,
            message=f"Update {manifest.version_text} downloaded and verified.",
            staged_dir=str(final_dir),
            target_version=manifest.version_text,
            downloaded_bytes=manifest.bundle.size,
            bundle_size=manifest.bundle.size,
            last_error="",
            manifest=manifest.to_dict(),
            manifest_raw=manifest_raw_b64,
            manifest_sig=manifest_sig_b64,
        )
        log_update(
            paths,
            f"staged {manifest.version_text} at {final_dir} (key {key_id})",
        )
        return state
    except BaseException as exc:
        try:
            tmp_zip.unlink()
        except OSError:
            pass
        shutil.rmtree(tmp_extract, ignore_errors=True)
        error_text = str(exc) or exc.__class__.__name__
        try:
            transition_state(
                paths,
                status=FAILED_STATUS,
                message=f"Update failed: {error_text}",
                target_version=manifest.version_text,
                staged_dir="",
                manifest=None,
                manifest_raw="",
                manifest_sig="",
                downloaded_bytes=0,
                last_error=error_text,
            )
        except Exception:
            pass
        log_update(paths, f"staging {manifest.version_text} failed: {error_text}")
        if isinstance(exc, UpdateError):
            raise
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        raise BundleError(f"staging failed: {error_text}") from exc


# --------------------------------------------------------------------------- #
# Transactional apply, rollback, worker pausing, and health check
# --------------------------------------------------------------------------- #

_WORKER_SCRIPT_ROLES = {
    "warp_keeper.py": "keeper",
    "zen_guard.py": "guard",
    "ouc_watchdog.py": "watchdog",
}
_TASK_ROLES = {
    TASK_KEEPER: "keeper",
    TASK_GUARD: "guard",
    TASK_WATCHDOG: "watchdog",
}


def _retry_fs(func: Callable[[], Any], attempts: int = 20, delay: float = 0.25) -> Any:
    last_error: BaseException | None = None
    for attempt in range(attempts):
        try:
            return func()
        except OSError as exc:
            last_error = exc
            if attempt + 1 >= attempts:
                break
            time.sleep(delay)
    assert last_error is not None
    raise last_error


def _atomic_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent)
    )
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        shutil.copy2(src, tmp)
        _retry_fs(lambda: os.replace(tmp, dst))
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _copy_tree_replace(src_dir: Path, dst_dir: Path) -> None:
    token = secrets.token_hex(5)
    tmp_new = dst_dir.parent / f".{dst_dir.name}.new-{token}"
    old_dir = dst_dir.parent / f".{dst_dir.name}.old-{token}"
    shutil.copytree(src_dir, tmp_new)
    moved_old = False
    try:
        if dst_dir.exists() or dst_dir.is_symlink():
            _retry_fs(lambda: os.replace(dst_dir, old_dir))
            moved_old = True
        _retry_fs(lambda: os.replace(tmp_new, dst_dir))
    except BaseException:
        if moved_old and not dst_dir.exists():
            try:
                _retry_fs(lambda: os.replace(old_dir, dst_dir))
            except OSError:
                pass
        shutil.rmtree(tmp_new, ignore_errors=True)
        raise
    if moved_old:
        shutil.rmtree(old_dir, ignore_errors=True)


def _remove_tree(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            path.unlink()
        except OSError:
            pass


def _create_backup(
    paths: UpdatePaths, manifest: Manifest, previous_version: str, token: str
) -> tuple[Path, dict[str, Any]]:
    backup_id = (
        f"{_safe_version_name(previous_version)}-to-"
        f"{_safe_version_name(manifest.version_text)}-{_now()}-{token[:6]}"
    )
    backup_dir = paths.backup_root / backup_id
    backup_dir.mkdir(parents=True, exist_ok=False)
    meta: dict[str, Any] = {
        "id": backup_id,
        "previous_version": previous_version,
        "target_version": manifest.version_text,
        "created_at": _now(),
        "files": {},
        "scripts_dir": False,
    }
    try:
        files = {
            "Switchback.exe": paths.canonical_exe,
            "VERSION": paths.version_file,
            "build_info.json": paths.build_info_file,
            "installed.json": paths.installed_info_file,
        }
        for name, source in files.items():
            existed = source.is_file()
            meta["files"][name] = existed
            if existed:
                shutil.copy2(source, backup_dir / name)
        if paths.scripts_dir.is_dir():
            shutil.copytree(paths.scripts_dir, backup_dir / "scripts")
            meta["scripts_dir"] = True
        atomic_write_text(
            backup_dir / "backup.json",
            json.dumps(meta, indent=2) + "\n",
            encoding="utf-8",
        )
        return backup_dir, meta
    except BaseException:
        shutil.rmtree(backup_dir, ignore_errors=True)
        raise


def _restore_backup(paths: UpdatePaths, backup_dir: Path, meta: Mapping[str, Any]) -> None:
    if meta.get("scripts_dir"):
        backup_scripts = backup_dir / "scripts"
        if not backup_scripts.is_dir():
            raise ApplyError("update backup is missing the previous scripts directory")
        _copy_tree_replace(backup_scripts, paths.scripts_dir)
    elif paths.scripts_dir.exists():
        token = secrets.token_hex(4)
        old_dir = paths.dest_dir / f".scripts.failed-{token}"
        _retry_fs(lambda: os.replace(paths.scripts_dir, old_dir))
        shutil.rmtree(old_dir, ignore_errors=True)

    files = meta.get("files")
    if not isinstance(files, Mapping):
        raise ApplyError("update backup metadata is missing file records")
    file_targets = {
        "Switchback.exe": paths.canonical_exe,
        "VERSION": paths.version_file,
        "build_info.json": paths.build_info_file,
        "installed.json": paths.installed_info_file,
    }
    for name, target in file_targets.items():
        existed = bool(files.get(name))
        backup_file = backup_dir / name
        if existed:
            if not backup_file.is_file():
                raise ApplyError(f"update backup is missing {name}")
            _atomic_copy(backup_file, target)
        else:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass


def _swap_bundle(paths: UpdatePaths, manifest: Manifest, staged_dir: Path) -> None:
    staged_exe = staged_dir / "Switchback.exe"
    staged_scripts = staged_dir / "scripts"
    if not staged_exe.is_file() or not staged_scripts.is_dir():
        raise ApplyError("staged update bundle is incomplete")
    exe_entry = next(
        (f for f in manifest.bundle.files if f.path == "Switchback.exe"), None
    )
    if exe_entry is None:
        raise ApplyError("signed manifest has no Switchback.exe entry")
    try:
        _atomic_copy(staged_exe, paths.canonical_exe)
    except OSError as exc:
        raise ApplyError(f"could not replace Switchback.exe: {exc}") from exc
    try:
        actual_exe_hash = versioning.file_sha256(paths.canonical_exe)
    except OSError as exc:
        raise ApplyError(f"could not hash installed executable: {exc}") from exc
    if actual_exe_hash != exe_entry.sha256:
        raise ApplyError("installed executable hash does not match the signed manifest")
    try:
        _copy_tree_replace(staged_scripts, paths.scripts_dir)
    except OSError as exc:
        raise ApplyError(f"could not replace scripts directory: {exc}") from exc
    try:
        _atomic_copy(staged_dir / versioning.VERSION_FILE, paths.version_file)
        _atomic_copy(staged_dir / versioning.BUILD_INFO_FILE, paths.build_info_file)
    except OSError as exc:
        raise ApplyError(f"could not update version metadata: {exc}") from exc
    info = versioning.InstalledInfo(
        version=manifest.version,
        channel=manifest.channel,
        state_schema=manifest.state_schema,
        installed_at=_now(),
        executable=str(paths.canonical_exe),
        executable_sha256=actual_exe_hash,
        source="updater",
    )
    try:
        versioning.write_installed_info(info, paths.installed_info_file)
    except (OSError, versioning.VersionError) as exc:
        raise ApplyError(f"could not write installed.json: {exc}") from exc


def _worker_role_from_cmdline(cmdline: Iterable[str], scripts_dir: Path) -> str | None:
    args = [str(arg).strip().strip('"').strip("'") for arg in cmdline]
    if not args:
        return None
    for index, token in enumerate(args):
        low = token.lower()
        if low == "--worker" and index + 1 < len(args):
            role = args[index + 1].lower()
            if role in ("keeper", "guard", "watchdog"):
                return role
        if low.startswith("--worker="):
            role = low.split("=", 1)[1]
            if role in ("keeper", "guard", "watchdog"):
                return role
    for raw in args[1:]:
        if not raw:
            continue
        try:
            normalized = os.path.normcase(os.path.abspath(raw))
        except (OSError, ValueError):
            continue
        for script_name, role in _WORKER_SCRIPT_ROLES.items():
            try:
                target = os.path.normcase(os.path.abspath(str(scripts_dir / script_name)))
            except (OSError, ValueError):
                continue
            if normalized == target:
                return role
        # Handle a relocated scripts directory whose absolute path differs but
        # still has the .../opencode-unlimited/scripts/<worker>.py shape.
        norm = raw.replace("/", "\\").lower()
        for script_name, role in _WORKER_SCRIPT_ROLES.items():
            if (
                norm.endswith("\\scripts\\" + script_name)
                and "opencode-unlimited" in norm
            ):
                return role
    return None


def _terminate_worker_processes(paths: UpdatePaths) -> dict[str, int]:
    counts = {"keeper": 0, "guard": 0, "watchdog": 0}
    try:
        import psutil
    except Exception:
        return counts
    me = os.getpid()
    targets: list[tuple[Any, str]] = []
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            if proc.info.get("pid") == me:
                continue
            cmdline = proc.info.get("cmdline") or []
            role = _worker_role_from_cmdline(cmdline, paths.scripts_dir)
            if role is None:
                continue
            targets.append((proc, role))
        except Exception:
            continue
    for proc, role in targets:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=2.5)
            except Exception:
                proc.kill()
                proc.wait(timeout=2.5)
            counts[role] += 1
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
                counts[role] += 1
            except Exception:
                pass
    return counts


def _snapshot_and_pause_workers(paths: UpdatePaths) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "flag_existed": paths.workers_off_file.is_file(),
        "flag_content": "",
        "flag_created": False,
        "tasks": {},
        "running_roles": [],
    }
    if snapshot["flag_existed"]:
        try:
            snapshot["flag_content"] = paths.workers_off_file.read_text(encoding="utf-8")
        except OSError:
            snapshot["flag_content"] = ""
    else:
        try:
            atomic_write_text(
                paths.workers_off_file, str(_now()), encoding="ascii"
            )
            snapshot["flag_created"] = True
        except Exception as exc:
            log_update(paths, f"warning: could not write workers_off.flag: {exc}")
    tasks = (TASK_KEEPER, TASK_GUARD, TASK_WATCHDOG)
    for task_name in tasks:
        try:
            exists = bool(task_exists(task_name))
            enabled = bool(task_enabled(task_name)) if exists else False
        except Exception:
            exists, enabled = False, False
        snapshot["tasks"][task_name] = {"exists": exists, "enabled": enabled}
        if exists and enabled:
            try:
                res = run_hidden(
                    ["schtasks", "/Change", "/TN", task_name, "/DISABLE"], timeout=8.0
                )
                if res.returncode != 0:
                    log_update(
                        paths,
                        f"warning: could not disable task {task_name} during update",
                    )
            except Exception as exc:
                log_update(
                    paths, f"warning: could not disable task {task_name}: {exc}"
                )
    try:
        counts = _terminate_worker_processes(paths)
    except Exception as exc:
        log_update(paths, f"warning: could not stop background workers: {exc}")
        counts = {}
    snapshot["running_roles"] = sorted(role for role, count in counts.items() if count > 0)
    return snapshot


def _start_worker_direct(paths: UpdatePaths, role: str) -> bool:
    exe = paths.canonical_exe
    if not exe.is_file():
        return False
    try:
        kwargs: dict[str, Any] = {
            "cwd": str(paths.dest_dir),
            "close_fds": True,
            "env": clean_child_env(reset_pyinstaller=True),
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = CREATE_NO_WINDOW | DETACHED_PROCESS
        subprocess.Popen([str(exe), "--worker", role], **kwargs)
        return True
    except Exception as exc:
        log_update(paths, f"warning: could not start {role} worker: {exc}")
        return False


def _restore_workers(paths: UpdatePaths, snapshot: Mapping[str, Any] | None) -> None:
    if not snapshot:
        return
    try:
        tasks = snapshot.get("tasks") or {}
        for task_name, record in tasks.items():
            if not isinstance(record, Mapping):
                continue
            if record.get("exists") and record.get("enabled"):
                try:
                    res = run_hidden(
                        ["schtasks", "/Change", "/TN", task_name, "/ENABLE"], timeout=8.0
                    )
                    if res.returncode != 0:
                        log_update(paths, f"warning: could not re-enable task {task_name}")
                except Exception as exc:
                    log_update(paths, f"warning: could not re-enable task {task_name}: {exc}")
        flag_created = bool(snapshot.get("flag_created"))
        flag_existed = bool(snapshot.get("flag_existed"))
        if flag_created:
            try:
                paths.workers_off_file.unlink(missing_ok=True)
            except OSError as exc:
                log_update(paths, f"warning: could not clear temporary workers_off.flag: {exc}")
        elif flag_existed:
            # Keep the user's intentional stop marker exactly as it was.
            if not paths.workers_off_file.is_file():
                try:
                    atomic_write_text(
                        paths.workers_off_file,
                        str(snapshot.get("flag_content") or ""),
                        encoding="utf-8",
                    )
                except Exception:
                    pass
        if flag_existed:
            return
        started_roles: set[str] = set()
        for task_name, record in tasks.items():
            if not isinstance(record, Mapping):
                continue
            role = _TASK_ROLES.get(task_name)
            if not role or not record.get("exists") or not record.get("enabled"):
                continue
            try:
                res = run_hidden(["schtasks", "/Run", "/TN", task_name], timeout=8.0)
                if res.returncode == 0:
                    started_roles.add(role)
                    continue
            except Exception:
                pass
            if _start_worker_direct(paths, role):
                started_roles.add(role)
        for role in snapshot.get("running_roles") or []:
            if role not in started_roles:
                _start_worker_direct(paths, role)
    except Exception as exc:
        log_update(paths, f"warning: worker restore failed: {exc}")


def _wait_for_parent_exit(parent_pid: int, timeout: float) -> bool:
    if not parent_pid or parent_pid <= 0:
        return True
    try:
        import psutil

        proc = psutil.Process(parent_pid)
    except Exception:
        return True
    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        try:
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                return True
        except Exception:
            return True
        time.sleep(0.2)
    try:
        return not proc.is_running()
    except Exception:
        return True


def _launch_executable(exe_path: Path, paths: UpdatePaths | None = None) -> bool:
    if not exe_path.is_file():
        return False
    try:
        if sys.platform == "win32" and hasattr(os, "startfile"):
            os.startfile(str(exe_path))  # type: ignore[attr-defined]
            return True
        subprocess.Popen(
            [str(exe_path)],
            cwd=str(exe_path.parent),
            close_fds=True,
            env=clean_child_env(reset_pyinstaller=True),
        )
        return True
    except Exception as exc:
        log_paths = paths or default_paths(exe_path.parent)
        log_update(log_paths, f"warning: could not relaunch app: {exc}")
        return False


def _default_health_check(
    exe_path: Path,
    manifest: Manifest,
    paths: UpdatePaths,
    token: str,
    *,
    timeout: float = HEALTH_TIMEOUT,
) -> bool:
    if not exe_path.is_file():
        log_update(paths, "health check failed: executable is missing")
        return False
    try:
        paths.health_file.unlink(missing_ok=True)
    except OSError:
        pass
    cmd = [
        str(exe_path),
        "--update-health",
        "--expected-version",
        manifest.version_text,
        "--token",
        token,
        "--dest-dir",
        str(paths.dest_dir),
        "--lane-dir",
        str(paths.lane_dir),
    ]
    kwargs: dict[str, Any] = {
        "cwd": str(paths.dest_dir),
        "capture_output": True,
        "text": True,
        "timeout": timeout,
        "env": clean_child_env(reset_pyinstaller=True),
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        res = subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired:
        log_update(paths, "health check failed: timed out")
        return False
    except Exception as exc:
        log_update(paths, f"health check failed to launch: {exc}")
        return False
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        log_update(
            paths,
            f"health check failed with exit code {res.returncode}"
            + (f": {detail[:300]}" if detail else ""),
        )
        return False
    try:
        data = json.loads(paths.health_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log_update(paths, f"health check result is unreadable: {exc}")
        return False
    if not isinstance(data, dict):
        log_update(paths, "health check result is not a JSON object")
        return False
    if (
        data.get("status") != "ok"
        or data.get("token") != token
        or data.get("version") != manifest.version_text
    ):
        log_update(paths, "health check result did not match the requested version/token")
        return False
    log_update(paths, f"health check passed for {manifest.version_text}")
    return True


def run_health_stamp(
    expected_version: str,
    token: str,
    paths: UpdatePaths | None = None,
) -> int:
    """CLI health stamp written by a freshly installed executable."""
    paths = paths or default_paths()
    payload: dict[str, Any] = {
        "status": "failed",
        "version": getattr(versioning, "APP_VERSION", ""),
        "expected_version": str(expected_version),
        "token": str(token),
        "pid": os.getpid(),
        "timestamp": _now(),
        "error": "",
    }
    ok = False
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", token):
        payload["error"] = "invalid health token"
        payload["token"] = ""
    else:
        try:
            expected = versioning.parse_version(expected_version)
            current = versioning.parse_version(versioning.APP_VERSION)
            if current != expected:
                raise ValueError(
                    f"running version {versioning.APP_VERSION} != expected {expected_version}"
                )
            current_build = versioning.current_build_info()
            scripts_build = versioning.read_build_info(resource_dir=paths.scripts_dir)
            if (
                scripts_build.version != current_build.version
                or scripts_build.channel != current_build.channel
                or scripts_build.state_schema != current_build.state_schema
            ):
                raise ValueError("deployed scripts build metadata does not match the app")
            payload["scripts_version"] = str(scripts_build.version)
            payload["channel"] = current_build.channel
            payload["state_schema"] = current_build.state_schema
            payload["status"] = "ok"
            ok = True
        except Exception as exc:
            payload["error"] = str(exc)
    try:
        paths.health_file.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            paths.health_file,
            json.dumps(payload, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    except Exception:
        pass
    return 0 if ok else 1


def _cleanup_after_apply(
    paths: UpdatePaths,
    *,
    backup_dir: Path | None,
    staged_dir: Path | None,
    remove_health: bool = True,
) -> None:
    if remove_health:
        try:
            paths.health_file.unlink(missing_ok=True)
        except OSError:
            pass
    for directory in (backup_dir, staged_dir):
        if directory is not None:
            _remove_tree(directory)


def _apply_staged_update_locked(
    paths: UpdatePaths,
    *,
    parent_pid: int,
    token: str | None,
    relaunch: bool,
    wait_timeout: float,
    health_checker: Callable[[Path, Manifest, UpdatePaths, str], bool] | None,
    manage_workers: bool,
    public_keys: Mapping[str, str] | None,
) -> dict[str, Any]:
    state = read_update_state(paths)
    status = str(state.get("status") or "idle")
    if status not in (STAGED_STATUS, APPLYING_STATUS):
        message = f"no staged update to apply (status: {status})"
        log_update(paths, message)
        return {"ok": False, "status": status, "message": message}
    state_token = str(state.get("apply_token") or "")
    if status == APPLYING_STATUS and state_token and token and state_token != token:
        message = "update apply token does not match the staged handoff"
        log_update(paths, message)
        return {"ok": False, "status": status, "message": message}
    token = token or state_token or secrets.token_hex(16)
    try:
        manifest, _raw, _sig = read_apply_manifest(state, public_keys=public_keys)
    except Exception as exc:
        message = f"staged manifest failed verification: {exc}"
        transition_state(
            paths,
            status=FAILED_STATUS,
            message=message,
            last_error=message,
            staged_dir="",
            manifest=None,
            manifest_raw="",
            manifest_sig="",
            apply_token="",
            health_token="",
            helper_pid=0,
        )
        return {"ok": False, "status": FAILED_STATUS, "message": message}
    if manifest.version_text != str(state.get("target_version") or ""):
        message = "staged manifest version does not match state target"
        transition_state(
            paths,
            status=FAILED_STATUS,
            message=message,
            last_error=message,
            staged_dir="",
            manifest=None,
            manifest_raw="",
            manifest_sig="",
            apply_token="",
            health_token="",
            helper_pid=0,
        )
        return {"ok": False, "status": FAILED_STATUS, "message": message}
    staged_dir = Path(str(state.get("staged_dir") or ""))
    try:
        verify_staged_update(manifest, staged_dir)
    except Exception as exc:
        message = f"staged update failed verification: {exc}"
        transition_state(
            paths,
            status=FAILED_STATUS,
            message=message,
            last_error=message,
            staged_dir="",
            manifest=None,
            manifest_raw="",
            manifest_sig="",
            apply_token="",
            health_token="",
            helper_pid=0,
        )
        return {"ok": False, "status": FAILED_STATUS, "message": message}

    installed_current = str(
        state.get("current_version") or getattr(versioning, "APP_VERSION", "")
    )
    requested_channel = str(state.get("channel") or read_settings(paths)["channel"])
    compatible, reason = evaluate_manifest_compatibility(
        manifest, requested_channel, installed_current
    )
    if not compatible:
        message = f"update is no longer compatible: {reason}"
        transition_state(
            paths,
            status=FAILED_STATUS,
            message=message,
            last_error=message,
            staged_dir="",
            manifest=None,
            manifest_raw="",
            manifest_sig="",
            apply_token="",
            health_token="",
            helper_pid=0,
        )
        return {"ok": False, "status": FAILED_STATUS, "message": message}

    if not _wait_for_parent_exit(parent_pid, wait_timeout):
        message = "Timed out waiting for Switchback to close; the update is still staged."
        transition_state(
            paths,
            status=STAGED_STATUS,
            message=message,
            apply_token="",
            helper_pid=0,
            log=True,
        )
        return {"ok": False, "status": STAGED_STATUS, "message": message}

    snapshot: dict[str, Any] | None = None
    if manage_workers:
        try:
            snapshot = _snapshot_and_pause_workers(paths)
        except Exception as exc:
            log_update(paths, f"warning: worker pause failed: {exc}")
            snapshot = None
    transition_state(
        paths,
        status=APPLYING_STATUS,
        message=f"Applying update {manifest.version_text}...",
        target_version=manifest.version_text,
        previous_version=installed_current,
        current_version=installed_current,
        apply_token=token,
        helper_pid=os.getpid(),
        health_token="",
        last_error="",
    )

    backup_dir: Path | None = None
    backup_meta: dict[str, Any] = {}
    health_token = secrets.token_hex(16)
    try:
        backup_dir, backup_meta = _create_backup(
            paths, manifest, installed_current, token
        )
        _swap_bundle(paths, manifest, staged_dir)
        transition_state(
            paths,
            status=PENDING_HEALTH_STATUS,
            message=f"Update installed; checking Switchback {manifest.version_text}...",
            health_token=health_token,
            last_error="",
        )
        checker = health_checker or _default_health_check
        try:
            healthy = bool(checker(paths.canonical_exe, manifest, paths, health_token))
        except Exception as exc:
            log_update(paths, f"health check raised: {exc}")
            healthy = False
        if not healthy:
            raise ApplyError("new version failed its startup health check")
        transition_state(
            paths,
            status=COMMITTED_STATUS,
            message=f"Updated to {manifest.version_text}.",
            available_version="",
            available=None,
            last_error="",
            health_token="",
            apply_token="",
            helper_pid=0,
            staged_dir="",
            manifest=None,
            manifest_raw="",
            manifest_sig="",
            downloaded_bytes=0,
            target_version=manifest.version_text,
            previous_version=installed_current,
        )
        log_update(paths, f"committed update {manifest.version_text} (was {installed_current})")
        _cleanup_after_apply(paths, backup_dir=backup_dir, staged_dir=staged_dir)
        if manage_workers:
            _restore_workers(paths, snapshot)
        if relaunch:
            _launch_executable(paths.canonical_exe, paths)
        return {
            "ok": True,
            "status": COMMITTED_STATUS,
            "message": f"Updated to Switchback {manifest.version_text}.",
            "target_version": manifest.version_text,
            "previous_version": installed_current,
        }
    except Exception as exc:
        error_text = str(exc) or exc.__class__.__name__
        log_update(paths, f"apply {manifest.version_text} failed: {error_text}")
        if backup_dir is not None:
            try:
                _restore_backup(paths, backup_dir, backup_meta)
                restored = True
                restore_error = ""
            except Exception as rollback_exc:
                restored = False
                restore_error = str(rollback_exc) or rollback_exc.__class__.__name__
                log_update(paths, f"rollback failed: {restore_error}")
            if restored:
                message = (
                    f"Update to {manifest.version_text} failed and was rolled back: {error_text}"
                )
                transition_state(
                    paths,
                    status=ROLLED_BACK_STATUS,
                    message=message,
                    last_error=error_text,
                    health_token="",
                    apply_token="",
                    helper_pid=0,
                    staged_dir="",
                    manifest=None,
                    manifest_raw="",
                    manifest_sig="",
                    downloaded_bytes=0,
                    target_version=manifest.version_text,
                    previous_version=installed_current,
                )
                log_update(paths, f"rolled back to {installed_current}: {error_text}")
                _cleanup_after_apply(paths, backup_dir=backup_dir, staged_dir=staged_dir)
                if manage_workers:
                    _restore_workers(paths, snapshot)
                if relaunch:
                    _launch_executable(paths.canonical_exe, paths)
                return {
                    "ok": False,
                    "status": ROLLED_BACK_STATUS,
                    "message": message,
                    "target_version": manifest.version_text,
                    "previous_version": installed_current,
                    "restored": True,
                }
            message = f"Update failed ({error_text}) and rollback failed: {restore_error}"
            transition_state(
                paths,
                status=FAILED_STATUS,
                message=message,
                last_error=message,
                health_token="",
                apply_token="",
                helper_pid=0,
            )
            if manage_workers:
                _restore_workers(paths, snapshot)
            return {
                "ok": False,
                "status": FAILED_STATUS,
                "message": message,
                "target_version": manifest.version_text,
                "previous_version": installed_current,
                "restored": False,
            }
        message = f"Update failed before files changed: {error_text}"
        transition_state(
            paths,
            status=FAILED_STATUS,
            message=message,
            last_error=error_text,
            health_token="",
            apply_token="",
            helper_pid=0,
        )
        if manage_workers:
            _restore_workers(paths, snapshot)
        return {
            "ok": False,
            "status": FAILED_STATUS,
            "message": message,
            "target_version": manifest.version_text,
            "previous_version": installed_current,
        }


def apply_staged_update(
    paths: UpdatePaths | None = None,
    *,
    parent_pid: int = 0,
    token: str | None = None,
    relaunch: bool = True,
    wait_timeout: float = APPLY_WAIT_TIMEOUT,
    health_checker: Callable[[Path, Manifest, UpdatePaths, str], bool] | None = None,
    manage_workers: bool = True,
    public_keys: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Apply the staged release transactionally inside the helper process."""
    paths = paths or default_paths()
    try:
        paths.updates_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {
            "ok": False,
            "status": FAILED_STATUS,
            "message": f"cannot create updates directory: {exc}",
        }
    try:
        with file_lock(paths.apply_lock_file, timeout=10.0):
            return _apply_staged_update_locked(
                paths,
                parent_pid=parent_pid,
                token=token,
                relaunch=relaunch,
                wait_timeout=wait_timeout,
                health_checker=health_checker,
                manage_workers=manage_workers,
                public_keys=public_keys,
            )
    except TimeoutError:
        message = "another update apply is already running"
        log_update(paths, message)
        return {"ok": False, "status": "busy", "message": message}
    except Exception as exc:
        message = f"update apply failed unexpectedly: {exc}"
        log_update(paths, message)
        return {"ok": False, "status": FAILED_STATUS, "message": message}


def spawn_apply_helper(
    paths: UpdatePaths | None = None,
    *,
    parent_pid: int | None = None,
    relaunch: bool = True,
    token: str | None = None,
    public_keys: Mapping[str, str] | None = None,
    popen: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Copy the running exe to updates/helper and launch the apply helper."""
    paths = paths or default_paths()
    state = read_update_state(paths)
    status = str(state.get("status") or "idle")
    if status != STAGED_STATUS:
        return {
            "ok": False,
            "message": f"No staged update is ready to install (status: {status}).",
        }
    if not paths.canonical_exe.is_file() or not paths.installed_info_file.is_file():
        return {
            "ok": False,
            "message": "Install Switchback with Install / repair before applying updates.",
        }
    try:
        manifest, _raw, _sig = read_apply_manifest(state, public_keys=public_keys)
        verify_staged_update(manifest, Path(str(state.get("staged_dir") or "")))
    except Exception as exc:
        message = f"Staged update is no longer valid: {exc}"
        transition_state(
            paths,
            status=FAILED_STATUS,
            message=message,
            last_error=message,
            staged_dir="",
            manifest=None,
            manifest_raw="",
            manifest_sig="",
            apply_token="",
            health_token="",
            helper_pid=0,
        )
        return {"ok": False, "message": message}
    token = token or secrets.token_hex(16)
    try:
        paths.helper_dir.mkdir(parents=True, exist_ok=True)
        for old in paths.helper_dir.iterdir():
            if old.is_file() or old.is_symlink():
                try:
                    old.unlink()
                except OSError:
                    pass
    except OSError as exc:
        return {"ok": False, "message": f"Could not prepare the update helper: {exc}"}
    parent = int(parent_pid if parent_pid is not None else os.getpid())
    common_args = [
        "--apply-update",
        "--token",
        token,
        "--parent-pid",
        str(parent),
        "--dest-dir",
        str(paths.dest_dir),
        "--lane-dir",
        str(paths.lane_dir),
    ]
    if not relaunch:
        common_args.append("--no-relaunch")
    try:
        if getattr(sys, "frozen", False):
            helper_path = paths.helper_dir / f"switchback-helper-{token[:12]}.exe"
            shutil.copy2(sys.executable, helper_path)
            cmd = [str(helper_path), *common_args]
        else:
            script = Path(__file__).resolve()
            cmd = [sys.executable, str(script), *common_args]
    except OSError as exc:
        return {"ok": False, "message": f"Could not copy the update helper: {exc}"}
    transition_state(
        paths,
        status=APPLYING_STATUS,
        message="Waiting for Switchback to close...",
        apply_token=token,
        last_error="",
    )
    kwargs: dict[str, Any] = {
        "cwd": str(paths.updates_dir),
        "close_fds": True,
        "env": clean_child_env(reset_pyinstaller=True),
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW | DETACHED_PROCESS
    launcher = popen or subprocess.Popen
    try:
        proc = launcher(cmd, **kwargs)
    except Exception as exc:
        transition_state(
            paths,
            status=STAGED_STATUS,
            message="Could not start the update helper.",
            last_error=str(exc),
            apply_token="",
            helper_pid=0,
        )
        return {"ok": False, "message": f"Could not start the update helper: {exc}"}
    log_update(paths, f"started update helper for {manifest.version_text} (pid {getattr(proc, 'pid', '?')})")
    return {
        "ok": True,
        "token": token,
        "pid": int(getattr(proc, "pid", 0) or 0),
        "message": (
            "Update helper started. Switchback will close, install "
            f"{manifest.version_text}, verify it starts, and reopen."
        ),
    }


# --------------------------------------------------------------------------- #
# CLI entry points
# --------------------------------------------------------------------------- #


def check_update_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="updater --check-update")
    parser.add_argument("--channel", choices=versioning.CHANNELS, default=None)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        check = check_for_update(channel=args.channel, base_url=args.base_url)
    except UpdateError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"Update check failed: {exc}")
        return 1
    version_text = check.manifest.version_text if check.manifest is not None else ""
    if args.json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "available": check.available,
                    "current_version": check.current_version,
                    "channel": check.channel,
                    "version": version_text,
                    "reason": check.reason,
                }
            )
        )
    elif check.available:
        print(f"Update available: {version_text} ({check.channel}) - {check.reason}")
    else:
        print(check.reason)
    return 0


def apply_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="updater --apply-update")
    parser.add_argument("--token", default=None)
    parser.add_argument("--parent-pid", type=int, default=0)
    parser.add_argument("--dest-dir", default=None)
    parser.add_argument("--lane-dir", default=None)
    parser.add_argument("--no-relaunch", action="store_true")
    parser.add_argument("--wait-timeout", type=float, default=APPLY_WAIT_TIMEOUT)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    paths = default_paths(args.dest_dir, args.lane_dir)
    result = apply_staged_update(
        paths,
        parent_pid=args.parent_pid,
        token=args.token,
        relaunch=not args.no_relaunch,
        wait_timeout=args.wait_timeout,
        manage_workers=True,
    )
    print(result.get("message") or result.get("status") or "")
    return 0 if result.get("ok") else 1


def health_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="updater --update-health")
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--dest-dir", default=None)
    parser.add_argument("--lane-dir", default=None)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 2)
    paths = default_paths(args.dest_dir, args.lane_dir)
    return run_health_stamp(args.expected_version, args.token, paths)


def _cli(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(
            "usage: updater.py --check-update [options]\n"
            "       updater.py --apply-update [options]\n"
            "       updater.py --update-health --expected-version V --token T"
        )
        return 0
    flag = args[0]
    rest = args[1:]
    if flag in ("--check-update", "check"):
        return check_update_cli(rest)
    if flag in ("--apply-update", "apply"):
        return apply_cli(rest)
    if flag in ("--update-health", "health"):
        return health_cli(rest)
    print(f"unknown updater command: {flag}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
