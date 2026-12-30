"""Version identity, release channels, and compatibility for Switchback.

This module is the single source of truth for what build is running, what
release channel it belongs to, and which state schema it can read. The updater
uses these rules before it is allowed to stage or apply a release; it does not
reimplement them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import total_ordering
from pathlib import Path
from typing import Any, Iterable

APP_NAME = "Switchback"
CHANNELS = ("stable", "beta")
DEFAULT_CHANNEL = "stable"
BUILD_KINDS = ("release", "dev")
DEFAULT_BUILD_KIND = "release"

# Bumped only when a release introduces a state layout/migration. An installed
# app can read schemas from MIN_SUPPORTED_STATE_SCHEMA through
# CURRENT_STATE_SCHEMA; a newer release that needs a higher schema cannot be
# installed by an app that does not understand it yet.
CURRENT_STATE_SCHEMA = 1
MIN_SUPPORTED_STATE_SCHEMA = 1

BUILD_INFO_FILE = "build_info.json"
VERSION_FILE = "VERSION"
INSTALLED_INFO_FILE = "installed.json"

_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class VersionError(ValueError):
    """Base class for invalid version/identity data."""


class InvalidVersion(VersionError):
    """A string is not a valid SemVer 2.0.0 version."""


class InvalidChannel(VersionError):
    """A release channel is not stable or beta."""


class InvalidBuildInfo(VersionError):
    """Embedded build metadata is missing or malformed."""


class InvalidInstalledInfo(VersionError):
    """installed.json is missing required data or is malformed."""


def _precedence_cmp(left: tuple[Any, ...], right: tuple[Any, ...]) -> int:
    if left[:3] != right[:3]:
        return -1 if left[:3] < right[:3] else 1
    left_pre, right_pre = left[3], right[3]
    if not left_pre and not right_pre:
        return 0
    if not left_pre:
        return 1
    if not right_pre:
        return -1
    for a, b in zip(left_pre, right_pre):
        if a == b:
            continue
        if isinstance(a, int) and isinstance(b, str):
            return -1
        if isinstance(a, str) and isinstance(b, int):
            return 1
        return -1 if a < b else 1
    if len(left_pre) == len(right_pre):
        return 0
    return -1 if len(left_pre) < len(right_pre) else 1


@total_ordering
@dataclass(frozen=True, eq=False)
class SemVer:
    """A SemVer 2.0.0 version.

    Ordering and equality follow SemVer precedence, which ignores build
    metadata. ``canonical``/``str()`` retain build metadata for display and
    manifest serialization.
    """

    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...] = ()
    build: tuple[str, ...] = ()

    @classmethod
    def parse(cls, value: str | "SemVer") -> "SemVer":
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            raise InvalidVersion(f"version must be a string, got {type(value).__name__}")
        text = value.strip()
        match = _SEMVER_RE.fullmatch(text)
        if not match:
            raise InvalidVersion(f"invalid SemVer version: {value!r}")
        major, minor, patch = (int(match.group(i)) for i in range(1, 4))
        prerelease: list[int | str] = []
        raw_pre = match.group(4)
        if raw_pre:
            for ident in raw_pre.split("."):
                if ident.isdigit():
                    if len(ident) > 1 and ident.startswith("0"):
                        raise InvalidVersion(
                            f"numeric prerelease identifier has a leading zero: {value!r}"
                        )
                    prerelease.append(int(ident))
                else:
                    prerelease.append(ident)
        build = tuple(match.group(5).split(".")) if match.group(5) else ()
        return cls(major, minor, patch, tuple(prerelease), build)

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    @property
    def core(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def canonical(self) -> str:
        text = self.core
        if self.prerelease:
            text += "-" + ".".join(str(part) for part in self.prerelease)
        if self.build:
            text += "+" + ".".join(self.build)
        return text

    def __str__(self) -> str:
        return self.canonical

    def _key(self) -> tuple[Any, ...]:
        return (self.major, self.minor, self.patch, self.prerelease)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return _precedence_cmp(self._key(), other._key()) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return _precedence_cmp(self._key(), other._key()) < 0

    def __hash__(self) -> int:
        return hash(self._key())


def parse_version(value: str | SemVer) -> SemVer:
    return SemVer.parse(value)


def normalize_channel(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidChannel(f"channel must be a string, got {type(value).__name__}")
    channel = value.strip().lower()
    if channel not in CHANNELS:
        raise InvalidChannel(f"unknown channel {value!r}; expected one of {', '.join(CHANNELS)}")
    return channel


def normalize_build_kind(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidBuildInfo(f"build_kind must be a string, got {type(value).__name__}")
    kind = value.strip().lower()
    if kind not in BUILD_KINDS:
        raise InvalidBuildInfo(
            f"unknown build_kind {value!r}; expected one of {', '.join(BUILD_KINDS)}"
        )
    return kind


def validate_release_version(version: str | SemVer, channel: str) -> str:
    """Validate a publishable release version for a channel.

    Returns the normalized channel. Stable requires ``X.Y.Z``; beta requires
    ``X.Y.Z-beta.N`` with N >= 1. Anything else (including dev prereleases) is
    rejected so it can never be published as a release manifest.
    """
    text = version.strip() if isinstance(version, str) else str(version)
    try:
        parsed = parse_version(text)
    except InvalidVersion as exc:
        raise InvalidVersion(str(exc)) from exc
    if str(parsed) != text:
        raise InvalidVersion(f"version {version!r} is not canonical SemVer (expected {parsed})")
    normalized = normalize_channel(channel)
    shape = version_channel(parsed)
    if normalized == "stable" and shape != "stable":
        raise InvalidVersion(
            f"{text} is not a stable version (stable needs X.Y.Z); "
            "use a beta version for the beta channel"
        )
    if normalized == "beta" and shape != "beta":
        raise InvalidVersion(
            f"{text} is not a beta version (beta needs X.Y.Z-beta.N)"
        )
    return normalized


def is_beta_version(version: str | SemVer) -> bool:
    """True only for the supported beta form ``X.Y.Z-beta.N`` (N >= 1)."""
    parsed = parse_version(version)
    return (
        len(parsed.prerelease) == 2
        and parsed.prerelease[0] == "beta"
        and isinstance(parsed.prerelease[1], int)
        and parsed.prerelease[1] >= 1
    )


def version_channel(version: str | SemVer) -> str:
    """Return the channel a version string is shaped for."""
    parsed = parse_version(version)
    if not parsed.is_prerelease:
        return "stable"
    if is_beta_version(parsed):
        return "beta"
    return "prerelease"


def channel_accepts_version(channel: str, version: str | SemVer) -> bool:
    """Whether a channel may offer this version.

    Stable only accepts final releases. Beta accepts final releases (so beta
    users are not stranded when stable catches up) and ``-beta.N`` builds.
    Other prerelease forms are never offered automatically.
    """
    normalized = normalize_channel(channel)
    parsed = parse_version(version)
    if not parsed.is_prerelease:
        return True
    if normalized == "stable":
        return False
    return is_beta_version(parsed)


def state_schema_supported(
    schema: int, *, current_schema: int = CURRENT_STATE_SCHEMA
) -> bool:
    if isinstance(schema, bool) or not isinstance(schema, int):
        return False
    return MIN_SUPPORTED_STATE_SCHEMA <= schema <= current_schema


def validate_update_compatibility(
    installed_version: str | SemVer,
    candidate_version: str | SemVer,
    *,
    channel: str,
    state_schema: int,
    min_app: str | SemVer | None = None,
) -> tuple[bool, str]:
    """Check version/channel/schema compatibility before an update is staged.

    Returns ``(ok, reason)``. ``reason`` is empty when the candidate may be
    installed. The updater still owns signature, hash, and manifest freshness
    checks; this function only answers the versioning questions.
    """
    try:
        normalized_channel = normalize_channel(channel)
    except InvalidChannel:
        return False, "unknown release channel"
    try:
        installed = parse_version(installed_version)
        candidate = parse_version(candidate_version)
    except InvalidVersion:
        return False, "invalid version string"
    try:
        allowed = channel_accepts_version(normalized_channel, candidate)
    except (InvalidChannel, InvalidVersion):
        return False, "invalid release channel"
    if not allowed:
        if normalized_channel == "stable":
            return False, "stable channel does not accept prerelease versions"
        return False, "beta channel only accepts beta.N prereleases"
    if candidate <= installed:
        return False, f"candidate {candidate} is not newer than installed {installed}"
    if not state_schema_supported(state_schema):
        return (
            False,
            f"state schema {state_schema!r} is not supported by this app "
            f"(supported {MIN_SUPPORTED_STATE_SCHEMA}..{CURRENT_STATE_SCHEMA})",
        )
    if min_app is not None:
        try:
            required = parse_version(min_app)
        except InvalidVersion:
            return False, "minimum app version is invalid"
        if installed < required:
            return False, f"release requires app {required} or newer (installed {installed})"
    return True, ""


@dataclass(frozen=True)
class BuildInfo:
    version: SemVer
    channel: str
    state_schema: int = CURRENT_STATE_SCHEMA
    build_kind: str = DEFAULT_BUILD_KIND
    built_at: str | None = None
    git_commit: str | None = None

    def __post_init__(self) -> None:
        normalize_channel(self.channel)
        object.__setattr__(self, "build_kind", normalize_build_kind(self.build_kind))
        if isinstance(self.state_schema, bool) or not isinstance(self.state_schema, int):
            raise InvalidBuildInfo("state_schema must be an integer")
        if self.state_schema < 1:
            raise InvalidBuildInfo("state_schema must be at least 1")
        for name in ("built_at", "git_commit"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise InvalidBuildInfo(f"{name} must be a string or null")

    @property
    def is_dev(self) -> bool:
        return self.build_kind == "dev"

    @classmethod
    def from_dict(cls, data: Any) -> "BuildInfo":
        if not isinstance(data, dict):
            raise InvalidBuildInfo("build info must be a JSON object")
        if "version" not in data:
            raise InvalidBuildInfo("build info is missing version")
        try:
            version = parse_version(data["version"])
        except InvalidVersion as exc:
            raise InvalidBuildInfo(f"build info has invalid version: {exc}") from exc
        if "channel" not in data:
            raise InvalidBuildInfo("build info is missing channel")
        try:
            channel = normalize_channel(data["channel"])
        except InvalidChannel as exc:
            raise InvalidBuildInfo(f"build info has invalid channel: {exc}") from exc
        try:
            build_kind = normalize_build_kind(data.get("build_kind", DEFAULT_BUILD_KIND))
        except InvalidBuildInfo:
            raise
        schema = data.get("state_schema", CURRENT_STATE_SCHEMA)
        if isinstance(schema, bool) or not isinstance(schema, int):
            raise InvalidBuildInfo("build info state_schema must be an integer")
        return cls(
            version=version,
            channel=channel,
            state_schema=schema,
            build_kind=build_kind,
            built_at=data.get("built_at"),
            git_commit=data.get("git_commit"),
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "version": str(self.version),
            "channel": self.channel,
            "state_schema": self.state_schema,
            "build_kind": self.build_kind,
        }
        if self.built_at is not None:
            payload["built_at"] = self.built_at
        if self.git_commit is not None:
            payload["git_commit"] = self.git_commit
        return payload


@dataclass(frozen=True)
class InstalledInfo:
    version: SemVer
    channel: str = DEFAULT_CHANNEL
    state_schema: int = CURRENT_STATE_SCHEMA
    installed_at: int = 0
    executable: str = ""
    executable_sha256: str = ""
    source: str = ""

    def __post_init__(self) -> None:
        normalize_channel(self.channel)
        if isinstance(self.state_schema, bool) or not isinstance(self.state_schema, int):
            raise InvalidInstalledInfo("state_schema must be an integer")
        if self.state_schema < 1:
            raise InvalidInstalledInfo("state_schema must be at least 1")
        if isinstance(self.installed_at, bool) or not isinstance(self.installed_at, int):
            raise InvalidInstalledInfo("installed_at must be an integer")
        if self.installed_at < 0:
            raise InvalidInstalledInfo("installed_at must not be negative")
        for name in ("executable", "executable_sha256", "source"):
            if not isinstance(getattr(self, name), str):
                raise InvalidInstalledInfo(f"{name} must be a string")
        digest = self.executable_sha256.lower()
        if digest and not _SHA256_RE.fullmatch(digest):
            raise InvalidInstalledInfo("executable_sha256 must be a lowercase hex SHA-256")
        object.__setattr__(self, "executable_sha256", digest)

    @classmethod
    def from_dict(cls, data: Any) -> "InstalledInfo":
        if not isinstance(data, dict):
            raise InvalidInstalledInfo("installed info must be a JSON object")
        if "version" not in data:
            raise InvalidInstalledInfo("installed info is missing version")
        try:
            version = parse_version(data["version"])
        except InvalidVersion as exc:
            raise InvalidInstalledInfo(f"installed info has invalid version: {exc}") from exc
        try:
            channel = normalize_channel(data.get("channel", DEFAULT_CHANNEL))
        except InvalidChannel as exc:
            raise InvalidInstalledInfo(f"installed info has invalid channel: {exc}") from exc
        schema = data.get("state_schema", CURRENT_STATE_SCHEMA)
        installed_at = data.get("installed_at", 0)
        if installed_at is None:
            installed_at = 0
        if isinstance(installed_at, bool) or not isinstance(installed_at, int):
            raise InvalidInstalledInfo("installed_at must be an integer")
        return cls(
            version=version,
            channel=channel,
            state_schema=schema,
            installed_at=installed_at,
            executable=str(data.get("executable") or ""),
            executable_sha256=str(data.get("executable_sha256") or ""),
            source=str(data.get("source") or ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": str(self.version),
            "channel": self.channel,
            "state_schema": self.state_schema,
            "installed_at": self.installed_at,
            "executable": self.executable,
            "executable_sha256": self.executable_sha256,
            "source": self.source,
        }


def _module_dir() -> Path:
    return Path(__file__).resolve().parent


def find_resource_file(name: str, extra_dirs: Iterable[Path | str] = ()) -> Path | None:
    """Find VERSION/build_info.json in a repo, installed scripts dir, or bundle."""
    candidates: list[Path] = []
    for directory in extra_dirs:
        candidates.append(Path(directory) / name)
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = Path(sys._MEIPASS)  # type: ignore[attr-defined]
        candidates.extend((meipass / name, meipass / "src" / name, meipass / "windows" / name))
    module_dir = _module_dir()
    candidates.extend((module_dir / name, module_dir.parent / name))
    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.abspath(str(candidate)))
        if key in seen:
            continue
        seen.add(key)
        if candidate.is_file():
            return candidate
    return None


def read_version_file(path: Path | str | None = None) -> SemVer:
    target = Path(path) if path is not None else find_resource_file(VERSION_FILE)
    if target is None or not target.is_file():
        raise InvalidBuildInfo(f"{VERSION_FILE} not found")
    try:
        raw = target.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise InvalidBuildInfo(f"cannot read {target}: {exc}") from exc
    return parse_version(raw)


def read_build_info(
    resource_dir: Path | str | None = None,
    *,
    version_file: Path | str | None = None,
) -> BuildInfo:
    """Read embedded build identity, falling back to VERSION for source runs.

    When ``resource_dir`` is given, only that directory is consulted so a
    caller can inspect a specific bundle without falling back to whichever
    build happens to be next to this module.
    """
    if resource_dir is not None:
        root = Path(resource_dir)
        candidate = root / BUILD_INFO_FILE
        build_file = candidate if candidate.is_file() else None
    else:
        build_file = find_resource_file(BUILD_INFO_FILE)
    if build_file is not None:
        try:
            data = json.loads(build_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise InvalidBuildInfo(f"cannot read {build_file}: {exc}") from exc
        return BuildInfo.from_dict(data)
    if version_file is not None:
        version = read_version_file(version_file)
    elif resource_dir is not None:
        version = read_version_file(Path(resource_dir) / VERSION_FILE)
    else:
        version = read_version_file()
    return BuildInfo(version=version, channel=DEFAULT_CHANNEL, state_schema=CURRENT_STATE_SCHEMA)


def write_build_info(path: Path | str, info: BuildInfo) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(info.to_dict(), indent=2, sort_keys=False) + "\n"
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8", newline="\n")
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def default_installed_path() -> Path:
    from ouc_common import DEST_DIR

    return Path(DEST_DIR) / INSTALLED_INFO_FILE


def read_installed_info(path: Path | str | None = None) -> InstalledInfo | None:
    target = Path(path) if path is not None else default_installed_path()
    if not target.is_file():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InvalidInstalledInfo(f"cannot read {target}: {exc}") from exc
    return InstalledInfo.from_dict(data)


def write_installed_info(info: InstalledInfo, path: Path | str | None = None) -> Path:
    target = Path(path) if path is not None else default_installed_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(info.to_dict(), indent=2, sort_keys=False) + "\n"
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8", newline="\n")
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def file_sha256(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record_installed_info(
    *,
    version: str | SemVer,
    channel: str = DEFAULT_CHANNEL,
    state_schema: int = CURRENT_STATE_SCHEMA,
    executable: str | Path | None = None,
    executable_sha256: str | None = None,
    source: str = "",
    installed_at: int | None = None,
    path: Path | str | None = None,
) -> InstalledInfo:
    exe_path = str(executable) if executable else ""
    digest = (executable_sha256 or "").lower()
    if exe_path and not digest:
        try:
            digest = file_sha256(exe_path)
        except OSError:
            digest = ""
    info = InstalledInfo(
        version=parse_version(version),
        channel=normalize_channel(channel),
        state_schema=state_schema,
        installed_at=int(time.time()) if installed_at is None else installed_at,
        executable=exe_path,
        executable_sha256=digest,
        source=source,
    )
    write_installed_info(info, path)
    return info


def build_info_from_version(
    version: str | SemVer,
    *,
    channel: str = DEFAULT_CHANNEL,
    state_schema: int = CURRENT_STATE_SCHEMA,
    build_kind: str = DEFAULT_BUILD_KIND,
    built_at: str | None = None,
    git_commit: str | None = None,
) -> BuildInfo:
    return BuildInfo(
        version=parse_version(version),
        channel=normalize_channel(channel),
        state_schema=state_schema,
        build_kind=normalize_build_kind(build_kind),
        built_at=built_at,
        git_commit=git_commit,
    )


# Resolved once at import time. The frozen bundle and installed scripts both
# carry VERSION/build_info.json next to the code, so every process agrees on
# the identity it is running.
try:
    _BUILD_INFO = read_build_info()
except VersionError as _exc:  # pragma: no cover - broken packaging fails loudly
    raise RuntimeError(f"Switchback build identity is missing or invalid: {_exc}") from _exc

APP_VERSION = str(_BUILD_INFO.version)
APP_CHANNEL = _BUILD_INFO.channel
APP_STATE_SCHEMA = _BUILD_INFO.state_schema
APP_BUILD_KIND = _BUILD_INFO.build_kind


def current_build_info() -> BuildInfo:
    return _BUILD_INFO


def version_summary() -> str:
    kind = ", dev build" if APP_BUILD_KIND == "dev" else ""
    return (
        f"{APP_NAME} {APP_VERSION} ({APP_CHANNEL}, "
        f"state schema {APP_STATE_SCHEMA}{kind})"
    )


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Switchback versioning helper")
    parser.add_argument("--version", action="store_true", help="print the app version")
    parser.add_argument("--write-build-info", metavar="PATH", help="write embedded build metadata")
    parser.add_argument("--version-string", default=None, help="override version for build info")
    parser.add_argument("--channel", default=DEFAULT_CHANNEL)
    parser.add_argument("--build-kind", default=DEFAULT_BUILD_KIND)
    parser.add_argument("--state-schema", type=int, default=CURRENT_STATE_SCHEMA)
    parser.add_argument("--commit", default=None)
    parser.add_argument("--built-at", default=None)
    parser.add_argument(
        "--validate-release",
        metavar="VERSION",
        help="validate a publishable release version for --channel",
    )
    args = parser.parse_args(argv)

    if args.version:
        print(version_summary())
        return 0
    if args.validate_release:
        try:
            channel = validate_release_version(args.validate_release, args.channel)
        except VersionError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"OK: {args.validate_release} ({channel})")
        return 0
    if args.write_build_info:
        built_at = args.built_at
        if not built_at:
            built_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        version = args.version_string if args.version_string else read_version_file()
        try:
            info = build_info_from_version(
                version,
                channel=args.channel,
                state_schema=args.state_schema,
                build_kind=args.build_kind,
                built_at=built_at,
                git_commit=args.commit,
            )
        except VersionError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        target = write_build_info(args.write_build_info, info)
        print(target)
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
