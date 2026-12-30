#!/usr/bin/env python3
"""Offline release tooling for Switchback signed update bundles.

Commands:
    bundle      package Switchback.exe + scripts + build metadata into a zip
    manifest    inspect the zip and write <channel>.json
    sign        RSA PKCS#1 v1.5 SHA-256 sign a manifest (or --raw any file)
    checksums   write SHA256SUMS for release assets and optionally sign it
    verify      verify a manifest signature against embedded/offline keys

Private keys are loaded only from ``~/.switchback-signing`` (or an explicit
path outside the repository) and are never written into the repo or logs.
Signing shells out to OpenSSL; verification uses only the app's stdlib code.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import update_trust  # noqa: E402
import updater  # noqa: E402
import versioning  # noqa: E402

DEFAULT_SIGNING_DIR = Path.home() / ".switchback-signing"
DEFAULT_RELEASE_DIR = ROOT / "dist" / "release"
DEFAULT_GITHUB_DOWNLOAD_BASE = (
    "https://github.com/imamrasyid/opencode-unlimited/releases/download/v{version}"
)
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_UTC_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


class ReleaseError(RuntimeError):
    """A release step failed."""


def _sha256_file(path: Path) -> str:
    return versioning.file_sha256(path)


def _inside_repo(path: Path) -> bool:
    try:
        resolved = path.resolve()
        root = ROOT.resolve()
    except OSError:
        return False
    try:
        resolved.relative_to(root)
        return True
    except ValueError:
        return False


def _git_commit(root: Path) -> str | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        return None
    if res.returncode != 0:
        return None
    commit = (res.stdout or "").strip()
    return commit or None


def _canonical_version(value: str) -> str:
    text = (value or "").strip()
    try:
        parsed = versioning.parse_version(text)
    except versioning.InvalidVersion as exc:
        raise ReleaseError(f"invalid version {value!r}: {exc}") from exc
    if str(parsed) != text:
        raise ReleaseError(f"version {value!r} is not canonical SemVer (expected {parsed})")
    return text


def _validate_channel_version(version_text: str, channel: str) -> str:
    normalized = versioning.normalize_channel(channel)
    shape = versioning.version_channel(version_text)
    if normalized == "stable" and shape != "stable":
        raise ReleaseError(
            f"{version_text} is not a stable version (stable needs X.Y.Z); "
            "use a beta version for the beta channel"
        )
    if normalized == "beta" and shape != "beta":
        raise ReleaseError(
            f"{version_text} is not a beta version (beta needs X.Y.Z-beta.N)"
        )
    return normalized


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _validate_utc_timestamp(value: object, label: str) -> str:
    if not isinstance(value, str) or not _UTC_TIMESTAMP_RE.fullmatch(value):
        raise ReleaseError(
            f"{label} must be an ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ): {value!r}"
        )
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ReleaseError(f"{label} is not a valid timestamp: {value!r}") from exc
    return value


def _worker_script_files(src_dir: Path = SRC_DIR) -> list[str]:
    avatar = src_dir / "avatar_ui.py"
    if not avatar.is_file():
        raise ReleaseError(f"missing {avatar}")
    try:
        tree = ast.parse(avatar.read_text(encoding="utf-8"))
    except (OSError, SyntaxError) as exc:
        raise ReleaseError(f"cannot parse {avatar}: {exc}") from exc
    names: tuple[str, ...] | list[str] | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "_WORKER_FILES":
                    try:
                        value = ast.literal_eval(node.value)
                    except ValueError as exc:
                        raise ReleaseError(
                            "_WORKER_FILES in avatar_ui.py must be a literal tuple"
                        ) from exc
                    names = list(value)
    if not names:
        raise ReleaseError("_WORKER_FILES was not found in avatar_ui.py")
    ordered: list[str] = []
    for name in [*names, "versioning.py", "update_trust.py", "updater.py"]:
        if name not in ordered:
            ordered.append(name)
    for name in ordered:
        if not (src_dir / name).is_file():
            raise ReleaseError(f"script listed for the bundle is missing: {src_dir / name}")
    return ordered


def _build_info_payload(
    version_text: str,
    channel: str,
    state_schema: int,
    *,
    commit: str | None = None,
    built_at: str | None = None,
) -> dict:
    info = versioning.BuildInfo(
        version=versioning.parse_version(version_text),
        channel=channel,
        state_schema=state_schema,
        build_kind="release",
        built_at=built_at or _now_iso(),
        git_commit=commit,
    )
    return info.to_dict()


def _write_zip_atomic(
    out_path: Path,
    entries: list[tuple[str, Path | None, bytes | None]],
) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(f".{out_path.name}.{os.getpid()}.tmp")
    if tmp.exists():
        tmp.unlink()
    try:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for arcname, source, data in entries:
                try:
                    updater.validate_bundle_path(arcname)
                except updater.ManifestError as exc:
                    raise ReleaseError(str(exc)) from exc
                info = zipfile.ZipInfo(arcname, date_time=_ZIP_TIMESTAMP)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                if source is not None:
                    info.file_size = source.stat().st_size
                    with source.open("rb") as src, zf.open(info, "w") as dst:
                        while True:
                            chunk = src.read(1024 * 1024)
                            if not chunk:
                                break
                            dst.write(chunk)
                else:
                    blob = data or b""
                    info.file_size = len(blob)
                    with zf.open(info, "w") as dst:
                        dst.write(blob)
        tmp.replace(out_path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def cmd_bundle(args: argparse.Namespace) -> int:
    version_text = _canonical_version(
        args.version or (ROOT / versioning.VERSION_FILE).read_text(encoding="utf-8").strip()
    )
    channel = _validate_channel_version(version_text, args.channel)
    src_dir = Path(args.src_dir).resolve() if args.src_dir else SRC_DIR
    exe_path = (
        Path(args.exe).resolve()
        if args.exe
        else (DEFAULT_RELEASE_DIR / "Switchback.exe")
    )
    if not exe_path.is_file():
        raise ReleaseError(f"built executable not found: {exe_path}")
    out_path = (
        Path(args.out)
        if args.out
        else DEFAULT_RELEASE_DIR / f"Switchback-{version_text}-win64.zip"
    )
    state_schema = int(args.state_schema)
    if state_schema < 1:
        raise ReleaseError("state schema must be at least 1")
    built_at = args.built_at
    if built_at is not None:
        built_at = _validate_utc_timestamp(built_at, "--built-at")
    build_info = _build_info_payload(
        version_text,
        channel,
        state_schema,
        commit=args.commit or _git_commit(ROOT),
        built_at=built_at,
    )
    version_bytes = f"{version_text}\n".encode("utf-8")
    build_bytes = (json.dumps(build_info, indent=2) + "\n").encode("utf-8")
    entries: list[tuple[str, Path | None, bytes | None]] = [
        ("Switchback.exe", exe_path, None),
        ("VERSION", None, version_bytes),
        ("build_info.json", None, build_bytes),
        ("scripts/VERSION", None, version_bytes),
        ("scripts/build_info.json", None, build_bytes),
    ]
    for name in _worker_script_files(src_dir):
        entries.append((f"scripts/{name}", src_dir / name, None))
    entries.sort(key=lambda item: item[0])
    _write_zip_atomic(out_path, entries)
    digest = _sha256_file(out_path)
    size = out_path.stat().st_size
    print(f"bundle: {out_path}")
    print(f"version: {version_text} ({channel}, schema {state_schema})")
    print(f"size: {size}")
    print(f"sha256: {digest}")
    return 0


def _inspect_bundle_zip(zip_path: Path) -> tuple[list[dict], int]:
    if not zip_path.is_file():
        raise ReleaseError(f"bundle not found: {zip_path}")
    size = zip_path.stat().st_size
    if size <= 0 or size > updater.MAX_BUNDLE_BYTES:
        raise ReleaseError(f"bundle size {size} is outside the allowed range")
    files: list[dict] = []
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > updater.MAX_BUNDLE_FILES:
                raise ReleaseError("bundle zip has too many entries")
            for info in infos:
                name = info.filename
                try:
                    updater.validate_bundle_path(name)
                except updater.ManifestError as exc:
                    raise ReleaseError(f"unsafe zip entry: {exc}") from exc
                folded = name.casefold()
                if folded in seen:
                    raise ReleaseError(f"duplicate zip entry (case-insensitive): {name!r}")
                seen.add(folded)
                if info.flag_bits & 0x1:
                    raise ReleaseError(f"zip entry {name!r} is encrypted")
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ReleaseError(f"zip entry {name!r} uses unsupported compression")
                mode = info.external_attr >> 16
                if mode and (mode & 0o170000) not in (0, 0o100000):
                    raise ReleaseError(f"zip entry {name!r} is not a regular file")
                digest = hashlib.sha256()
                written = 0
                with zf.open(info, "r") as handle:
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        total += len(chunk)
                        if written > updater.MAX_BUNDLE_BYTES or total > updater.MAX_EXTRACTED_BYTES:
                            raise ReleaseError(f"zip entry {name!r} exceeds the size limit")
                        digest.update(chunk)
                if written != info.file_size:
                    raise ReleaseError(f"zip entry {name!r} size changed while reading")
                files.append(
                    {"path": name, "size": written, "sha256": digest.hexdigest()}
                )
    except zipfile.BadZipFile as exc:
        raise ReleaseError(f"not a valid zip bundle: {exc}") from exc
    paths = {item["path"] for item in files}
    missing = [path for path in updater.REQUIRED_BUNDLE_PATHS if path not in paths]
    if missing:
        raise ReleaseError("bundle is missing required files: " + ", ".join(missing))
    files.sort(key=lambda item: item["path"])
    return files, size


def _verify_bundle_identity(
    zip_path: Path,
    version_text: str,
    channel: str,
    state_schema: int,
) -> None:
    """Ensure the bundle's embedded VERSION/build_info match the manifest."""

    def read_entry(zf: zipfile.ZipFile, name: str) -> bytes:
        try:
            info = zf.getinfo(name)
        except KeyError as exc:
            raise ReleaseError(f"bundle is missing required file: {name}") from exc
        if info.file_size > 4096:
            raise ReleaseError(f"bundle entry {name!r} is unexpectedly large")
        try:
            data = zf.read(info)
        except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
            raise ReleaseError(f"cannot read bundle entry {name!r}: {exc}") from exc
        if len(data) > 4096:
            raise ReleaseError(f"bundle entry {name!r} is unexpectedly large")
        return data

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            raw_version = read_entry(zf, "VERSION")
            raw_build = read_entry(zf, "build_info.json")
            raw_scripts_version = read_entry(zf, "scripts/VERSION")
            raw_scripts_build = read_entry(zf, "scripts/build_info.json")
    except zipfile.BadZipFile as exc:
        raise ReleaseError(f"not a valid zip bundle: {exc}") from exc
    if raw_version != raw_scripts_version:
        raise ReleaseError("bundle scripts/VERSION does not match the top-level VERSION")
    if raw_build != raw_scripts_build:
        raise ReleaseError("bundle scripts/build_info.json does not match the top-level build_info.json")
    try:
        bundle_version = raw_version.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ReleaseError("bundle VERSION is not valid UTF-8") from exc
    if bundle_version != version_text:
        raise ReleaseError(
            f"bundle VERSION {bundle_version!r} does not match manifest version {version_text!r}"
        )
    try:
        build_data = json.loads(raw_build.decode("utf-8"))
        build = versioning.BuildInfo.from_dict(build_data)
    except (UnicodeDecodeError, ValueError, versioning.VersionError) as exc:
        raise ReleaseError(f"bundle build_info.json is invalid: {exc}") from exc
    if str(build.version) != version_text:
        raise ReleaseError("bundle build_info.json version does not match the manifest")
    if build.channel != channel:
        raise ReleaseError("bundle build_info.json channel does not match the manifest")
    if build.state_schema != state_schema:
        raise ReleaseError("bundle build_info.json state_schema does not match the manifest")
    if build.build_kind != "release":
        raise ReleaseError("bundle build_info.json is not a release build")
    if build.built_at is not None:
        _validate_utc_timestamp(build.built_at, "bundle build_info.json built_at")


def cmd_manifest(args: argparse.Namespace) -> int:
    bundle_path = Path(args.bundle).resolve()
    version_text = _canonical_version(args.version)
    channel = _validate_channel_version(version_text, args.channel)
    state_schema = int(args.state_schema)
    files, size = _inspect_bundle_zip(bundle_path)
    _verify_bundle_identity(bundle_path, version_text, channel, state_schema)
    if args.bundle_url:
        bundle_url = args.bundle_url
    else:
        if args.base_url:
            base = args.base_url
        else:
            base = DEFAULT_GITHUB_DOWNLOAD_BASE.format(version=version_text)
        bundle_url = base.rstrip("/") + "/" + bundle_path.name
    try:
        updater.validate_https_url(bundle_url)
    except updater.UpdateError as exc:
        raise ReleaseError(f"bundle URL is invalid: {exc}") from exc
    min_app = _canonical_version(args.min_app) if args.min_app else None
    notes = ""
    if args.notes_file:
        notes = Path(args.notes_file).read_text(encoding="utf-8")
    elif args.notes is not None:
        notes = args.notes
    key_id = args.key_id or update_trust.CURRENT_SIGNING_KEY_ID
    if not _KEY_ID_RE.fullmatch(key_id):
        raise ReleaseError("key id contains invalid characters")
    published_at = _validate_utc_timestamp(
        args.published_at or _now_iso(), "--published-at"
    )
    payload = {
        "schema": updater.MANIFEST_SCHEMA,
        "version": version_text,
        "channel": channel,
        "state_schema": state_schema,
        "min_app": min_app,
        "published_at": published_at,
        "key_id": key_id,
        "bundle": {
            "url": bundle_url,
            "size": size,
            "sha256": _sha256_file(bundle_path),
            "files": files,
        },
        "notes": notes,
        "requires_admin": bool(args.requires_admin),
    }
    try:
        # Validate the document against the same strict schema the app uses.
        updater.Manifest.from_dict(payload, verified_key_id=key_id)
    except updater.UpdateError as exc:
        raise ReleaseError(f"generated manifest is invalid: {exc}") from exc
    out_path = (
        Path(args.out)
        if args.out
        else DEFAULT_RELEASE_DIR / f"{channel}.json"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"manifest: {out_path}")
    print(f"bundle url: {bundle_url}")
    return 0


def _validate_key_id(key_id: str) -> str:
    if not _KEY_ID_RE.fullmatch(key_id or ""):
        raise ReleaseError("key id must match [A-Za-z0-9._-]{1,64}")
    return key_id


def _resolve_signing_paths(args: argparse.Namespace) -> tuple[str, Path, Path | None]:
    key_id = _validate_key_id(
        getattr(args, "key_id", None) or update_trust.CURRENT_SIGNING_KEY_ID
    )
    signing_dir = (
        Path(args.signing_dir).expanduser()
        if getattr(args, "signing_dir", None)
        else DEFAULT_SIGNING_DIR
    )
    if getattr(args, "key", None):
        key_path = Path(args.key).expanduser()
    else:
        key_path = signing_dir / f"{key_id}.pem"
    key_path = key_path.resolve()
    if not key_path.is_file():
        raise ReleaseError(f"private key not found: {key_path}")
    if _inside_repo(key_path):
        raise ReleaseError(
            "refusing to use a private signing key stored inside the repository; "
            "keep it in ~/.switchback-signing or another directory outside the repo"
        )
    public_path: Path | None = None
    if getattr(args, "public_key", None):
        public_path = Path(args.public_key).expanduser().resolve()
    else:
        candidates = [
            signing_dir / f"{key_id}.pub.pem",
            key_path.with_name(f"{key_path.stem}.pub.pem"),
        ]
        for sibling in candidates:
            if sibling.is_file():
                public_path = sibling.resolve()
                break
    return key_id, key_path, public_path


def _openssl_sign(key_path: Path, data: bytes) -> bytes:
    try:
        res = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
            input=data,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ReleaseError("openssl was not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise ReleaseError("openssl signing timed out") from exc
    if res.returncode != 0 or not res.stdout:
        detail = (res.stderr or b"").decode("utf-8", errors="replace").strip()
        raise ReleaseError(f"openssl signing failed: {detail or res.returncode}")
    return res.stdout


def _verification_keys(
    key_id: str,
    public_path: Path | None,
    *,
    allow_embedded: bool = True,
) -> dict[str, str]:
    if public_path is not None:
        if not public_path.is_file():
            raise ReleaseError(f"public key not found: {public_path}")
        return {key_id: public_path.read_text(encoding="utf-8")}
    if allow_embedded and key_id in update_trust.UPDATE_PUBLIC_KEYS:
        return {key_id: update_trust.UPDATE_PUBLIC_KEYS[key_id]}
    raise ReleaseError(
        f"no public key found for {key_id!r}; pass --public-key or place {key_id}.pub.pem "
        "next to the private key"
    )


def _sign_and_verify(
    data: bytes,
    key_id: str,
    key_path: Path,
    public_path: Path | None,
    *,
    raw: bool,
    embedded_only: bool = False,
) -> bytes:
    signature = _openssl_sign(key_path, data)
    if embedded_only:
        if key_id not in update_trust.UPDATE_PUBLIC_KEYS:
            raise ReleaseError(
                f"key {key_id!r} is not embedded in update_trust.UPDATE_PUBLIC_KEYS"
            )
        keys = {key_id: update_trust.UPDATE_PUBLIC_KEYS[key_id]}
    else:
        keys = _verification_keys(
            key_id, public_path, allow_embedded=not raw
        )
    try:
        if raw:
            updater.verify_manifest_signature(
                data, signature, public_keys=keys, expected_key_id=key_id
            )
        else:
            manifest, verified_key = updater.verify_and_parse_manifest(
                data, signature, public_keys=keys, expected_key_id=key_id
            )
            if verified_key != key_id or manifest.key_id != key_id:
                raise ReleaseError("manifest key_id does not match the signing key")
    except updater.UpdateError as exc:
        raise ReleaseError(
            f"signature verification with the selected public key failed: {exc}"
        ) from exc
    return signature


def cmd_sign(args: argparse.Namespace) -> int:
    input_path = Path(args.input).resolve()
    if not input_path.is_file():
        raise ReleaseError(f"input file not found: {input_path}")
    data = input_path.read_bytes()
    key_id, key_path, public_path = _resolve_signing_paths(args)
    if not args.raw:
        try:
            updater.Manifest.from_dict(json.loads(data.decode("utf-8")))
        except Exception as exc:
            raise ReleaseError(f"input is not a valid manifest JSON: {exc}") from exc
    signature = _sign_and_verify(
        data,
        key_id,
        key_path,
        public_path,
        raw=bool(args.raw),
        embedded_only=bool(args.use_embedded_key),
    )
    out_path = (
        Path(args.out).resolve()
        if args.out
        else input_path.with_name(input_path.name + ".sig")
    )
    out_path.write_bytes(signature)
    print(f"signed by {key_id}: {out_path} ({len(signature)} bytes)")
    return 0


def cmd_checksums(args: argparse.Namespace) -> int:
    files = [Path(item).resolve() for item in args.files]
    if not files:
        raise ReleaseError("at least one file is required")
    for path in files:
        if not path.is_file():
            raise ReleaseError(f"file not found: {path}")
    lines = []
    for path in sorted(files, key=lambda item: item.name):
        lines.append(f"{_sha256_file(path)}  {path.name}")
    out_path = (
        Path(args.out).resolve()
        if args.out
        else files[0].parent / "SHA256SUMS"
    )
    text = "\n".join(lines) + "\n"
    out_path.write_text(text, encoding="utf-8", newline="\n")
    print(f"checksums: {out_path}")
    if args.key_id or args.key:
        key_id, key_path, public_path = _resolve_signing_paths(args)
        data = out_path.read_bytes()
        signature = _sign_and_verify(
            data,
            key_id,
            key_path,
            public_path,
            raw=True,
            embedded_only=bool(args.use_embedded_key),
        )
        sig_path = out_path.with_name(out_path.name + ".sig")
        sig_path.write_bytes(signature)
        print(f"checksums signature: {sig_path} ({key_id})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).resolve()
    sig_path = Path(args.sig).resolve() if args.sig else Path(str(manifest_path) + ".sig")
    if not manifest_path.is_file():
        raise ReleaseError(f"manifest not found: {manifest_path}")
    if not sig_path.is_file():
        raise ReleaseError(f"signature not found: {sig_path}")
    raw = manifest_path.read_bytes()
    sig = sig_path.read_bytes()
    keys = None
    expected_key_id = None
    if args.public_key:
        if not args.key_id:
            raise ReleaseError("--key-id is required together with --public-key")
        expected_key_id = _validate_key_id(args.key_id)
        keys = {expected_key_id: Path(args.public_key).read_text(encoding="utf-8")}
    elif args.key_id:
        expected_key_id = _validate_key_id(args.key_id)
    try:
        manifest, key_id = updater.verify_and_parse_manifest(
            raw, sig, public_keys=keys, expected_key_id=expected_key_id
        )
    except updater.UpdateError as exc:
        raise ReleaseError(f"verification failed: {exc}") from exc
    print(
        f"OK: {manifest.version_text} ({manifest.channel}) signed by {key_id}, "
        f"{len(manifest.bundle.files)} files"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_bundle = sub.add_parser("bundle", help="create a signed-release zip bundle")
    p_bundle.add_argument("--version", default=None)
    p_bundle.add_argument("--channel", default="stable", choices=versioning.CHANNELS)
    p_bundle.add_argument(
        "--exe",
        default=None,
        help="release Switchback.exe (default: dist/release/Switchback.exe)",
    )
    p_bundle.add_argument("--src-dir", default=None)
    p_bundle.add_argument("--state-schema", type=int, default=versioning.CURRENT_STATE_SCHEMA)
    p_bundle.add_argument("--out", default=None)
    p_bundle.add_argument("--commit", default=None)
    p_bundle.add_argument("--built-at", default=None)
    p_bundle.set_defaults(func=cmd_bundle)

    p_manifest = sub.add_parser("manifest", help="write a channel manifest for a bundle zip")
    p_manifest.add_argument("--bundle", required=True)
    p_manifest.add_argument("--version", required=True)
    p_manifest.add_argument("--channel", required=True, choices=versioning.CHANNELS)
    p_manifest.add_argument("--state-schema", type=int, default=versioning.CURRENT_STATE_SCHEMA)
    p_manifest.add_argument("--min-app", default=None)
    p_manifest.add_argument("--base-url", default=None)
    p_manifest.add_argument("--bundle-url", default=None)
    p_manifest.add_argument("--notes", default=None)
    p_manifest.add_argument("--notes-file", default=None)
    p_manifest.add_argument("--requires-admin", action="store_true")
    p_manifest.add_argument("--published-at", default=None)
    p_manifest.add_argument("--key-id", default=update_trust.CURRENT_SIGNING_KEY_ID)
    p_manifest.add_argument("--out", default=None)
    p_manifest.set_defaults(func=cmd_manifest)

    p_sign = sub.add_parser("sign", help="sign a manifest or raw file with OpenSSL")
    p_sign.add_argument("--input", required=True)
    p_sign.add_argument("--out", default=None)
    p_sign.add_argument("--key-id", default=None)
    p_sign.add_argument("--key", default=None)
    p_sign.add_argument("--public-key", default=None)
    p_sign.add_argument("--signing-dir", default=None)
    p_sign.add_argument("--raw", action="store_true", help="sign arbitrary bytes (e.g. SHA256SUMS)")
    p_sign.add_argument(
        "--use-embedded-key",
        action="store_true",
        help="verify with the public key embedded in update_trust.py (real releases)",
    )
    p_sign.set_defaults(func=cmd_sign)

    p_checksums = sub.add_parser("checksums", help="write SHA256SUMS (and optional signature)")
    p_checksums.add_argument("--files", nargs="+", required=True)
    p_checksums.add_argument("--out", default=None)
    p_checksums.add_argument("--key-id", default=None)
    p_checksums.add_argument("--key", default=None)
    p_checksums.add_argument("--public-key", default=None)
    p_checksums.add_argument("--signing-dir", default=None)
    p_checksums.add_argument("--use-embedded-key", action="store_true")
    p_checksums.set_defaults(func=cmd_checksums)

    p_verify = sub.add_parser("verify", help="verify a manifest signature")
    p_verify.add_argument("--manifest", required=True)
    p_verify.add_argument("--sig", default=None)
    p_verify.add_argument("--key-id", default=None)
    p_verify.add_argument("--public-key", default=None)
    p_verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ReleaseError as exc:
        print(f"release_tool: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
