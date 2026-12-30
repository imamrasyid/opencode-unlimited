"""Shared fixtures for updater and release-tool tests.

Everything here is synthetic and lives in temporary directories. The RSA key
is a throwaway 2048-bit test key; it is never embedded in the app.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[1]
for _dir in (ROOT / "src", ROOT / "scripts"):
    if str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

import updater  # noqa: E402
import versioning  # noqa: E402

TEST_KEY_ID = "sb-test"
TEST_N = int(
    "b465dd8a0469c713844802b5150da7c9bb2af4119831fdfc34caf00c59b5c88d"
    "266dc02866a3eb71eb31f4ff133f07e2e19691726b64a9b232adbe9b0d71a7f7"
    "62e4a08a1a4ca2528ef231c12c75fd8371b23957a48aa63b1333cd09e025b851c"
    "bb00c6ac08171706ca0dbd1c54db38499e01e36d16515dff39afb9ad8eb2ea27"
    "4b26bcf8179894e4c7c57f8e20da1871eee1488ee28c8554a6fd7653f067018e"
    "13ae84cfa15f64f36b22cf45180e3dc492e2af37e55d249bf266937d326912fd"
    "3027b49fb4e4115d547cb3c53be420d0db2527af036b42046884604bcb4bbdd1"
    "7a47272c33cf7017aae494bdab23810d5e776c278e79972cc3b248b9c914889",
    16,
)
TEST_E = 65537
TEST_D = int(
    "1138c2500940d1e4fe956350c73c40fee4b3e28e05720c55b5f283bd22195516"
    "888b24b396ace26ec32dc73e4ca79148ab11953c0f9d9207b587d9b0f2b51d7c"
    "640000857ea23f42d36bb2ad46e1d2bc682fc402a66e28156ead5ccf2b0b5ecf"
    "cc3ab7ccbf28fc5be7bae9915a9d22dcaf55f27c783c06bd1504002e15b44a04"
    "c63e8489ebea8ca0d0bec6912bb0ea54dc66d18cd722ce8cd352fa4936d159c5"
    "f1ede4d32470e6bd27a9d41719d1295edfad7ecedc8293b425fef7ddbc2cecc4"
    "7700c2a38e1612aa871e72db31936ac38c3d9010d7a952481eed91d87c64c32d"
    "dac7170a82bdb1bf9c6444c26a3abe0f804ac9d2de6e2ee4462b3f6901a8c169",
    16,
)
TEST_PUBLIC_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtGXdigRpxxOESAK1FQ2n
ybsq9BGYMf38NMrwDFm1yI0mbcAoZqPrcesx9P8TPwfi4ZaRcmtkqbIyrb6bDXGn
92LkoIoaTKJSjvIxwSx1/YNxsjlXpIqmOxMzzQngJbhRy7AMasCBcXBsoNvRxU2z
hJngHjbRZRXf85r7mtjrLqJ0smvPgXmJTkx8V/jiDaGHHu4UiO4oyFVKb9dlPwZw
GOE66Ez6FfZPNrIs9FGA49xJLirzflXSSb8maTfTJpEv0wJ7SftOQRXVR8s8U75C
DQ2yUnrwNrQgRohGBLy0u90XpHJywzz3AXquSUvasjgQ1ed2wnjnmXLMOySLnJFI
iQIDAQAB
-----END PUBLIC KEY-----
"""
TEST_KEYS = {TEST_KEY_ID: TEST_PUBLIC_PEM}
TEST_SIGNING_CERT = "test-only"

OLD_EXE = b"OLD-EXE-6.0.0"
NEW_EXE = b"NEW-EXE-6.0.1"
PKCS1_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rsa_sign_sha256(data: bytes) -> bytes:
    """PKCS#1 v1.5 SHA-256 signature with the throwaway test key."""
    key_size = (TEST_N.bit_length() + 7) // 8
    digest = hashlib.sha256(data).digest()
    tail = PKCS1_SHA256_PREFIX + digest
    block = b"\x00\x01" + (b"\xff" * (key_size - len(tail) - 3)) + b"\x00" + tail
    value = int.from_bytes(block, "big")
    signature = pow(value, TEST_D, TEST_N).to_bytes(key_size, "big")
    assert pow(int.from_bytes(signature, "big"), TEST_E, TEST_N) == value
    return signature


def zip_info(name: str, mode: int = 0o100644) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = mode << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def bundle_entries(
    version: str = "6.0.1",
    channel: str = "stable",
    state_schema: int = 1,
    *,
    exe_bytes: bytes = NEW_EXE,
    scripts_version: str | None = None,
    build_info_override: Mapping[str, Any] | None = None,
    script_overrides: Mapping[str, bytes] | None = None,
) -> dict[str, bytes]:
    build = {"version": version, "channel": channel, "state_schema": state_schema}
    if build_info_override:
        build.update(dict(build_info_override))
    version_bytes = f"{version}\n".encode("utf-8")
    scripts_version_bytes = f"{scripts_version or version}\n".encode("utf-8")
    build_bytes = (json.dumps(build, indent=2) + "\n").encode("utf-8")
    entries: dict[str, bytes] = {
        "Switchback.exe": exe_bytes,
        "VERSION": version_bytes,
        "build_info.json": build_bytes,
        "scripts/VERSION": scripts_version_bytes,
        "scripts/build_info.json": build_bytes,
        "scripts/ouc_common.py": b"# common\n",
        "scripts/versioning.py": b"# versioning\n",
        "scripts/update_trust.py": b"# trust\n",
        "scripts/updater.py": b"# updater\n",
    }
    if script_overrides:
        for name, data in script_overrides.items():
            entries[name] = data
    return entries


def file_records(entries: Mapping[str, bytes]) -> list[dict[str, Any]]:
    return [
        {"path": path, "size": len(data), "sha256": sha256_hex(data)}
        for path, data in sorted(entries.items())
    ]


def write_zip(
    zip_path: Path,
    entries: Mapping[str, bytes],
    extra_infos: Iterable[tuple[zipfile.ZipInfo, bytes]] = (),
) -> Path:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(entries.items()):
            zf.writestr(zip_info(name), data)
        for info, data in extra_infos:
            zf.writestr(info, data)
    return zip_path


def make_release(
    tmp: Path | str,
    *,
    version: str = "6.0.1",
    channel: str = "stable",
    state_schema: int = 1,
    min_app: str | None = None,
    notes: str = "Test release notes",
    requires_admin: bool = False,
    key_id: str = TEST_KEY_ID,
    bundle_url: str | None = None,
    zip_entries: Mapping[str, bytes] | None = None,
    extra_infos: Iterable[tuple[zipfile.ZipInfo, bytes]] = (),
    manifest_files: list[dict[str, Any]] | None = None,
    manifest_mutator: Callable[[dict[str, Any]], None] | None = None,
    published_at: str | None = "2026-01-02T03:04:05Z",
    bundle_path: Path | None = None,
) -> SimpleNamespace:
    tmp = Path(tmp)
    entries = dict(zip_entries) if zip_entries is not None else bundle_entries(
        version, channel, state_schema
    )
    if bundle_path is None:
        bundle_path = tmp / f"Switchback-{version}-win64.zip"
        write_zip(bundle_path, entries, extra_infos)
    bundle_bytes = bundle_path.read_bytes()
    files = manifest_files if manifest_files is not None else file_records(entries)
    url = bundle_url or f"https://updates.example.test/Switchback-{version}-win64.zip"
    manifest: dict[str, Any] = {
        "schema": 1,
        "version": version,
        "channel": channel,
        "state_schema": state_schema,
        "min_app": min_app,
        "published_at": published_at,
        "key_id": key_id,
        "bundle": {
            "url": url,
            "size": len(bundle_bytes),
            "sha256": sha256_hex(bundle_bytes),
            "files": files,
        },
        "notes": notes,
        "requires_admin": requires_admin,
    }
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    raw = json.dumps(manifest, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signature = rsa_sign_sha256(raw)
    return SimpleNamespace(
        manifest=manifest,
        raw=raw,
        sig=signature,
        zip_path=bundle_path,
        zip_bytes=bundle_bytes,
        files=files,
        version=version,
        channel=channel,
        key_id=key_id,
    )


def make_fetch(
    release: SimpleNamespace,
    *,
    calls: list[str] | None = None,
    channel: str | None = None,
) -> Callable[[str, int], bytes]:
    target_channel = channel or release.channel

    def fetch(url: str, max_bytes: int) -> bytes:
        if calls is not None:
            calls.append(url)
        if url.endswith(f"/{target_channel}.json"):
            return release.raw
        if url.endswith(f"/{target_channel}.json.sig"):
            return release.sig
        raise updater.UpdateError(f"unexpected fetch URL: {url}")

    return fetch


def check_from_release(
    paths: updater.UpdatePaths,
    release: SimpleNamespace,
    *,
    channel: str | None = None,
    installed_version: str = "6.0.0",
    persist: bool = True,
    fetch_calls: list[str] | None = None,
    base_url: str = "https://updates.example.test/rel",
) -> updater.UpdateCheck:
    return updater.check_for_update(
        channel=channel or release.channel,
        base_url=base_url,
        installed_version=installed_version,
        paths=paths,
        public_keys=TEST_KEYS,
        fetch=make_fetch(release, calls=fetch_calls, channel=channel or release.channel),
        persist=persist,
    )


def fake_download(release: SimpleNamespace, *, written: bytes | None = None):
    def download(url, dest, max_bytes, *, timeout=None, expected_size=None, progress=None):
        data = release.zip_bytes if written is None else written
        Path(dest).write_bytes(data)
        if progress is not None:
            progress(len(data))
        return len(data)

    return download


def stage_from_release(
    paths: updater.UpdatePaths,
    release: SimpleNamespace,
    *,
    channel: str | None = None,
    installed_version: str = "6.0.0",
) -> dict[str, Any]:
    check = check_from_release(
        paths, release, channel=channel, installed_version=installed_version
    )
    return updater.stage_update(
        check,
        paths=paths,
        installed_version=installed_version,
        channel=channel or release.channel,
        public_keys=TEST_KEYS,
        download=fake_download(release),
    )


def make_install(tmp: Path | str) -> SimpleNamespace:
    root = Path(tmp)
    dest = root / "dest"
    lane = root / "lane"
    dest.mkdir(parents=True, exist_ok=True)
    lane.mkdir(parents=True, exist_ok=True)
    (dest / "Switchback.exe").write_bytes(OLD_EXE)
    (dest / "VERSION").write_text("6.0.0\n", encoding="utf-8", newline="\n")
    old_build = {"version": "6.0.0", "channel": "stable", "state_schema": 1}
    build_text = json.dumps(old_build, indent=2) + "\n"
    (dest / "build_info.json").write_text(build_text, encoding="utf-8", newline="\n")
    scripts = dest / "scripts"
    scripts.mkdir(exist_ok=True)
    (scripts / "VERSION").write_text("6.0.0\n", encoding="utf-8", newline="\n")
    (scripts / "build_info.json").write_text(build_text, encoding="utf-8", newline="\n")
    (scripts / "ouc_common.py").write_bytes(b"# old common\n")
    (scripts / "versioning.py").write_bytes(b"# old versioning\n")
    (scripts / "update_trust.py").write_bytes(b"# old trust\n")
    (scripts / "updater.py").write_bytes(b"# old updater\n")
    (scripts / "old_only.py").write_bytes(b"# only in the old install\n")
    versioning.record_installed_info(
        version="6.0.0",
        channel="stable",
        state_schema=1,
        executable=dest / "Switchback.exe",
        executable_sha256=sha256_hex(OLD_EXE),
        source="test",
        installed_at=1700000000,
        path=dest / "installed.json",
    )
    paths = updater.UpdatePaths(dest_dir=dest, lane_dir=lane)
    return SimpleNamespace(
        paths=paths,
        dest=dest,
        lane=lane,
        scripts=scripts,
        old_installed_bytes=(dest / "installed.json").read_bytes(),
    )


def snapshot_tree(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for current, _dirs, names in os.walk(root):
        for name in names:
            path = Path(current) / name
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


class FakeResponse:
    def __init__(
        self,
        chunks: Iterable[bytes],
        headers: Mapping[str, str] | None = None,
        *,
        status: int = 200,
        url: str = "https://example.test/file",
    ) -> None:
        self._chunks = [bytes(chunk) for chunk in chunks]
        self.headers = dict(headers or {})
        self.status = status
        self._url = url
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        if not self._chunks:
            return b""
        chunk = self._chunks[0]
        if size is None or size < 0 or size >= len(chunk):
            self._chunks.pop(0)
            return chunk
        self._chunks[0] = chunk[size:]
        return chunk[:size]

    def geturl(self) -> str:
        return self._url

    def close(self) -> None:
        self.closed = True


def temp_dir(test: Any) -> Path:
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    return Path(tmp.name)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
