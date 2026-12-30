"""Tests for the offline release/signing tool."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest
import warnings
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "src", ROOT / "scripts", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import updater_fixtures as fx
from updater_fixtures import TEST_KEY_ID, TEST_PUBLIC_PEM

import release_tool
import update_trust
import updater
import versioning


def run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = release_tool.main(argv)
    return rc, out.getvalue(), err.getvalue()


class ReleaseToolTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.src = self.tmp / "src"
        self.src.mkdir()
        (self.src / "avatar_ui.py").write_text(
            '_WORKER_FILES = (\n    "ouc_common.py",\n)\n', encoding="utf-8"
        )
        for name in ("ouc_common.py", "versioning.py", "update_trust.py", "updater.py"):
            (self.src / name).write_text(f"# {name}\n", encoding="utf-8", newline="\n")
        self.exe = self.tmp / "Switchback.exe"
        self.exe.write_bytes(b"MZ-fake-switchback-exe")

    def make_bundle(
        self,
        *,
        version: str = "6.0.1",
        channel: str = "stable",
        name: str | None = None,
        state_schema: int | None = None,
    ) -> Path:
        out = self.tmp / (name or f"Switchback-{version}-win64.zip")
        argv = [
            "bundle",
            "--version", version,
            "--channel", channel,
            "--exe", str(self.exe),
            "--src-dir", str(self.src),
            "--out", str(out),
            "--commit", "abc123",
            "--built-at", "2026-01-02T03:04:05Z",
        ]
        if state_schema is not None:
            argv += ["--state-schema", str(state_schema)]
        rc, _out, err = run_main(argv)
        self.assertEqual(rc, 0, err)
        return out

    def make_manifest(
        self,
        bundle: Path,
        *,
        version: str = "6.0.1",
        channel: str = "stable",
        key_id: str = TEST_KEY_ID,
        out: Path | None = None,
        extra: list[str] | None = None,
    ) -> Path:
        target = out or (self.tmp / f"{channel}.json")
        argv = [
            "manifest",
            "--bundle", str(bundle),
            "--version", version,
            "--channel", channel,
            "--key-id", key_id,
            "--out", str(target),
            "--published-at", "2026-01-02T03:04:05Z",
        ]
        if extra:
            argv.extend(extra)
        rc, _out, err = run_main(argv)
        self.assertEqual(rc, 0, err)
        return target


class BundleAndManifestTests(ReleaseToolTestBase):
    def test_worker_script_files_reads_worker_tuple_and_adds_updater_modules(self) -> None:
        names = release_tool._worker_script_files(self.src)
        self.assertEqual(
            names,
            ["ouc_common.py", "versioning.py", "update_trust.py", "updater.py"],
        )
        (self.src / "avatar_ui.py").write_text(
            '_WORKER_FILES = ("versioning.py", "ouc_common.py")\n', encoding="utf-8"
        )
        self.assertEqual(
            release_tool._worker_script_files(self.src),
            ["versioning.py", "ouc_common.py", "update_trust.py", "updater.py"],
        )

    def test_worker_script_files_errors(self) -> None:
        missing_avatar = self.tmp / "empty-src"
        missing_avatar.mkdir()
        with self.assertRaises(release_tool.ReleaseError):
            release_tool._worker_script_files(missing_avatar)

        (self.src / "avatar_ui.py").write_text("X = 1\n", encoding="utf-8")
        with self.assertRaises(release_tool.ReleaseError) as ctx:
            release_tool._worker_script_files(self.src)
        self.assertIn("_WORKER_FILES was not found", str(ctx.exception))

        (self.src / "avatar_ui.py").write_text(
            "_WORKER_FILES = list(('ouc_common.py',))\n", encoding="utf-8"
        )
        with self.assertRaises(release_tool.ReleaseError) as ctx:
            release_tool._worker_script_files(self.src)
        self.assertIn("literal tuple", str(ctx.exception))

        (self.src / "avatar_ui.py").write_text(
            '_WORKER_FILES = ("missing_worker.py",)\n', encoding="utf-8"
        )
        with self.assertRaises(release_tool.ReleaseError) as ctx:
            release_tool._worker_script_files(self.src)
        self.assertIn("listed for the bundle is missing", str(ctx.exception))

    def test_bundle_packages_exe_scripts_and_build_metadata(self) -> None:
        bundle = self.make_bundle()
        self.assertTrue(bundle.is_file())
        with zipfile.ZipFile(bundle, "r") as zf:
            names = zf.namelist()
            self.assertEqual(names, sorted(names))
            self.assertEqual(
                set(names),
                {
                    "Switchback.exe",
                    "VERSION",
                    "build_info.json",
                    "scripts/VERSION",
                    "scripts/build_info.json",
                    "scripts/ouc_common.py",
                    "scripts/versioning.py",
                    "scripts/update_trust.py",
                    "scripts/updater.py",
                },
            )
            self.assertEqual(zf.read("Switchback.exe"), b"MZ-fake-switchback-exe")
            self.assertEqual(zf.read("VERSION"), b"6.0.1\n")
            self.assertEqual(zf.read("scripts/VERSION"), b"6.0.1\n")
            self.assertEqual(zf.read("build_info.json"), zf.read("scripts/build_info.json"))
            build = json.loads(zf.read("build_info.json").decode("utf-8"))
            self.assertEqual(
                build,
                {
                    "version": "6.0.1",
                    "channel": "stable",
                    "state_schema": 1,
                    "build_kind": "release",
                    "built_at": "2026-01-02T03:04:05Z",
                    "git_commit": "abc123",
                },
            )
            self.assertEqual(zf.read("scripts/updater.py"), b"# updater.py\n")

        beta = self.make_bundle(
            version="6.1.0-beta.1", channel="beta", state_schema=2
        )
        with zipfile.ZipFile(beta, "r") as zf:
            build = json.loads(zf.read("build_info.json").decode("utf-8"))
            self.assertEqual(build["version"], "6.1.0-beta.1")
            self.assertEqual(build["channel"], "beta")
            self.assertEqual(build["state_schema"], 2)
            self.assertEqual(
                json.loads(zf.read("scripts/build_info.json").decode("utf-8")), build
            )

    def test_bundle_rejects_channel_version_mismatch_and_bad_inputs(self) -> None:
        out = self.tmp / "out.zip"
        base = [
            "bundle",
            "--exe", str(self.exe),
            "--src-dir", str(self.src),
            "--out", str(out),
        ]
        cases = {
            "stable-with-beta": ["--version", "6.1.0-beta.1", "--channel", "stable"],
            "beta-with-stable": ["--version", "6.1.0", "--channel", "beta"],
            "beta-with-rc": ["--version", "6.1.0-rc.1", "--channel", "beta"],
            "invalid-version": ["--version", "v6.1.0", "--channel", "stable"],
            "bad-schema": [
                "--version", "6.1.0", "--channel", "stable", "--state-schema", "0",
            ],
        }
        for name, extra in cases.items():
            with self.subTest(case=name):
                rc, _out, err = run_main(base + extra)
                self.assertEqual(rc, 1)
                self.assertIn("release_tool:", err)
                self.assertFalse(out.exists())

        missing_exe = self.tmp / "missing.exe"
        rc, _out, err = run_main([
            "bundle", "--version", "6.0.1", "--channel", "stable",
            "--exe", str(missing_exe), "--src-dir", str(self.src), "--out", str(out),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("built executable not found", err)
        self.assertIsNone(release_tool._git_commit(self.tmp))

    def test_rejects_non_utc_timestamps(self) -> None:
        out = self.tmp / "bad-built.zip"
        base = [
            "bundle", "--version", "6.1.0", "--channel", "stable",
            "--exe", str(self.exe), "--src-dir", str(self.src), "--out", str(out),
        ]
        rc, _out, err = run_main(base + ["--built-at", "12/30/2026 03:44:33"])
        self.assertEqual(rc, 1)
        self.assertIn("--built-at must be an ISO-8601 UTC timestamp", err)
        self.assertFalse(out.exists())

        rc, _out, err = run_main(base + ["--built-at", "2026-13-40T03:04:05Z"])
        self.assertEqual(rc, 1)
        self.assertIn("--built-at is not a valid timestamp", err)
        self.assertFalse(out.exists())

        bundle = self.make_bundle()
        manifest_out = self.tmp / "bad-manifest.json"
        rc, _out, err = run_main([
            "manifest", "--bundle", str(bundle), "--version", "6.0.1",
            "--channel", "stable", "--key-id", TEST_KEY_ID,
            "--published-at", "12/30/2026 03:44:33", "--out", str(manifest_out),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("--published-at must be an ISO-8601 UTC timestamp", err)
        self.assertFalse(manifest_out.exists())

    def test_manifest_reports_bundle_files_and_default_urls(self) -> None:
        bundle = self.make_bundle()
        manifest_path = self.make_manifest(bundle)
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], 1)
        self.assertEqual(data["version"], "6.0.1")
        self.assertEqual(data["channel"], "stable")
        self.assertEqual(data["state_schema"], 1)
        self.assertIsNone(data["min_app"])
        self.assertEqual(data["key_id"], TEST_KEY_ID)
        self.assertEqual(data["published_at"], "2026-01-02T03:04:05Z")
        self.assertFalse(data["requires_admin"])
        self.assertEqual(data["notes"], "")
        self.assertEqual(
            data["bundle"]["url"],
            "https://github.com/imamrasyid/opencode-unlimited/releases/download/"
            "v6.0.1/Switchback-6.0.1-win64.zip",
        )
        self.assertEqual(data["bundle"]["size"], bundle.stat().st_size)
        self.assertEqual(data["bundle"]["sha256"], versioning.file_sha256(bundle))
        self.assertEqual(len(data["bundle"]["files"]), 9)
        self.assertEqual(
            [item["path"] for item in data["bundle"]["files"]],
            sorted(item["path"] for item in data["bundle"]["files"]),
        )
        parsed = updater.Manifest.from_dict(data, verified_key_id=TEST_KEY_ID)
        self.assertEqual(parsed.version_text, "6.0.1")

        notes_file = self.tmp / "notes.md"
        notes_file.write_text("Line one\nLine two\n", encoding="utf-8")
        custom_out = self.tmp / "custom-manifest.json"
        rc, _out, err = run_main([
            "manifest", "--bundle", str(bundle), "--version", "6.0.1",
            "--channel", "stable", "--key-id", TEST_KEY_ID,
            "--out", str(custom_out),
            "--base-url", "https://downloads.example.test/v6.0.1/",
            "--min-app", "6.0.0",
            "--requires-admin",
            "--notes-file", str(notes_file),
        ])
        self.assertEqual(rc, 0, err)
        custom = json.loads(custom_out.read_text(encoding="utf-8"))
        self.assertEqual(
            custom["bundle"]["url"],
            "https://downloads.example.test/v6.0.1/Switchback-6.0.1-win64.zip",
        )
        self.assertEqual(custom["min_app"], "6.0.0")
        self.assertTrue(custom["requires_admin"])
        self.assertEqual(custom["notes"], "Line one\nLine two\n")
        updater.Manifest.from_dict(custom, verified_key_id=TEST_KEY_ID)

        explicit_out = self.tmp / "explicit.json"
        rc, _out, err = run_main([
            "manifest", "--bundle", str(bundle), "--version", "6.0.1",
            "--channel", "stable", "--key-id", TEST_KEY_ID,
            "--out", str(explicit_out),
            "--bundle-url", "https://cdn.example.test/custom.zip",
            "--notes", "inline notes",
        ])
        self.assertEqual(rc, 0, err)
        explicit = json.loads(explicit_out.read_text(encoding="utf-8"))
        self.assertEqual(explicit["bundle"]["url"], "https://cdn.example.test/custom.zip")
        self.assertEqual(explicit["notes"], "inline notes")

    def test_manifest_rejects_bad_urls_versions_and_bundles(self) -> None:
        bundle = self.make_bundle()
        out = self.tmp / "bad.json"
        cases = [
            (
                "http-url",
                [
                    "manifest", "--bundle", str(bundle), "--version", "6.0.1",
                    "--channel", "stable", "--out", str(out),
                    "--bundle-url", "http://insecure.example.test/x.zip",
                ],
                "bundle URL is invalid",
            ),
            (
                "channel-mismatch",
                [
                    "manifest", "--bundle", str(bundle), "--version", "6.1.0",
                    "--channel", "beta", "--out", str(out),
                ],
                "not a beta version",
            ),
            (
                "missing-bundle",
                [
                    "manifest", "--bundle", str(self.tmp / "nope.zip"),
                    "--version", "6.0.1", "--channel", "stable", "--out", str(out),
                ],
                "bundle not found",
            ),
            (
                "bad-key-id",
                [
                    "manifest", "--bundle", str(bundle), "--version", "6.0.1",
                    "--channel", "stable", "--key-id", "bad id!", "--out", str(out),
                ],
                "key id contains invalid characters",
            ),
        ]
        for name, argv, needle in cases:
            with self.subTest(case=name):
                rc, _out, err = run_main(argv)
                self.assertEqual(rc, 1)
                self.assertIn(needle, err)
                self.assertFalse(out.exists())

    def test_manifest_rejects_non_release_or_mismatched_bundle_identity(self) -> None:
        out = self.tmp / "identity.json"
        cases = {
            "dev-build": (
                fx.bundle_entries("6.0.1", build_info_override={"build_kind": "dev"}),
                "not a release build",
            ),
            "version-mismatch": (
                fx.bundle_entries("6.0.1"),
                "does not match manifest version",
            ),
            "channel-mismatch": (
                fx.bundle_entries("6.0.1", channel="beta"),
                "channel does not match",
            ),
            "schema-mismatch": (
                fx.bundle_entries("6.0.1", state_schema=2),
                "state_schema does not match",
            ),
            "scripts-version-mismatch": (
                fx.bundle_entries("6.0.1", scripts_version="6.0.0"),
                "scripts/VERSION does not match",
            ),
            "scripts-build-mismatch": (
                fx.bundle_entries("6.0.1"),
                "scripts/build_info.json does not match",
            ),
            "bad-built-at": (
                fx.bundle_entries(
                    "6.0.1",
                    build_info_override={"built_at": "12/30/2026 03:44:33"},
                ),
                "ISO-8601 UTC timestamp",
            ),
        }
        for name, (entries, needle) in cases.items():
            with self.subTest(case=name):
                if name == "version-mismatch":
                    entries = dict(entries)
                    entries["VERSION"] = b"6.0.2\n"
                    entries["scripts/VERSION"] = b"6.0.2\n"
                if name == "scripts-build-mismatch":
                    entries = dict(entries)
                    entries["scripts/build_info.json"] = (
                        b'{"version":"6.0.1","channel":"beta","state_schema":1,'
                        b'"build_kind":"release"}\n'
                    )
                zip_path = self.tmp / f"identity-{name}.zip"
                fx.write_zip(zip_path, entries)
                rc, _out, err = run_main([
                    "manifest", "--bundle", str(zip_path), "--version", "6.0.1",
                    "--channel", "stable", "--key-id", TEST_KEY_ID,
                    "--out", str(out),
                ])
                self.assertEqual(rc, 1)
                self.assertIn(needle, err)
                self.assertFalse(out.exists())

    def test_inspect_bundle_rejects_unsafe_or_incomplete_zips(self) -> None:
        good = self.make_bundle()
        files, size = release_tool._inspect_bundle_zip(good)
        self.assertEqual(size, good.stat().st_size)
        self.assertEqual(len(files), 9)

        def make_zip(name: str, writer) -> Path:
            path = self.tmp / f"{name}.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                writer(zf)
            return path

        def write_required(zf) -> None:
            entries = fx.bundle_entries("6.0.1")
            for entry_name, data in entries.items():
                zf.writestr(entry_name, data)

        cases: list[tuple[str, Path, str]] = []
        cases.append((
            "incomplete",
            make_zip("incomplete", lambda zf: zf.writestr("Switchback.exe", b"x")),
            "missing required files",
        ))
        cases.append((
            "unsafe",
            make_zip("unsafe", lambda zf: zf.writestr("../evil.txt", b"x")),
            "unsafe zip entry",
        ))
        cases.append((
            "symlink",
            make_zip(
                "symlink",
                lambda zf: (
                    write_required(zf),
                    zf.writestr(fx.zip_info("scripts/link.py", mode=0o120777), b"x"),
                ),
            ),
            "not a regular file",
        ))

        def write_duplicate(zf) -> None:
            write_required(zf)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                zf.writestr("scripts/extra.py", b"a")
                zf.writestr("scripts/EXTRA.py", b"b")

        cases.append((
            "duplicate",
            make_zip("duplicate", write_duplicate),
            "duplicate zip entry",
        ))

        bz2 = self.tmp / "bzip2.zip"
        with zipfile.ZipFile(bz2, "w", compression=zipfile.ZIP_BZIP2) as zf:
            zf.writestr("Switchback.exe", b"x")
        cases.append(("bzip2", bz2, "unsupported compression"))

        encrypted_zip = make_zip("encrypted", write_required)
        raw_zip = bytearray(encrypted_zip.read_bytes())
        local = raw_zip.find(b"PK\x03\x04")
        self.assertGreaterEqual(local, 0)
        raw_zip[local + 6] |= 0x1
        central = raw_zip.find(b"PK\x01\x02")
        self.assertGreaterEqual(central, 0)
        raw_zip[central + 8] |= 0x1
        encrypted_zip.write_bytes(bytes(raw_zip))
        cases.append((
            "encrypted",
            encrypted_zip,
            "encrypted",
        ))

        for name, path, needle in cases:
            with self.subTest(case=name):
                with self.assertRaises(release_tool.ReleaseError) as ctx:
                    release_tool._inspect_bundle_zip(path)
                self.assertIn(needle, str(ctx.exception))

        with self.assertRaises(release_tool.ReleaseError):
            release_tool._inspect_bundle_zip(self.tmp / "missing.zip")
        bad = self.tmp / "notzip.zip"
        bad.write_bytes(b"not a zip")
        with self.assertRaises(release_tool.ReleaseError):
            release_tool._inspect_bundle_zip(bad)


class SigningAndChecksumsTests(ReleaseToolTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.bundle = self.make_bundle()
        self.manifest_path = self.make_manifest(self.bundle)
        self.signing_dir = self.tmp / "signing"
        self.signing_dir.mkdir()
        (self.signing_dir / "sb-test.pem").write_text("dummy-private-key", encoding="utf-8")
        (self.signing_dir / "sb-test.pub.pem").write_text(TEST_PUBLIC_PEM, encoding="utf-8")
        self.openssl_calls: list[tuple[Path, bytes]] = []

        def fake_openssl(key_path, data):
            self.openssl_calls.append((Path(key_path), data))
            return fx.rsa_sign_sha256(data)

        patcher = mock.patch.object(release_tool, "_openssl_sign", side_effect=fake_openssl)
        self.addCleanup(patcher.stop)
        patcher.start()

    def test_manifest_sign_and_verify_roundtrip(self) -> None:
        rc, out, err = run_main([
            "sign", "--input", str(self.manifest_path),
            "--key-id", "sb-test", "--signing-dir", str(self.signing_dir),
        ])
        self.assertEqual(rc, 0, err)
        sig_path = self.manifest_path.with_name(self.manifest_path.name + ".sig")
        self.assertTrue(sig_path.is_file())
        manifest_bytes = self.manifest_path.read_bytes()
        self.assertEqual(sig_path.read_bytes(), fx.rsa_sign_sha256(manifest_bytes))
        self.assertEqual(len(self.openssl_calls), 1)
        self.assertEqual(self.openssl_calls[0][0], (self.signing_dir / "sb-test.pem").resolve())
        self.assertEqual(self.openssl_calls[0][1], manifest_bytes)
        self.assertIn("signed by sb-test", out)

        rc, out, err = run_main([
            "verify", "--manifest", str(self.manifest_path),
            "--key-id", "sb-test",
            "--public-key", str(self.signing_dir / "sb-test.pub.pem"),
        ])
        self.assertEqual(rc, 0, err)
        self.assertIn("OK: 6.0.1 (stable) signed by sb-test, 9 files", out)

        # Tampered manifest fails verification.
        tampered = self.tmp / "tampered.json"
        tampered.write_bytes(manifest_bytes.replace(b"6.0.1", b"6.0.2"))
        tampered_sig = self.tmp / "tampered.json.sig"
        tampered_sig.write_bytes(sig_path.read_bytes())
        rc, _out, err = run_main([
            "verify", "--manifest", str(tampered), "--sig", str(tampered_sig),
            "--key-id", "sb-test",
            "--public-key", str(self.signing_dir / "sb-test.pub.pem"),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("verification failed", err)

        # Wrong public key fails.
        other_pub = self.tmp / "other.pub.pem"
        other_pub.write_text(update_trust.UPDATE_PUBLIC_KEYS["sb-2026a"], encoding="utf-8")
        rc, _out, err = run_main([
            "verify", "--manifest", str(self.manifest_path),
            "--key-id", "sb-test", "--public-key", str(other_pub),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("verification failed", err)

        # Without a public key, only embedded keys are trusted.
        rc, _out, err = run_main([
            "verify", "--manifest", str(self.manifest_path), "--key-id", "sb-test",
        ])
        self.assertEqual(rc, 1)
        self.assertIn("not trusted", err)

        rc, _out, err = run_main([
            "verify", "--manifest", str(self.manifest_path),
            "--public-key", str(self.signing_dir / "sb-test.pub.pem"),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("--key-id is required", err)

        rc, _out, err = run_main(["verify", "--manifest", str(self.tmp / "missing.json")])
        self.assertEqual(rc, 1)
        self.assertIn("manifest not found", err)

    def test_sign_refuses_repo_keys_and_untrusted_embedded_keys(self) -> None:
        rc, _out, err = run_main([
            "sign", "--input", str(self.manifest_path),
            "--key-id", "sb-test", "--signing-dir", str(self.signing_dir),
            "--use-embedded-key",
        ])
        self.assertEqual(rc, 1)
        self.assertIn("not embedded in update_trust.UPDATE_PUBLIC_KEYS", err)
        self.assertFalse(
            self.manifest_path.with_name(self.manifest_path.name + ".sig").exists()
        )

        fake_repo = self.tmp / "repo"
        key_dir = fake_repo / "keys"
        key_dir.mkdir(parents=True)
        inside_key = key_dir / "sb-test.pem"
        inside_key.write_text("dummy", encoding="utf-8")
        with mock.patch.object(release_tool, "ROOT", fake_repo.resolve()):
            rc, _out, err = run_main([
                "sign", "--input", str(self.manifest_path),
                "--key", str(inside_key), "--key-id", "sb-test",
            ])
        self.assertEqual(rc, 1)
        self.assertIn("refusing to use a private signing key stored inside", err)

        rc, _out, err = run_main([
            "sign", "--input", str(self.manifest_path),
            "--key-id", "bad id!",
        ])
        self.assertEqual(rc, 1)
        self.assertIn("key id must match", err)

        rc, _out, err = run_main([
            "sign", "--input", str(self.tmp / "missing.json"),
            "--key-id", "sb-test", "--signing-dir", str(self.signing_dir),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("input file not found", err)

        bad_input = self.tmp / "bad-manifest.json"
        bad_input.write_text("{}", encoding="utf-8")
        rc, _out, err = run_main([
            "sign", "--input", str(bad_input),
            "--key-id", "sb-test", "--signing-dir", str(self.signing_dir),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("not a valid manifest JSON", err)

        lonely = self.tmp / "lonely-signing"
        lonely.mkdir()
        (lonely / "sb-test.pem").write_text("dummy", encoding="utf-8")
        rc, _out, err = run_main([
            "sign", "--input", str(self.manifest_path),
            "--key-id", "sb-test", "--signing-dir", str(lonely),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("no public key found", err)

    def test_sign_raw_file_and_checksums_signature(self) -> None:
        raw_file = self.tmp / "payload.bin"
        raw_file.write_bytes(b"raw payload bytes")
        raw_sig = self.tmp / "payload.bin.sig"
        rc, out, err = run_main([
            "sign", "--input", str(raw_file), "--raw", "--out", str(raw_sig),
            "--key-id", "sb-test", "--signing-dir", str(self.signing_dir),
        ])
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            updater.verify_manifest_signature(
                raw_file.read_bytes(), raw_sig.read_bytes(),
                public_keys={"sb-test": TEST_PUBLIC_PEM},
            ),
            "sb-test",
        )

        sums = self.tmp / "SHA256SUMS"
        rc, out, err = run_main([
            "checksums", "--files", str(self.manifest_path), str(self.bundle),
            "--out", str(sums),
            "--key-id", "sb-test", "--signing-dir", str(self.signing_dir),
        ])
        self.assertEqual(rc, 0, err)
        lines = sums.read_text(encoding="utf-8").splitlines()
        expected = sorted(
            [self.manifest_path, self.bundle], key=lambda p: p.name
        )
        self.assertEqual(
            lines,
            [
                f"{versioning.file_sha256(path)}  {path.name}"
                for path in expected
            ],
        )
        sig = sums.with_name("SHA256SUMS.sig")
        self.assertTrue(sig.is_file())
        self.assertEqual(
            updater.verify_manifest_signature(
                sums.read_bytes(), sig.read_bytes(),
                public_keys={"sb-test": TEST_PUBLIC_PEM},
            ),
            "sb-test",
        )

        sums_unsigned = self.tmp / "SHA256SUMS.unsigned"
        rc, _out, err = run_main([
            "checksums", "--files", str(self.bundle), "--out", str(sums_unsigned),
        ])
        self.assertEqual(rc, 0, err)
        self.assertFalse(
            sums_unsigned.with_name("SHA256SUMS.unsigned.sig").exists()
        )
        self.assertEqual(
            sums_unsigned.read_text(encoding="utf-8"),
            f"{versioning.file_sha256(self.bundle)}  {self.bundle.name}\n",
        )

        rc, _out, err = run_main([
            "checksums", "--files", str(self.tmp / "missing.bin"),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("file not found", err)


if __name__ == "__main__":
    unittest.main()
