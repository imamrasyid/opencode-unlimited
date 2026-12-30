"""Tests for signed manifests, update checks, staging, and state storage."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import updater_fixtures as fx
from updater_fixtures import (
    FakeResponse,
    TEST_KEYS,
    TEST_KEY_ID,
    TEST_PUBLIC_PEM,
)

import ouc_common
import update_trust
import updater
import versioning


class UrlAndNetworkTests(unittest.TestCase):
    def test_validate_https_url_accepts_public_https_only(self) -> None:
        valid = [
            "https://github.com/imamrasyid/opencode-unlimited/releases/download/v6.0.1/stable.json",
            "https://updates.example.com:443/path?a=b#frag",
            "https://8.8.8.8/bundle.zip",
            "https://[2606:4700:4700::1111]/bundle.zip",
        ]
        for url in valid:
            with self.subTest(url=url):
                self.assertEqual(updater.validate_https_url(url), url)

        invalid = [
            "http://github.com/x",
            "ftp://example.com/x",
            "https://localhost/x",
            "https://foo.localhost/x",
            "https://127.0.0.1/x",
            "https://10.0.0.5/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://user:pass@example.com/x",
            "https://example.com/a b",
            "https://example.com/\n",
            "https://example.com/a\x00b",
            " https://example.com/x",
            "https:///missing-host",
            "https://example.com:99999/x",
            "https://example.com:abc/x",
            "https://例え.jp/x",
            "",
            "x" * (updater.MAX_URL_LENGTH + 1),
        ]
        for url in invalid:
            with self.subTest(url=url):
                with self.assertRaises(updater.UpdateError):
                    updater.validate_https_url(url)
        with self.assertRaises(updater.UpdateError):
            updater.validate_https_url(None)  # type: ignore[arg-type]

    def test_https_redirect_handler_rejects_downgrade(self) -> None:
        handler = updater._HttpsOnlyRedirectHandler()
        with self.assertRaises(updater.UpdateError):
            handler.redirect_request(
                req=None, fp=None, code=302, msg="Found", headers={},
                newurl="http://example.com/file",
            )
        with self.assertRaises(updater.UpdateError):
            handler.redirect_request(
                req=None, fp=None, code=302, msg="Found", headers={},
                newurl="https://127.0.0.1/file",
            )

    def test_open_direct_rejects_non_https_before_network(self) -> None:
        with mock.patch.object(updater, "_direct_opener") as opener:
            with self.assertRaises(updater.UpdateError):
                updater._open_direct("http://example.com/x", 1.0)
            opener.assert_not_called()

    def test_fetch_bytes_enforces_content_length_and_stream_limits(self) -> None:
        response = FakeResponse([b"hello ", b"world"], headers={"Content-Length": "11"})
        with mock.patch.object(updater, "_open_direct", return_value=response):
            self.assertEqual(updater.fetch_bytes("https://example.test/a", 32), b"hello world")
        self.assertTrue(response.closed)

        response = FakeResponse([b"abcdef"], headers={"Content-Length": "6"})
        with mock.patch.object(updater, "_open_direct", return_value=response):
            with self.assertRaises(updater.UpdateError):
                updater.fetch_bytes("https://example.test/a", 5)
        self.assertTrue(response.closed)

        response = FakeResponse([b"abc", b"def"])  # no Content-Length header
        with mock.patch.object(updater, "_open_direct", return_value=response):
            with self.assertRaises(updater.UpdateError):
                updater.fetch_bytes("https://example.test/a", 5)
        self.assertTrue(response.closed)

    def test_download_file_writes_progress_and_cleans_up_failures(self) -> None:
        tmp = fx.temp_dir(self)
        target = tmp / "bundle.zip"
        response = FakeResponse([b"abc", b"defgh"], headers={"Content-Length": "8"})
        progress: list[int] = []
        with mock.patch.object(updater, "_open_direct", return_value=response):
            written = updater.download_file(
                "https://example.test/b.zip", target, 32,
                expected_size=8, progress=progress.append,
            )
        self.assertEqual(written, 8)
        self.assertEqual(target.read_bytes(), b"abcdefgh")
        self.assertTrue(progress)
        self.assertTrue(response.closed)

        bad = tmp / "bad.zip"
        response = FakeResponse([b"abc"], headers={"Content-Length": "9"})
        with mock.patch.object(updater, "_open_direct", return_value=response):
            with self.assertRaises(updater.UpdateError):
                updater.download_file(
                    "https://example.test/b.zip", bad, 32, expected_size=8
                )
        self.assertFalse(bad.exists())
        self.assertTrue(response.closed)

        short = tmp / "short.zip"
        response = FakeResponse([b"abc"])
        with mock.patch.object(updater, "_open_direct", return_value=response):
            with self.assertRaises(updater.UpdateError):
                updater.download_file(
                    "https://example.test/b.zip", short, 32, expected_size=8
                )
        self.assertFalse(short.exists())

        big = tmp / "big.zip"
        response = FakeResponse([b"abc", b"def"])
        with mock.patch.object(updater, "_open_direct", return_value=response):
            with self.assertRaises(updater.UpdateError):
                updater.download_file(
                    "https://example.test/b.zip", big, 32, expected_size=5
                )
        self.assertFalse(big.exists())

        tolerant = tmp / "tolerant.zip"
        response = FakeResponse([b"abcd"])

        def broken_progress(_count: int) -> None:
            raise RuntimeError("UI went away")

        with mock.patch.object(updater, "_open_direct", return_value=response):
            written = updater.download_file(
                "https://example.test/b.zip", tolerant, 32,
                expected_size=4, progress=broken_progress,
            )
        self.assertEqual(written, 4)
        self.assertEqual(tolerant.read_bytes(), b"abcd")


class RsaAndManifestTests(unittest.TestCase):
    def test_embedded_keys_parse_as_rsa_4096(self) -> None:
        self.assertEqual(update_trust.CURRENT_SIGNING_KEY_ID, "sb-2026a")
        for key_id in ("sb-2026a", "sb-2026b"):
            modulus, exponent, key_size = updater._parse_rsa_public_key(
                update_trust.UPDATE_PUBLIC_KEYS[key_id]
            )
            self.assertEqual(modulus.bit_length(), 4096)
            self.assertEqual(exponent, 65537)
            self.assertEqual(key_size, 512)

    def test_parse_public_key_rejects_malformed_pem(self) -> None:
        bad_values = [
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\nnot-base64***\n-----END PUBLIC KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            TEST_PUBLIC_PEM.replace("-----END PUBLIC KEY-----", "junk\n-----END PUBLIC KEY-----"),
            "",
        ]
        for value in bad_values:
            with self.subTest(value=value[:40]):
                with self.assertRaises(updater.SignatureError):
                    updater._parse_rsa_public_key(value)

    def test_signature_roundtrip_tamper_and_key_selection(self) -> None:
        data = b'{"hello":"world"}'
        signature = fx.rsa_sign_sha256(data)
        self.assertEqual(
            updater.verify_manifest_signature(data, signature, public_keys=TEST_KEYS),
            TEST_KEY_ID,
        )
        # Base64-encoded signatures are accepted as well as raw bytes.
        self.assertEqual(
            updater.verify_manifest_signature(
                data, base64.b64encode(signature), public_keys=TEST_KEYS
            ),
            TEST_KEY_ID,
        )
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(data + b" ", signature, public_keys=TEST_KEYS)
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(
                data,
                signature,
                public_keys={"sb-2026a": update_trust.UPDATE_PUBLIC_KEYS["sb-2026a"]},
            )
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(
                data, signature, public_keys=TEST_KEYS, expected_key_id="other"
            )
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(data, signature, public_keys={})
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(data, b"short", public_keys=TEST_KEYS)
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(b"", signature, public_keys=TEST_KEYS)
        with self.assertRaises(updater.SignatureError):
            updater.verify_manifest_signature(
                b"x" * (updater.MAX_MANIFEST_BYTES + 1), signature, public_keys=TEST_KEYS
            )
        self.assertEqual(
            updater.verify_manifest_signature(
                data,
                signature,
                public_keys={
                    "other": update_trust.UPDATE_PUBLIC_KEYS["sb-2026a"],
                    TEST_KEY_ID: TEST_PUBLIC_PEM,
                },
            ),
            TEST_KEY_ID,
        )

    def test_verify_and_parse_manifest_checks_signature_before_json(self) -> None:
        tmp = fx.temp_dir(self)
        release = fx.make_release(tmp)
        manifest, key_id = updater.verify_and_parse_manifest(
            release.raw, release.sig, public_keys=TEST_KEYS
        )
        self.assertEqual(key_id, TEST_KEY_ID)
        self.assertEqual(manifest.version_text, "6.0.1")
        self.assertEqual(manifest.channel, "stable")
        self.assertEqual(manifest.key_id, TEST_KEY_ID)
        self.assertEqual(manifest.bundle.size, len(release.zip_bytes))
        self.assertEqual(
            updater.Manifest.from_dict(manifest.to_dict()).to_dict(), manifest.to_dict()
        )

        # Invalid JSON with no valid signature must fail as a signature error.
        with self.assertRaises(updater.SignatureError):
            updater.verify_and_parse_manifest(
                b"{not json", b"\x00" * 256, public_keys=TEST_KEYS
            )
        # Invalid JSON with a valid signature fails while parsing.
        bad_json = b"{not json"
        with self.assertRaises(updater.ManifestError):
            updater.verify_and_parse_manifest(
                bad_json, fx.rsa_sign_sha256(bad_json), public_keys=TEST_KEYS
            )
        for raw in (
            b'{"a": 1, "a": 2}',
            b'{"a": NaN}',
            b'{"a": Infinity}',
            b"\xff\xfe",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(updater.ManifestError):
                    updater.verify_and_parse_manifest(
                        raw, fx.rsa_sign_sha256(raw), public_keys=TEST_KEYS
                    )

    def test_manifest_schema_validation_rejects_malformed_documents(self) -> None:
        tmp = fx.temp_dir(self)
        valid = fx.make_release(tmp, version="6.2.0", notes="hello").manifest
        updater.Manifest.from_dict(valid, verified_key_id=TEST_KEY_ID)

        def mutated(mutator):
            doc = json.loads(json.dumps(valid))
            mutator(doc)
            return doc

        cases = {
            "not-object": [],
            "missing-version": mutated(lambda d: d.pop("version")),
            "missing-bundle": mutated(lambda d: d.pop("bundle")),
            "missing-schema": mutated(lambda d: d.pop("schema")),
            "missing-channel": mutated(lambda d: d.pop("channel")),
            "missing-key-id": mutated(lambda d: d.pop("key_id")),
            "unknown-key": mutated(lambda d: d.update(extra=1)),
            "schema-bool": mutated(lambda d: d.update(schema=True)),
            "schema-2": mutated(lambda d: d.update(schema=2)),
            "version-leading-space": mutated(lambda d: d.update(version=" 6.2.0")),
            "version-not-semver": mutated(lambda d: d.update(version="6.2")),
            "channel-uppercase": mutated(lambda d: d.update(channel="Stable")),
            "channel-unknown": mutated(lambda d: d.update(channel="nightly")),
            "state-schema-zero": mutated(lambda d: d.update(state_schema=0)),
            "state-schema-bool": mutated(lambda d: d.update(state_schema=True)),
            "state-schema-str": mutated(lambda d: d.update(state_schema="1")),
            "min-app-bad": mutated(lambda d: d.update(min_app="six")),
            "min-app-int": mutated(lambda d: d.update(min_app=6)),
            "published-at-bad": mutated(lambda d: d.update(published_at="yesterday")),
            "published-at-long": mutated(lambda d: d.update(published_at="2" * 80)),
            "notes-long": mutated(lambda d: d.update(notes="n" * (updater.MAX_NOTES_LENGTH + 1))),
            "notes-int": mutated(lambda d: d.update(notes=5)),
            "requires-admin-str": mutated(lambda d: d.update(requires_admin="yes")),
            "key-id-long": mutated(lambda d: d.update(key_id="k" * 65)),
            "key-id-empty": mutated(lambda d: d.update(key_id="")),
            "bundle-not-object": mutated(lambda d: d.update(bundle=[])),
            "bundle-extra-key": mutated(lambda d: d["bundle"].update(extra=1)),
            "bundle-missing-files": mutated(lambda d: d["bundle"].pop("files")),
            "bundle-url-http": mutated(lambda d: d["bundle"].update(url="http://example.test/x.zip")),
            "bundle-url-localhost": mutated(
                lambda d: d["bundle"].update(url="https://localhost/x.zip")
            ),
            "bundle-size-zero": mutated(lambda d: d["bundle"].update(size=0)),
            "bundle-size-bool": mutated(lambda d: d["bundle"].update(size=True)),
            "bundle-size-too-big": mutated(
                lambda d: d["bundle"].update(size=updater.MAX_BUNDLE_BYTES + 1)
            ),
            "bundle-sha-bad": mutated(lambda d: d["bundle"].update(sha256="ABC")),
            "bundle-files-empty": mutated(lambda d: d["bundle"].update(files=[])),
            "bundle-files-not-list": mutated(lambda d: d["bundle"].update(files={})),
            "file-extra-key": mutated(lambda d: d["bundle"]["files"][0].update(extra=1)),
            "file-missing-key": mutated(lambda d: d["bundle"]["files"][0].pop("sha256")),
            "file-size-negative": mutated(lambda d: d["bundle"]["files"][0].update(size=-1)),
            "file-size-bool": mutated(lambda d: d["bundle"]["files"][0].update(size=True)),
            "file-sha-uppercase": mutated(
                lambda d: d["bundle"]["files"][0].update(sha256="A" * 64)
            ),
            "file-path-traversal": mutated(
                lambda d: d["bundle"]["files"][0].update(path="../evil.py")
            ),
            "file-path-unexpected": mutated(
                lambda d: d["bundle"]["files"][0].update(path="scripts/not_required.txt")
            ),
        }
        for name, doc in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(updater.ManifestError):
                    updater.Manifest.from_dict(doc)

        # Duplicate paths (case-insensitive) and missing required files.
        doc = json.loads(json.dumps(valid))
        doc["bundle"]["files"].append(
            {"path": "scripts/A.py", "size": 0, "sha256": "0" * 64}
        )
        doc["bundle"]["files"].append(
            {"path": "scripts/a.py", "size": 0, "sha256": "0" * 64}
        )
        with self.assertRaises(updater.ManifestError):
            updater.Manifest.from_dict(doc)
        doc = json.loads(json.dumps(valid))
        doc["bundle"]["files"] = [
            item for item in doc["bundle"]["files"] if item["path"] != "scripts/VERSION"
        ]
        with self.assertRaises(updater.ManifestError):
            updater.Manifest.from_dict(doc)

        # key_id must match the key that actually verified the signature.
        with self.assertRaises(updater.SignatureError):
            updater.Manifest.from_dict(valid, verified_key_id="other-key")
        signed_wrong_id = fx.make_release(
            tmp, version="6.2.1", manifest_mutator=lambda d: d.update(key_id="sb-other")
        )
        with self.assertRaises(updater.SignatureError):
            updater.verify_and_parse_manifest(
                signed_wrong_id.raw, signed_wrong_id.sig, public_keys=TEST_KEYS
            )

    def test_validate_bundle_path_allowlist_and_traversal(self) -> None:
        allowed = [
            "Switchback.exe",
            "VERSION",
            "build_info.json",
            "scripts/VERSION",
            "scripts/build_info.json",
            "scripts/ouc_common.py",
            "scripts/update_trust.py",
            "scripts/updater.py",
            "scripts/my-script_2.py",
        ]
        for path in allowed:
            with self.subTest(path=path):
                self.assertEqual(updater.validate_bundle_path(path), path)

        rejected = [
            "",
            "/Switchback.exe",
            "C:/Switchback.exe",
            "C:Switchback.exe",
            "../Switchback.exe",
            "scripts/../Switchback.exe",
            "scripts/./x.py",
            "scripts//x.py",
            "scripts\\x.py",
            "scripts/x.py/",
            "scripts/x.txt",
            "scripts/x.py.exe",
            "scripts/.hidden.py",
            "scripts/x.py ",
            "scripts/x.py.",
            "Scripts/x.py",
            "other/x.py",
            "nested/scripts/x.py",
            "scripts/CON.py",
            "scripts/nul",
            "scripts/com1.py",
            "scripts/x<y.py",
            "scripts/x:y.py",
            "scripts/x|y.py",
            "scripts/x*y.py",
            "scripts/x?y.py",
            "VERSION.",
            "VERSION ",
            ".hidden",
            "a" * 121 + ".py",
            "scripts/" + "a" * 120 + ".py",
            "scripts/x\x00.py",
            "scripts/x\ny.py",
            None,
            123,
        ]
        for path in rejected:
            with self.subTest(path=repr(path)):
                with self.assertRaises(updater.ManifestError):
                    updater.validate_bundle_path(path)


class CompatibilityAndStateTests(unittest.TestCase):
    def _manifest(self, tmp: Path, **kwargs):
        release = fx.make_release(tmp, **kwargs)
        manifest, _key = updater.verify_and_parse_manifest(
            release.raw, release.sig, public_keys=TEST_KEYS
        )
        return manifest

    def test_compatibility_rules(self) -> None:
        tmp = fx.temp_dir(self)
        stable = self._manifest(tmp, version="6.1.0", channel="stable")
        beta = self._manifest(tmp, version="6.1.0-beta.1", channel="beta")
        self.assertEqual(
            updater.evaluate_manifest_compatibility(stable, "stable", "6.0.0"),
            (True, ""),
        )
        ok, reason = updater.evaluate_manifest_compatibility(stable, "beta", "6.0.0")
        self.assertTrue(ok, reason)
        ok, reason = updater.evaluate_manifest_compatibility(beta, "beta", "6.0.0")
        self.assertTrue(ok, reason)
        ok, reason = updater.evaluate_manifest_compatibility(beta, "stable", "6.0.0")
        self.assertFalse(ok)
        self.assertIn("stable channel does not accept prerelease", reason)
        ok, reason = updater.evaluate_manifest_compatibility(stable, "stable", "6.1.0")
        self.assertFalse(ok)
        self.assertIn("not newer", reason)
        ok, reason = updater.evaluate_manifest_compatibility(stable, "stable", "7.0.0")
        self.assertFalse(ok)
        self.assertIn("not newer", reason)
        ok, reason = updater.evaluate_manifest_compatibility(stable, "nightly", "6.0.0")
        self.assertFalse(ok)
        self.assertIn("unknown release channel", reason)
        # Beta accepts a final stable release when it is newer.
        ok, reason = updater.evaluate_manifest_compatibility(stable, "beta", "6.0.0")
        self.assertTrue(ok, reason)

        mismatch = self._manifest(tmp, version="6.2.0", channel="beta")
        ok, reason = updater.evaluate_manifest_compatibility(mismatch, "beta", "6.0.0")
        self.assertFalse(ok)
        self.assertIn("does not match the version shape", reason)

        schema2 = self._manifest(tmp, version="6.2.0", state_schema=2)
        ok, reason = updater.evaluate_manifest_compatibility(schema2, "stable", "6.0.0")
        self.assertFalse(ok)
        self.assertIn("state schema 2 is not supported", reason)

        min_app = self._manifest(tmp, version="6.2.0", min_app="6.1.0")
        ok, reason = updater.evaluate_manifest_compatibility(min_app, "stable", "6.0.0")
        self.assertFalse(ok)
        self.assertIn("requires app 6.1.0", reason)
        ok, reason = updater.evaluate_manifest_compatibility(min_app, "stable", "6.1.0")
        self.assertTrue(ok, reason)

    def test_settings_and_state_store_roundtrip(self) -> None:
        tmp = fx.temp_dir(self)
        paths = updater.UpdatePaths(dest_dir=tmp / "dest", lane_dir=tmp / "lane")
        self.assertEqual(updater.default_paths(paths.dest_dir, paths.lane_dir), paths)
        self.assertEqual(
            updater.default_paths(),
            updater.UpdatePaths(
                dest_dir=Path(ouc_common.DEST_DIR), lane_dir=Path(ouc_common.LANE_DIR)
            ),
        )
        self.assertEqual(updater.read_settings(paths), {"schema": 1, "channel": "stable"})
        self.assertEqual(
            updater.write_settings(" BETA ", paths), {"schema": 1, "channel": "beta"}
        )
        self.assertEqual(updater.read_settings(paths)["channel"], "beta")
        with self.assertRaises(versioning.InvalidChannel):
            updater.write_settings("nightly", paths)
        paths.settings_file.write_text("{broken", encoding="utf-8")
        self.assertEqual(updater.read_settings(paths)["channel"], "stable")
        paths.settings_file.write_text(json.dumps({"channel": "invalid"}), encoding="utf-8")
        self.assertEqual(updater.read_settings(paths)["channel"], "stable")

        state = updater.transition_state(
            paths, status="downloading", message="Downloading...", target_version="6.0.1"
        )
        self.assertEqual(state["status"], "downloading")
        self.assertEqual(state["message"], "Downloading...")
        self.assertTrue((paths.lane_dir / "update.log").is_file())
        for index in range(40):
            updater.transition_state(
                paths,
                status="idle" if index % 2 else "downloading",
                message=f"step {index}",
                log=False,
            )
        bounded = updater.read_update_state(paths)
        self.assertEqual(len(bounded["history"]), updater.STATE_HISTORY_LIMIT)
        self.assertEqual(bounded["history"][-1]["message"], "step 39")
        self.assertTrue(all({"at", "from", "to"} <= set(item) for item in bounded["history"]))

        # Corrupt state falls back to defaults without crashing.
        paths.state_file.write_text("{not json", encoding="utf-8")
        self.assertEqual(updater.read_update_state(paths)["status"], "idle")

    def test_public_update_state_is_read_only_and_defensive(self) -> None:
        tmp = fx.temp_dir(self)
        paths = updater.UpdatePaths(dest_dir=tmp / "dest", lane_dir=tmp / "lane")
        public = updater.public_update_state(paths)
        self.assertFalse(paths.updates_dir.exists())
        self.assertEqual(public["current_version"], versioning.APP_VERSION)
        self.assertEqual(public["channel"], "stable")
        self.assertEqual(public["status"], "idle")
        self.assertFalse(public["staged"])
        self.assertFalse(public["can_install"])
        self.assertFalse(public["update_available"])
        self.assertEqual(public["available_version"], "")
        self.assertEqual(public["available"], {})
        self.assertEqual(public["history"], [])

        updater.write_settings("beta", paths)
        updater.transition_state(
            paths,
            status="staged",
            message="Ready",
            target_version="6.0.1",
            staged_dir=str(paths.staging_root / "6.0.1"),
            available_version="6.0.1",
            bundle_size=123,
            downloaded_bytes=123,
            available={"version": "6.0.1", "channel": "stable", "notes": "notes", "bundle_size": 123},
        )
        public = updater.public_update_state(paths)
        self.assertEqual(public["channel"], "beta")
        self.assertEqual(public["status"], "staged")
        self.assertTrue(public["staged"])
        self.assertTrue(public["can_install"])
        self.assertTrue(public["update_available"])
        self.assertEqual(public["available"]["notes"], "notes")
        self.assertEqual(public["available_version"], "6.0.1")


class CheckForUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.paths = updater.UpdatePaths(
            dest_dir=self.tmp / "dest", lane_dir=self.tmp / "lane"
        )

    def test_check_for_update_verifies_signature_and_records_state(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1", notes="Fixes things")
        calls: list[str] = []
        check = fx.check_from_release(
            self.paths, release, fetch_calls=calls, installed_version="6.0.0"
        )
        self.assertTrue(check.available)
        self.assertEqual(calls, [
            "https://updates.example.test/rel/stable.json",
            "https://updates.example.test/rel/stable.json.sig",
        ])
        self.assertEqual(check.manifest.version_text, "6.0.1")
        self.assertEqual(check.key_id, TEST_KEY_ID)
        self.assertEqual(check.reason, "Update 6.0.1 is available.")
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "idle")
        self.assertEqual(state["available_version"], "6.0.1")
        self.assertEqual(state["last_checked_at"], check.checked_at)
        self.assertEqual(state["last_check_error"], "")
        self.assertEqual(state["available"]["notes"], "Fixes things")
        self.assertIn("Update 6.0.1 is available.", updater.read_update_state(self.paths)["message"])

        public = updater.public_update_state(self.paths)
        self.assertTrue(public["update_available"])
        self.assertFalse(public["staged"])

    def test_check_for_update_uses_beta_channel_and_settings(self) -> None:
        release = fx.make_release(self.tmp, version="6.1.0-beta.1", channel="beta")
        calls: list[str] = []
        check = fx.check_from_release(
            self.paths, release, channel="beta", fetch_calls=calls
        )
        self.assertTrue(check.available)
        self.assertEqual(calls, [
            "https://updates.example.test/rel/beta.json",
            "https://updates.example.test/rel/beta.json.sig",
        ])
        updater.write_settings("beta", self.paths)
        calls = []
        check = updater.check_for_update(
            installed_version="6.0.0",
            base_url="https://updates.example.test/rel",
            paths=self.paths,
            public_keys=TEST_KEYS,
            fetch=fx.make_fetch(release, calls=calls),
        )
        self.assertTrue(check.available)
        self.assertEqual(check.channel, "beta")
        self.assertEqual(calls[0], "https://updates.example.test/rel/beta.json")
        self.assertEqual(updater.read_update_state(self.paths)["channel"], "beta")

    def test_check_reports_no_update_for_same_or_older_version(self) -> None:
        for version in ("6.0.0", "5.9.9"):
            with self.subTest(version=version):
                release = fx.make_release(self.tmp, version=version)
                check = fx.check_from_release(
                    self.paths, release, installed_version="6.0.0"
                )
                self.assertFalse(check.available)
                self.assertIn("not newer", check.reason)
                state = updater.read_update_state(self.paths)
                self.assertEqual(state["status"], "idle")
                self.assertEqual(state["available_version"], "")
                self.assertIsNone(state["available"])
                self.assertIn("not newer", state["message"])

    def test_check_records_failures_for_bad_signature_and_network_errors(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        with self.assertRaises(updater.SignatureError):
            updater.check_for_update(
                channel="stable",
                base_url="https://updates.example.test/rel",
                installed_version="6.0.0",
                paths=self.paths,
                public_keys=TEST_KEYS,
                fetch=lambda url, limit: release.raw if url.endswith(".json") else b"\x00" * 256,
            )
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "idle")
        self.assertIn("signature", state["last_check_error"].lower())
        self.assertIn("Update check failed", state["message"])
        self.assertGreater(state["last_checked_at"], 0)

        with self.assertRaises(updater.UpdateError):
            updater.check_for_update(
                channel="stable",
                base_url="https://updates.example.test/rel",
                paths=self.paths,
                public_keys=TEST_KEYS,
                fetch=lambda url, limit: (_ for _ in ()).throw(
                    updater.UpdateError("offline")
                ),
            )
        state = updater.read_update_state(self.paths)
        self.assertIn("offline", state["last_check_error"])

    def test_check_rejects_invalid_manifest_and_invalid_base_url(self) -> None:
        release = fx.make_release(
            self.tmp, version="6.0.1", manifest_mutator=lambda d: d.update(schema=2)
        )
        with self.assertRaises(updater.ManifestError):
            fx.check_from_release(self.paths, release)
        release = fx.make_release(self.tmp, version="6.0.2")
        with self.assertRaises(updater.UpdateError):
            updater.check_for_update(
                channel="stable",
                base_url="http://insecure.example.test/rel",
                paths=self.paths,
                public_keys=TEST_KEYS,
                fetch=fx.make_fetch(release),
            )
        with self.assertRaises(updater.UpdateError):
            updater.check_for_update(
                channel="nightly",
                base_url="https://updates.example.test/rel",
                paths=self.paths,
                public_keys=TEST_KEYS,
                fetch=fx.make_fetch(release),
            )

    def test_manifest_urls_and_env_base_override(self) -> None:
        with mock.patch.dict(
            os.environ, {updater.MANIFEST_BASE_URL_ENV: "https://env.example.test/rel"}
        ):
            self.assertEqual(
                updater.manifest_urls("stable"),
                (
                    "https://env.example.test/rel/stable.json",
                    "https://env.example.test/rel/stable.json.sig",
                ),
            )
            self.assertEqual(
                updater.manifest_urls("beta", "https://explicit.example.test/x/"),
                (
                    "https://explicit.example.test/x/beta.json",
                    "https://explicit.example.test/x/beta.json.sig",
                ),
            )
        with self.assertRaises(versioning.InvalidChannel):
            updater.manifest_urls("nightly", "https://explicit.example.test/x")

    def test_update_check_due_interval(self) -> None:
        self.assertTrue(updater.update_check_due(self.paths))
        updater.transition_state(self.paths, last_checked_at=updater._now(), log=False)
        self.assertFalse(updater.update_check_due(self.paths))
        updater.transition_state(
            self.paths,
            last_checked_at=updater._now() - updater.AUTO_CHECK_INTERVAL - 5,
            log=False,
        )
        self.assertTrue(updater.update_check_due(self.paths))

    def test_record_check_preserves_same_staged_target_and_clears_other(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        updater.transition_state(
            self.paths,
            status="staged",
            target_version="6.0.1",
            staged_dir=str(self.paths.staging_root / "6.0.1"),
            manifest_raw=fx.b64(release.raw),
            manifest_sig=fx.b64(release.sig),
            downloaded_bytes=10,
            log=False,
        )
        fx.check_from_release(self.paths, release, installed_version="6.0.0")
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "staged")
        self.assertEqual(state["target_version"], "6.0.1")
        self.assertTrue(state["staged_dir"])
        self.assertIn("staged and ready", state["message"])

        newer = fx.make_release(self.tmp, version="6.0.2")
        fx.check_from_release(self.paths, newer, installed_version="6.0.0")
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "idle")
        self.assertEqual(state["available_version"], "6.0.2")
        self.assertEqual(state["target_version"], "")
        self.assertEqual(state["staged_dir"], "")
        self.assertEqual(state["manifest_raw"], "")

        # A no-update check also clears a stale staged release.
        updater.transition_state(
            self.paths,
            status="staged",
            target_version="6.0.2",
            staged_dir=str(self.paths.staging_root / "6.0.2"),
            log=False,
        )
        current = fx.make_release(self.tmp, version="6.0.0")
        fx.check_from_release(self.paths, current, installed_version="6.0.0")
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "idle")
        self.assertEqual(state["staged_dir"], "")

    def test_record_check_failure_does_not_clobber_active_or_staged(self) -> None:
        for status in ("applying", "staged"):
            with self.subTest(status=status):
                updater.transition_state(
                    self.paths, status=status, message="original", log=False
                )
                updater._record_check_failure(self.paths, "stable", "offline")
                state = updater.read_update_state(self.paths)
                self.assertEqual(state["status"], status)
                self.assertEqual(state["message"], "original")
                self.assertEqual(state["last_check_error"], "offline")


class StagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = fx.temp_dir(self)
        self.install = fx.make_install(self.tmp)
        self.paths = self.install.paths

    def _stage_failure(self, release, **kwargs):
        check = fx.check_from_release(
            self.paths, release, installed_version="6.0.0"
        )
        download = kwargs.pop("download", fx.fake_download(release))
        return updater.stage_update(
            check,
            paths=self.paths,
            installed_version="6.0.0",
            channel=release.channel,
            public_keys=TEST_KEYS,
            download=download,
            **kwargs,
        )

    def test_stage_update_downloads_verifies_and_extracts(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        progress: list[tuple[int, int]] = []
        check = fx.check_from_release(self.paths, release, installed_version="6.0.0")
        state = updater.stage_update(
            check,
            paths=self.paths,
            installed_version="6.0.0",
            channel="stable",
            public_keys=TEST_KEYS,
            download=fx.fake_download(release),
            progress=lambda done, total: progress.append((done, total)),
        )
        self.assertEqual(state["status"], "staged")
        self.assertEqual(state["target_version"], "6.0.1")
        self.assertEqual(state["downloaded_bytes"], len(release.zip_bytes))
        self.assertEqual(state["bundle_size"], len(release.zip_bytes))
        staged_dir = Path(state["staged_dir"])
        self.assertTrue(staged_dir.is_dir())
        self.assertEqual((staged_dir / "Switchback.exe").read_bytes(), fx.NEW_EXE)
        self.assertEqual((staged_dir / "VERSION").read_text(encoding="utf-8"), "6.0.1\n")
        self.assertTrue((staged_dir / "scripts" / "updater.py").is_file())
        self.assertEqual(progress[0][1], len(release.zip_bytes))
        self.assertEqual(list(self.paths.downloads_dir.glob("*")), [])
        manifest, _raw, _sig = updater.read_apply_manifest(state, public_keys=TEST_KEYS)
        self.assertEqual(manifest.version_text, "6.0.1")
        self.assertEqual(
            updater.verify_staged_update(manifest, staged_dir), staged_dir
        )
        public = updater.public_update_state(self.paths)
        self.assertEqual(public["status"], "staged")
        self.assertTrue(public["staged"])
        self.assertTrue(public["can_install"])
        self.assertEqual(public["available"]["version"], "6.0.1")
        self.assertIn("downloaded and verified", public["message"])
        history = [entry["to"] for entry in state["history"]]
        self.assertIn("downloading", history)
        self.assertIn("staged", history)

    def test_stage_requires_available_check_and_compatible_channel(self) -> None:
        current = fx.make_release(self.tmp, version="6.0.0")
        check = fx.check_from_release(
            self.paths, current, installed_version="6.0.0"
        )
        self.assertFalse(check.available)
        with self.assertRaises(updater.UpdateError):
            updater.stage_update(
                check, paths=self.paths, installed_version="6.0.0",
                public_keys=TEST_KEYS, download=fx.fake_download(current),
            )
        with self.assertRaises(updater.UpdateError):
            updater.stage_update(
                None, paths=self.paths,  # type: ignore[arg-type]
            )

        beta = fx.make_release(self.tmp, version="6.1.0-beta.1", channel="beta")
        check = fx.check_from_release(
            self.paths, beta, channel="beta", installed_version="6.0.0"
        )
        self.assertTrue(check.available)
        with self.assertRaises(updater.ManifestError):
            updater.stage_update(
                check,
                paths=self.paths,
                installed_version="6.0.0",
                channel="stable",
                public_keys=TEST_KEYS,
                download=fx.fake_download(beta),
            )

    def test_stage_rejects_tampered_manifest_in_check(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        check = fx.check_from_release(self.paths, release, installed_version="6.0.0")
        tampered = updater.UpdateCheck(
            available=check.available,
            reason=check.reason,
            current_version=check.current_version,
            channel=check.channel,
            checked_at=check.checked_at,
            manifest=check.manifest,
            manifest_raw=check.manifest_raw.replace(b"Test release notes", b"Evil release note"),
            manifest_signature=check.manifest_signature,
            key_id=check.key_id,
        )
        with self.assertRaises(updater.SignatureError):
            updater.stage_update(
                tampered, paths=self.paths, installed_version="6.0.0",
                public_keys=TEST_KEYS, download=fx.fake_download(release),
            )
        self.assertEqual(updater.read_update_state(self.paths)["status"], "idle")

    def test_stage_blocks_when_another_update_is_applying(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        check = fx.check_from_release(self.paths, release, installed_version="6.0.0")
        updater.transition_state(self.paths, status="applying", log=False)
        with self.assertRaises(updater.UpdateError):
            updater.stage_update(
                check, paths=self.paths, installed_version="6.0.0",
                public_keys=TEST_KEYS, download=fx.fake_download(release),
            )
        self.assertEqual(updater.read_update_state(self.paths)["status"], "applying")

    def test_stage_rejects_bad_bundle_hash_and_cleans_partial_download(self) -> None:
        release = fx.make_release(
            self.tmp,
            version="6.0.1",
            manifest_mutator=lambda d: d["bundle"].update(sha256="0" * 64),
        )
        with self.assertRaises(updater.BundleError):
            self._stage_failure(release)
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertIn("SHA-256", state["last_error"])
        self.assertEqual(state["staged_dir"], "")
        self.assertFalse((self.paths.staging_root / "6.0.1").exists())
        self.assertEqual(list(self.paths.downloads_dir.glob("*")), [])

        release = fx.make_release(self.tmp, version="6.0.2")

        def partial(url, dest, max_bytes, *, timeout=None, expected_size=None, progress=None):
            Path(dest).write_bytes(release.zip_bytes[:10])
            raise updater.UpdateError("connection dropped")

        with self.assertRaises(updater.UpdateError):
            self._stage_failure(release, download=partial)
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertIn("connection dropped", state["last_error"])
        self.assertEqual(list(self.paths.downloads_dir.glob("*")), [])
        self.assertEqual(list(self.paths.staging_root.glob("*")), [])

        release = fx.make_release(self.tmp, version="6.0.3")
        with self.assertRaises(updater.BundleError):
            self._stage_failure(
                release, download=fx.fake_download(release, written=release.zip_bytes[:-3])
            )
        state = updater.read_update_state(self.paths)
        self.assertEqual(state["status"], "failed")
        self.assertIn("size mismatch", state["last_error"])
        self.assertEqual(list(self.paths.downloads_dir.glob("*")), [])

    def test_stage_rejects_tampered_zip_entry_and_identity_mismatch(self) -> None:
        entries = fx.bundle_entries("6.0.1")
        tampered = dict(entries)
        original = tampered["scripts/updater.py"]
        tampered["scripts/updater.py"] = b"# UPDAter\n"  # same length, different hash
        self.assertEqual(len(tampered["scripts/updater.py"]), len(original))
        # Manifest still describes the original bytes, but the zip carries tampered data.
        bad_zip = self.tmp / "tampered.zip"
        fx.write_zip(bad_zip, tampered)
        bad_release = fx.make_release(
            self.tmp,
            version="6.0.1",
            zip_entries=entries,
            bundle_path=bad_zip,
            manifest_files=fx.file_records(entries),
        )
        with self.assertRaises(updater.BundleError):
            self._stage_failure(bad_release)
        self.assertEqual(updater.read_update_state(self.paths)["status"], "failed")

        # VERSION and build_info/scripts metadata must agree with the signed manifest.
        for label, kwargs in {
            "root-build-mismatch": {
                "build_info_override": {"version": "6.0.0"}
            },
            "dev-build": {"build_info_override": {"build_kind": "dev"}},
            "scripts-version-mismatch": {"scripts_version": "6.0.0"},
            "scripts-build-mismatch": {
                "script_overrides": {
                    "scripts/build_info.json": b'{"version":"6.0.1","channel":"beta","state_schema":1}\n'
                }
            },
        }.items():
            with self.subTest(case=label):
                entries = fx.bundle_entries("6.0.4", **kwargs)
                rel = fx.make_release(
                    self.tmp, version="6.0.4", zip_entries=entries
                )
                with self.assertRaises(updater.BundleError):
                    self._stage_failure(rel)
                self.assertEqual(updater.read_update_state(self.paths)["status"], "failed")

    def test_stage_rejects_unsafe_zip_layouts(self) -> None:
        for index, case in enumerate(("zip-slip", "symlink", "unexpected", "missing")):
            with self.subTest(case=case):
                version = f"6.0.{10 + index}"
                entries = fx.bundle_entries(version)
                extras: list[tuple[object, bytes]] = []
                manifest_entries = dict(entries)
                if case == "zip-slip":
                    extras.append((fx.zip_info("../evil.txt"), b"evil"))
                elif case == "symlink":
                    manifest_entries["scripts/link.py"] = b"target"
                    extras.append(
                        (fx.zip_info("scripts/link.py", mode=0o120777), b"target")
                    )
                elif case == "unexpected":
                    entries["scripts/extra.py"] = b"# extra\n"
                elif case == "missing":
                    entries.pop("scripts/updater.py")
                zip_path = self.tmp / f"{case}.zip"
                fx.write_zip(zip_path, entries, extras)
                release = fx.make_release(
                    self.tmp,
                    version=version,
                    zip_entries=manifest_entries,
                    manifest_files=fx.file_records(manifest_entries),
                    bundle_path=zip_path,
                )
                with self.assertRaises(updater.BundleError):
                    self._stage_failure(release)
                self.assertEqual(updater.read_update_state(self.paths)["status"], "failed")

    def test_extract_bundle_respects_extracted_size_cap(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        manifest, _key = updater.verify_and_parse_manifest(
            release.raw, release.sig, public_keys=TEST_KEYS
        )
        dest = self.tmp / "extract-cap"
        with mock.patch.object(updater, "MAX_EXTRACTED_BYTES", 8):
            with self.assertRaises(updater.BundleError):
                updater._extract_bundle(release.zip_path, manifest, dest)
        self.assertFalse(dest.exists())

    def test_verify_staged_update_detects_extra_missing_and_tampered_files(self) -> None:
        release = fx.make_release(self.tmp, version="6.0.1")
        state = fx.stage_from_release(self.paths, release, installed_version="6.0.0")
        manifest, _raw, _sig = updater.read_apply_manifest(state, public_keys=TEST_KEYS)
        staged = Path(state["staged_dir"])
        with self.assertRaises(updater.BundleError):
            updater.verify_staged_update(manifest, self.tmp / "missing-dir")
        (staged / "scripts" / "extra.py").write_bytes(b"# extra\n")
        with self.assertRaises(updater.BundleError):
            updater.verify_staged_update(manifest, staged)
        (staged / "scripts" / "extra.py").unlink()
        updater.verify_staged_update(manifest, staged)
        (staged / "scripts" / "updater.py").write_bytes(b"# tampered\n")
        with self.assertRaises(updater.BundleError):
            updater.verify_staged_update(manifest, staged)

    def test_read_apply_manifest_requires_signed_bytes(self) -> None:
        with self.assertRaises(updater.ManifestError):
            updater.read_apply_manifest({})
        with self.assertRaises(updater.ManifestError):
            updater.read_apply_manifest(
                {"manifest_raw": "not base64!", "manifest_sig": "also bad!"}
            )


if __name__ == "__main__":
    unittest.main()
