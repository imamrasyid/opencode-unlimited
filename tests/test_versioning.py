"""Versioning engine: SemVer, channels, compatibility, identity, and doctor."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import avatar_ui
import doctor
import versioning


class SemVerTests(unittest.TestCase):
    def test_parses_core_prerelease_and_build(self) -> None:
        v = versioning.parse_version("6.1.0-beta.2+build.7")
        self.assertEqual((v.major, v.minor, v.patch), (6, 1, 0))
        self.assertEqual(v.prerelease, ("beta", 2))
        self.assertEqual(v.build, ("build", "7"))
        self.assertEqual(str(v), "6.1.0-beta.2+build.7")
        self.assertEqual(v.core, "6.1.0")
        self.assertEqual(versioning.parse_version(v), v)

    def test_rejects_malformed_or_non_semver_strings(self) -> None:
        for bad in (
            "",
            "6",
            "6.0",
            "v6.0.0",
            "06.0.0",
            "6.00.0",
            "6.0.0-01",
            "6.0.0-",
            "6.0.0+",
            "6.0.0-beta..1",
            None,
            6,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(versioning.InvalidVersion):
                    versioning.parse_version(bad)
        # parse() trims surrounding whitespace for VERSION files and manifests.
        self.assertEqual(str(versioning.parse_version(" 6.0.0 ")), "6.0.0")

    def test_semver_precedence_chain(self) -> None:
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
            "6.0.0-beta.1",
            "6.0.0-beta.2",
            "6.0.0-beta.10",
            "6.0.0",
        ]
        parsed = [versioning.parse_version(v) for v in ordered]
        for left, right in zip(parsed, parsed[1:]):
            self.assertLess(left, right, f"{left} should sort before {right}")
            self.assertGreater(right, left)
            self.assertNotEqual(left, right)

    def test_build_metadata_is_ignored_for_precedence(self) -> None:
        a = versioning.parse_version("6.0.0+build.1")
        b = versioning.parse_version("6.0.0+build.2")
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertFalse(a < b)
        self.assertFalse(b < a)
        self.assertEqual(a.canonical, "6.0.0+build.1")

    def test_numeric_prerelease_sorts_below_alphanumeric(self) -> None:
        numeric = versioning.parse_version("6.0.0-1")
        alpha = versioning.parse_version("6.0.0-alpha")
        self.assertLess(numeric, alpha)
        shorter = versioning.parse_version("6.0.0-alpha")
        longer = versioning.parse_version("6.0.0-alpha.1")
        self.assertLess(shorter, longer)


class ChannelAndCompatibilityTests(unittest.TestCase):
    def test_channel_normalization(self) -> None:
        self.assertEqual(versioning.normalize_channel(" Stable "), "stable")
        self.assertEqual(versioning.normalize_channel("BETA"), "beta")
        for bad in ("nightly", "", None, 1):
            with self.assertRaises(versioning.InvalidChannel):
                versioning.normalize_channel(bad)

    def test_supported_beta_shape_only(self) -> None:
        self.assertTrue(versioning.is_beta_version("6.1.0-beta.1"))
        self.assertTrue(versioning.is_beta_version("6.1.0-beta.12"))
        for bad in (
            "6.1.0",
            "6.1.0-beta",
            "6.1.0-beta.0",
            "6.1.0-beta.1.2",
            "6.1.0-beta.x",
            "6.1.0-rc.1",
            "6.1.0-alpha.1",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(versioning.is_beta_version(bad))

    def test_channel_version_shape(self) -> None:
        self.assertEqual(versioning.version_channel("6.0.0"), "stable")
        self.assertEqual(versioning.version_channel("6.1.0-beta.3"), "beta")
        self.assertEqual(versioning.version_channel("6.1.0-rc.1"), "prerelease")

    def test_stable_channel_accepts_final_and_rejects_prerelease(self) -> None:
        self.assertTrue(versioning.channel_accepts_version("stable", "6.1.0"))
        self.assertFalse(versioning.channel_accepts_version("stable", "6.1.0-beta.1"))
        self.assertFalse(versioning.channel_accepts_version("stable", "6.1.0-rc.1"))

    def test_beta_channel_accepts_final_and_beta_only(self) -> None:
        self.assertTrue(versioning.channel_accepts_version("beta", "6.1.0"))
        self.assertTrue(versioning.channel_accepts_version("beta", "6.1.0-beta.1"))
        self.assertFalse(versioning.channel_accepts_version("beta", "6.1.0-beta.0"))
        self.assertFalse(versioning.channel_accepts_version("beta", "6.1.0-rc.1"))
        self.assertFalse(versioning.channel_accepts_version("beta", "6.1.0-beta"))

    def test_state_schema_supported_range(self) -> None:
        self.assertTrue(versioning.state_schema_supported(1))
        self.assertFalse(versioning.state_schema_supported(0))
        self.assertFalse(versioning.state_schema_supported(2))
        self.assertFalse(versioning.state_schema_supported(True))
        self.assertFalse(versioning.state_schema_supported("1"))

    def test_compatibility_accepts_newer_matching_release(self) -> None:
        ok, reason = versioning.validate_update_compatibility(
            "6.0.0", "6.1.0", channel="stable", state_schema=1, min_app="6.0.0"
        )
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "")

    def test_compatibility_beta_accepts_beta_and_later_stable(self) -> None:
        ok, _ = versioning.validate_update_compatibility(
            "6.0.0", "6.1.0-beta.2", channel="beta", state_schema=1
        )
        self.assertTrue(ok)
        ok, _ = versioning.validate_update_compatibility(
            "6.1.0-beta.2", "6.1.0", channel="beta", state_schema=1
        )
        self.assertTrue(ok)

    def test_compatibility_rejects_downgrade_equal_and_wrong_channel(self) -> None:
        cases = [
            ("6.1.0", "6.1.0", "stable"),
            ("6.1.0", "6.0.0", "stable"),
            ("6.0.0", "6.1.0-beta.1", "stable"),
            ("6.0.0", "6.1.0-rc.1", "beta"),
            ("6.0.0", "6.1.0-beta.0", "beta"),
        ]
        for installed, candidate, channel in cases:
            with self.subTest(installed=installed, candidate=candidate, channel=channel):
                ok, reason = versioning.validate_update_compatibility(
                    installed, candidate, channel=channel, state_schema=1
                )
                self.assertFalse(ok)
                self.assertTrue(reason)

    def test_compatibility_rejects_unknown_schema_and_min_app(self) -> None:
        ok, reason = versioning.validate_update_compatibility(
            "6.0.0", "6.1.0", channel="stable", state_schema=2
        )
        self.assertFalse(ok)
        self.assertIn("state schema", reason)
        ok, reason = versioning.validate_update_compatibility(
            "6.0.0", "6.1.0", channel="stable", state_schema=1, min_app="6.0.1"
        )
        self.assertFalse(ok)
        self.assertIn("requires app", reason)
        ok, _ = versioning.validate_update_compatibility(
            "6.0.1", "6.1.0", channel="stable", state_schema=1, min_app="6.0.1"
        )
        self.assertTrue(ok)

    def test_compatibility_rejects_unknown_channel_and_bad_versions(self) -> None:
        self.assertFalse(
            versioning.validate_update_compatibility(
                "6.0.0", "6.1.0", channel="nightly", state_schema=1
            )[0]
        )
        self.assertFalse(
            versioning.validate_update_compatibility(
                "not-a-version", "6.1.0", channel="stable", state_schema=1
            )[0]
        )
        self.assertFalse(
            versioning.validate_update_compatibility(
                "6.0.0", "6.1.0", channel="stable", state_schema=1, min_app="bad"
            )[0]
        )


class BuildAndInstalledInfoTests(unittest.TestCase):
    def test_build_info_round_trip(self) -> None:
        info = versioning.build_info_from_version(
            "6.1.0-beta.1",
            channel="beta",
            state_schema=1,
            built_at="2026-12-28T00:00:00Z",
            git_commit="abc123",
        )
        data = info.to_dict()
        self.assertEqual(data["version"], "6.1.0-beta.1")
        self.assertEqual(data["channel"], "beta")
        self.assertEqual(versioning.BuildInfo.from_dict(data), info)

    def test_build_info_validation(self) -> None:
        for bad in (
            [],
            {},
            {"version": "bad", "channel": "stable"},
            {"version": "6.0.0", "channel": "nightly"},
            {"version": "6.0.0", "channel": "stable", "state_schema": True},
            {"version": "6.0.0", "channel": "stable", "state_schema": 0},
            {"version": "6.0.0", "channel": "stable", "built_at": 123},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(versioning.InvalidBuildInfo):
                    versioning.BuildInfo.from_dict(bad)

    def test_read_build_info_prefers_file_and_falls_back_to_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "VERSION").write_text("6.2.0\n", encoding="utf-8")
            fallback = versioning.read_build_info(resource_dir=base, version_file=base / "VERSION")
            self.assertEqual(str(fallback.version), "6.2.0")
            self.assertEqual(fallback.channel, "stable")
            self.assertEqual(fallback.state_schema, versioning.CURRENT_STATE_SCHEMA)

            info = versioning.build_info_from_version("6.2.0-beta.1", channel="beta")
            versioning.write_build_info(base / "build_info.json", info)
            loaded = versioning.read_build_info(resource_dir=base)
            self.assertEqual(loaded, info)

    def test_read_build_info_rejects_corrupt_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "build_info.json").write_text("{not json", encoding="utf-8")
            with self.assertRaises(versioning.InvalidBuildInfo):
                versioning.read_build_info(resource_dir=base)

    def test_installed_info_round_trip_and_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            exe = base / "Switchback.exe"
            exe.write_bytes(b"fake exe bytes")
            digest = hashlib.sha256(b"fake exe bytes").hexdigest()
            path = base / "installed.json"
            info = versioning.record_installed_info(
                version="6.0.0",
                channel="beta",
                state_schema=1,
                executable=exe,
                source="deploy",
                installed_at=1234,
                path=path,
            )
            self.assertEqual(info.executable_sha256, digest)
            loaded = versioning.read_installed_info(path)
            self.assertEqual(loaded, info)
            self.assertEqual(loaded.to_dict()["version"], "6.0.0")
            self.assertEqual(loaded.channel, "beta")

    def test_installed_info_missing_returns_none_and_corrupt_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.assertIsNone(versioning.read_installed_info(base / "installed.json"))
            (base / "installed.json").write_text("[]", encoding="utf-8")
            with self.assertRaises(versioning.InvalidInstalledInfo):
                versioning.read_installed_info(base / "installed.json")
        for bad in (
            {"version": "6.0.0", "channel": "nightly"},
            {"version": "6.0.0", "state_schema": 0},
            {"version": "6.0.0", "installed_at": "now"},
            {"version": "6.0.0", "executable_sha256": "zz"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(versioning.InvalidInstalledInfo):
                    versioning.InstalledInfo.from_dict(bad)

    def test_build_kind_defaults_release_and_marks_dev(self) -> None:
        legacy = {"version": "6.0.0", "channel": "stable", "state_schema": 1}
        info = versioning.BuildInfo.from_dict(legacy)
        self.assertEqual(info.build_kind, "release")
        self.assertFalse(info.is_dev)

        dev = versioning.build_info_from_version(
            "0.0.0-dev.abc123.dirty", channel="stable", build_kind="dev"
        )
        self.assertTrue(dev.is_dev)
        self.assertEqual(dev.build_kind, "dev")
        self.assertEqual(dev.to_dict()["build_kind"], "dev")
        self.assertEqual(versioning.BuildInfo.from_dict(dev.to_dict()), dev)

        for bad in ("nightly", "", None, 1):
            with self.subTest(bad=bad):
                with self.assertRaises(versioning.InvalidBuildInfo):
                    versioning.BuildInfo.from_dict(
                        {
                            "version": "6.0.0",
                            "channel": "stable",
                            "state_schema": 1,
                            "build_kind": bad,
                        }
                    )

    def test_validate_release_version_rejects_dev_and_wrong_channel(self) -> None:
        self.assertEqual(versioning.validate_release_version("1.2.3", "stable"), "stable")
        self.assertEqual(
            versioning.validate_release_version("1.2.3-beta.2", "beta"), "beta"
        )
        for version, channel in (
            ("0.0.0-dev.abc123", "stable"),
            ("0.0.0-dev.abc123", "beta"),
            ("1.2.3-beta.1", "stable"),
            ("1.2.3", "beta"),
            ("1.2.3-rc.1", "beta"),
            ("v1.2.3", "stable"),
        ):
            with self.subTest(version=version, channel=channel):
                with self.assertRaises(versioning.VersionError):
                    versioning.validate_release_version(version, channel)

    def test_version_summary_marks_dev_builds(self) -> None:
        self.assertNotIn("dev build", versioning.version_summary())
        with mock.patch.object(versioning, "APP_BUILD_KIND", "dev"):
            self.assertIn(", dev build)", versioning.version_summary())

    def test_repository_identity_is_0_0_1(self) -> None:
        self.assertEqual((ROOT / "VERSION").read_text(encoding="utf-8").strip(), "0.0.1")
        build = versioning.current_build_info()
        self.assertEqual(str(build.version), "0.0.1")
        self.assertEqual(build.channel, "stable")
        self.assertEqual(build.build_kind, "release")
        self.assertFalse(build.is_dev)
        self.assertEqual(build.state_schema, versioning.CURRENT_STATE_SCHEMA)
        self.assertEqual(versioning.APP_VERSION, "0.0.1")

    def test_cli_prints_version_and_writes_build_info(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = versioning._cli(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("Switchback 0.0.1", out.getvalue())
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "build_info.json"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = versioning._cli(
                    [
                        "--write-build-info",
                        str(target),
                        "--channel",
                        "beta",
                        "--commit",
                        "deadbeef",
                        "--built-at",
                        "2026-01-02T03:04:05Z",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(target.is_file())
            data = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "0.0.1")
            self.assertEqual(data["channel"], "beta")
            self.assertEqual(data["git_commit"], "deadbeef")
            self.assertEqual(data["built_at"], "2026-01-02T03:04:05Z")
            self.assertEqual(data["build_kind"], "release")
            self.assertEqual(data["state_schema"], versioning.CURRENT_STATE_SCHEMA)

            dev_target = Path(tmp) / "dev_info.json"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = versioning._cli(
                    [
                        "--write-build-info",
                        str(dev_target),
                        "--version-string",
                        "0.0.0-dev.abc123.dirty",
                        "--channel",
                        "stable",
                        "--build-kind",
                        "dev",
                        "--state-schema",
                        "1",
                        "--commit",
                        "abc123",
                        "--built-at",
                        "2026-01-02T03:04:06Z",
                    ]
                )
            self.assertEqual(rc, 0)
            dev_data = json.loads(dev_target.read_text(encoding="utf-8"))
            self.assertEqual(dev_data["version"], "0.0.0-dev.abc123.dirty")
            self.assertEqual(dev_data["build_kind"], "dev")
            self.assertEqual(dev_data["git_commit"], "abc123")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = versioning._cli(
                    ["--validate-release", "0.0.1", "--channel", "stable"]
                )
            self.assertEqual(rc, 0)
            self.assertIn("OK: 0.0.1 (stable)", out.getvalue())

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = versioning._cli(
                    ["--validate-release", "0.0.0-dev.abc123", "--channel", "stable"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("not a stable version", err.getvalue())


class VersionUiAndDoctorTests(unittest.TestCase):
    def test_window_title_and_cli_version_use_versioning(self) -> None:
        self.assertEqual(avatar_ui.WINDOW_TITLE, "Switchback v0.0.1 - Made by Avatar")
        out = io.StringIO()
        with mock.patch.object(avatar_ui, "_attach_parent_console", return_value=None), \
                contextlib.redirect_stdout(out):
            rc = avatar_ui._run_cli_mode(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("Switchback 0.0.1", out.getvalue())

    def test_version_state_reports_missing_and_valid_installed_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "dest"
            dest.mkdir()
            with mock.patch.object(avatar_ui, "DEST_DIR", dest):
                state = avatar_ui._version_state()
                self.assertEqual(state["current"], "0.0.1")
                self.assertIsNone(state["installed"])
                self.assertEqual(state["installed_version"], "")
                versioning.record_installed_info(
                    version="0.0.1", channel="stable", path=dest / "installed.json"
                )
                state = avatar_ui._version_state()
                self.assertEqual(state["installed_version"], "0.0.1")
                self.assertEqual(state["installed"]["channel"], "stable")

    def test_deploy_stamps_scripts_and_installed_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "opencode-unlimited"
            scripts = dest / "scripts"
            bin_dir = dest / "bin"
            scripts.mkdir(parents=True)
            bin_dir.mkdir(parents=True)
            with mock.patch.object(avatar_ui, "DEST_DIR", dest), \
                    mock.patch.object(avatar_ui, "SCRIPTS_DIR", scripts), \
                    mock.patch.object(avatar_ui, "BIN_DIR", bin_dir), \
                    mock.patch.object(avatar_ui, "ensure_dirs"), \
                    mock.patch.object(avatar_ui.sys, "frozen", True, create=True), \
                    mock.patch.object(avatar_ui.shutil, "which", return_value=None):
                avatar_ui._deploy_scripts_and_shims()

            self.assertEqual((scripts / "VERSION").read_text(encoding="utf-8").strip(), "0.0.1")
            self.assertTrue((scripts / "build_info.json").is_file())
            self.assertTrue((bin_dir / "opencode.cmd").is_file())
            installed = versioning.read_installed_info(dest / "installed.json")
            self.assertIsNotNone(installed)
            self.assertEqual(str(installed.version), "0.0.1")
            self.assertEqual(installed.channel, "stable")
            self.assertEqual(installed.source, "deploy")
            self.assertTrue(installed.executable_sha256)

    def test_deploy_does_not_touch_unrelated_data_root_in_tests(self) -> None:
        """A redirected scripts directory must not stamp the real DEST_DIR."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dest = base / "dest"
            scripts = base / "scripts"
            bin_dir = base / "bin"
            for p in (dest, scripts, bin_dir):
                p.mkdir()
            with mock.patch.object(avatar_ui, "DEST_DIR", dest), \
                    mock.patch.object(avatar_ui, "SCRIPTS_DIR", scripts), \
                    mock.patch.object(avatar_ui, "BIN_DIR", bin_dir), \
                    mock.patch.object(avatar_ui, "ensure_dirs"), \
                    mock.patch.object(avatar_ui.sys, "frozen", True, create=True), \
                    mock.patch.object(avatar_ui.shutil, "which", return_value=None):
                avatar_ui._deploy_scripts_and_shims()
            self.assertFalse((dest / "installed.json").exists())
            self.assertTrue((scripts / "VERSION").is_file())

    def test_doctor_version_check_matches_full_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dest = base / "dest"
            scripts = dest / "scripts"
            scripts.mkdir(parents=True)
            exe = dest / "Switchback.exe"
            exe.write_bytes(b"switchback binary")
            digest = versioning.file_sha256(exe)
            build = versioning.current_build_info()
            (scripts / "VERSION").write_text(f"{build.version}\n", encoding="utf-8")
            versioning.write_build_info(scripts / "build_info.json", build)
            versioning.record_installed_info(
                version=build.version,
                channel=build.channel,
                state_schema=build.state_schema,
                executable=exe,
                source="installer",
                path=dest / "installed.json",
            )
            update_file = dest / "updates" / "state.json"
            update_file.parent.mkdir()
            update_file.write_text(
                json.dumps({"status": "committed", "target_version": "0.0.1"}),
                encoding="utf-8",
            )
            out = io.StringIO()
            with self._doctor_paths(dest, scripts, out):
                doctor._report_version()
            text = out.getvalue()
            self.assertNotIn("[X]", text)
            self.assertIn("version 0.0.1", text)
            self.assertIn("installed executable matches installed.json", text)
            self.assertIn("last update: committed", text)
            self.assertEqual(doctor._FAILURE_COUNT, 0)

    def test_doctor_version_check_flags_mismatches(self) -> None:
        build = versioning.current_build_info()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dest = base / "dest"
            scripts = dest / "scripts"
            scripts.mkdir(parents=True)
            exe = dest / "Switchback.exe"
            exe.write_bytes(b"switchback binary")
            versioning.write_build_info(scripts / "build_info.json", build)
            versioning.record_installed_info(
                version=build.version,
                channel=build.channel,
                state_schema=build.state_schema,
                executable=exe,
                path=dest / "installed.json",
            )

            # installed version differs
            versioning.record_installed_info(
                version="5.0.0", channel="stable", state_schema=1, path=dest / "installed.json"
            )
            out = io.StringIO()
            with self._doctor_paths(dest, scripts, out):
                doctor._report_version()
            self.assertIn("installed.json version 5.0.0 != running app 0.0.1", out.getvalue())
            self.assertGreater(doctor._FAILURE_COUNT, 0)

            # scripts version differs
            versioning.record_installed_info(
                version=build.version,
                channel=build.channel,
                state_schema=build.state_schema,
                executable=exe,
                path=dest / "installed.json",
            )
            versioning.write_build_info(
                scripts / "build_info.json",
                versioning.build_info_from_version("0.0.2", channel="stable"),
            )
            out = io.StringIO()
            with self._doctor_paths(dest, scripts, out):
                doctor._report_version()
            self.assertIn("deployed scripts are version 0.0.2", out.getvalue())
            self.assertGreater(doctor._FAILURE_COUNT, 0)

            # exe bytes change after install
            versioning.write_build_info(scripts / "build_info.json", build)
            exe.write_bytes(b"tampered binary")
            out = io.StringIO()
            with self._doctor_paths(dest, scripts, out):
                doctor._report_version()
            self.assertIn("does not match installed.json", out.getvalue())
            self.assertGreater(doctor._FAILURE_COUNT, 0)

            # rolled back update is warned, not a failed health check
            exe.write_bytes(b"switchback binary")
            versioning.record_installed_info(
                version=build.version,
                channel=build.channel,
                state_schema=build.state_schema,
                executable=exe,
                path=dest / "installed.json",
            )
            update_file = dest / "updates" / "state.json"
            update_file.parent.mkdir()
            update_file.write_text(
                json.dumps({"status": "rolled_back", "target_version": "0.1.0"}),
                encoding="utf-8",
            )
            out = io.StringIO()
            with self._doctor_paths(dest, scripts, out):
                doctor._report_version()
            self.assertIn("[!]  last update: rolled_back (target 0.1.0)", out.getvalue())
            self.assertEqual(doctor._FAILURE_COUNT, 0)

    def test_doctor_marks_dev_builds(self) -> None:
        dev_build = versioning.build_info_from_version(
            "0.0.0-dev.abc123.dirty", channel="stable", build_kind="dev"
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dest = base / "dest"
            scripts = dest / "scripts"
            scripts.mkdir(parents=True)
            out = io.StringIO()
            with mock.patch.object(
                versioning, "current_build_info", return_value=dev_build
            ), self._doctor_paths(dest, scripts, out):
                doctor._report_version()
            self.assertIn("app version: 0.0.0-dev.abc123.dirty", out.getvalue())
            self.assertIn("(stable, state schema 1, dev build)", out.getvalue())

    @contextlib.contextmanager
    def _doctor_paths(self, dest: Path, scripts: Path, out: io.StringIO):
        doctor._FAILURE_COUNT = 0
        with mock.patch.object(doctor, "DEST_DIR", dest), \
                mock.patch.object(doctor, "INSTALLED_INFO_FILE", dest / "installed.json"), \
                mock.patch.object(
                    doctor, "SCRIPTS_BUILD_INFO_FILE", scripts / "build_info.json"
                ), \
                mock.patch.object(doctor, "SCRIPTS_VERSION_FILE", scripts / "VERSION"), \
                mock.patch.object(
                    doctor, "UPDATE_STATE_FILE", dest / "updates" / "state.json"
                ), \
                contextlib.redirect_stdout(out):
            yield


if __name__ == "__main__":
    unittest.main()
