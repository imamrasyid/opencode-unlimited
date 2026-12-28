"""The desktop copy patch: what it rewrites, and what it refuses to touch.

Every test builds a small archive with the same layout the real one uses, so the
offset arithmetic, the read-back check and the byte-exact restore are exercised
without needing OpenCode Desktop installed.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import desktop_brand

BUNDLE = (
    'J({"dialog.usageExceeded.freeTier.title":`Free limit reached`,'
    '"dialog.usageExceeded.freeTier.description":`Subscribe to OpenCode Go for reliable access '
    'to the best open-source models for $10/month.`,'
    '"dialog.usageExceeded.freeTier.actionLabel":`Subscribe`,'
    '"ui.sessionTurn.error.freeUsageExceeded":`Free usage exceeded`,'
    '"desktop.menu.app":`OpenCode`});'
)
HTML = "<!doctype html><head><title data-sm>OpenCode</title></head><body></body></html>"
PACKAGE = b'{"name":"@opencode/desktop","version":"2.3.0"}'
OTHER_JS = "export const unrelated = 1;"


def nest(header: dict, path: tuple[str, ...], meta: dict) -> None:
    node = header
    for part in path[:-1]:
        node = node["files"].setdefault(part, {"files": {}})
    node["files"][path[-1]] = meta


def build_archive(root: Path, files: dict[tuple[str, ...], bytes] | None = None) -> Path:
    """A real archive layout: header with offsets, then the data section."""
    files = files or {
        ("out", "renderer", "assets", "main-TEST.js"): BUNDLE.encode(),
        ("out", "renderer", "index.html"): HTML.encode(),
        ("out", "renderer", "assets", "route-TEST.js"): OTHER_JS.encode(),
        ("package.json",): PACKAGE,
    }
    header: dict = {"files": {}}
    offset = 0
    for path, data in files.items():
        nest(header, path, {"size": len(data), "offset": str(offset)})
        offset += len(data)
    prelude = desktop_brand._archive_prelude(header)
    target = root / "resources" / "app.asar"
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as handle:
        handle.write(prelude)
        for data in files.values():
            handle.write(data)
    return target


def build_exe(root: Path, integrity: str) -> Path:
    exe = root / "OpenCode.exe"
    states = bytearray(b"0" * 9)
    states[desktop_brand.ASAR_INTEGRITY_FUSE] = ord(integrity)
    exe.write_bytes(b"MZ" + b"\0" * 64 + desktop_brand.FUSE_MAGIC + b"\x01\x09" + bytes(states))
    return exe


class DesktopBrandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.install = self.root / "install"
        self.install.mkdir()
        self.state_dir = self.root / "state"
        self.asar = build_archive(self.install)
        build_exe(self.install, "0")
        self.original = self.asar.read_bytes()
        self._patches = [
            mock.patch.object(desktop_brand, "install_dir", return_value=self.install),
            mock.patch.object(desktop_brand, "app_is_open", return_value=False),
            mock.patch.object(desktop_brand, "STATE_DIR", self.state_dir),
            mock.patch.object(desktop_brand, "STATE_FILE", self.state_dir / "state.json"),
            mock.patch.object(desktop_brand, "HEADER_COPY", self.state_dir / "header.bin"),
            mock.patch.object(desktop_brand, "INTENT_FILE", self.state_dir / "wanted.flag"),
            mock.patch.object(desktop_brand, "BRAND_LOG_FILE", self.state_dir / "brand.log"),
        ]
        for patch in self._patches:
            patch.start()
            self.addCleanup(patch.stop)

    def read_entry(self, path: tuple[str, ...]) -> bytes:
        with self.asar.open("rb") as handle:
            header, start = desktop_brand._archive_header(handle)
            return desktop_brand._entry_bytes(handle, start, desktop_brand._node_at(header, path))

    # -- the archive itself --------------------------------------------

    def test_the_header_round_trips_to_the_same_data_offset(self) -> None:
        with self.asar.open("rb") as handle:
            header, start = desktop_brand._archive_header(handle)
        encoded = desktop_brand._archive_prelude(header)

        self.assertEqual(len(encoded), start)
        self.assertEqual(encoded[: len(encoded) - 1], self.original[: start - 1])

    def test_offsets_are_strings_exactly_like_the_real_archive(self) -> None:
        with self.asar.open("rb") as handle:
            header, _start = desktop_brand._archive_header(handle)
        entry = desktop_brand._node_at(header, ("package.json",))

        self.assertIsInstance(entry["offset"], str)
        self.assertIsInstance(entry["size"], int)

    # -- apply ---------------------------------------------------------

    def test_apply_rewrites_the_copy_and_leaves_other_files_alone(self) -> None:
        ok, message = desktop_brand.apply_copy()

        self.assertTrue(ok, message)
        bundle = self.read_entry(("out", "renderer", "assets", "main-TEST.js")).decode()
        self.assertIn("Free allowance used up", bundle)
        self.assertIn("refills on a schedule of its own", bundle)
        self.assertIn("`Pricing`", bundle)
        self.assertIn("Switchback", bundle)
        self.assertNotIn("Subscribe to OpenCode Go", bundle)
        self.assertEqual(self.read_entry(("package.json",)), PACKAGE)
        self.assertEqual(self.read_entry(("out", "renderer", "assets", "route-TEST.js")), OTHER_JS.encode())

    def test_apply_renames_the_window_title(self) -> None:
        desktop_brand.apply_copy()

        html = self.read_entry(("out", "renderer", "index.html")).decode()
        self.assertIn(">Switchback</title>", html)

    def test_apply_reports_the_archive_as_patched(self) -> None:
        desktop_brand.apply_copy()

        state = desktop_brand.copy_status()
        self.assertTrue(state["patched"])
        self.assertTrue(state["supported"])
        self.assertEqual(state["integrity"], False)

    def test_second_apply_changes_nothing(self) -> None:
        desktop_brand.apply_copy()
        size = self.asar.stat().st_size

        ok, message = desktop_brand.apply_copy()

        self.assertTrue(ok)
        self.assertIn("already", message)
        self.assertEqual(self.asar.stat().st_size, size)

    def test_nothing_is_written_while_the_app_is_open(self) -> None:
        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            ok, message = desktop_brand.apply_copy()

        self.assertFalse(ok)
        self.assertIn("is open", message)
        self.assertEqual(self.asar.read_bytes(), self.original)

    def test_a_build_that_checks_its_own_archive_is_left_alone(self) -> None:
        build_exe(self.install, "1")

        ok, message = desktop_brand.apply_copy()

        self.assertFalse(ok)
        self.assertIn("checks its own files", message)
        self.assertEqual(self.asar.read_bytes(), self.original)

    def test_a_build_without_the_copy_is_reported_not_guessed(self) -> None:
        self.asar.unlink()
        build_archive(
            self.install,
            files={("out", "renderer", "assets", "main-OTHER.js"): b"export const x = 1;"},
        )

        ok, message = desktop_brand.apply_copy()

        self.assertFalse(ok)
        self.assertIn("does not carry the copy", message)

    def test_a_failed_read_back_leaves_the_archive_untouched(self) -> None:
        with mock.patch.object(desktop_brand, "_entry_bytes", side_effect=ValueError("probe")):
            ok, _message = desktop_brand.apply_copy()

        self.assertFalse(ok)
        self.assertEqual(self.asar.read_bytes(), self.original)

    # -- restore -------------------------------------------------------

    def test_restore_returns_the_archive_byte_for_byte(self) -> None:
        desktop_brand.apply_copy()
        self.assertNotEqual(self.asar.read_bytes(), self.original)

        ok, message = desktop_brand.restore_copy()

        self.assertTrue(ok, message)
        self.assertEqual(self.asar.read_bytes(), self.original)
        self.assertFalse((self.state_dir / "header.bin").exists())

    def test_restore_on_an_untouched_install_is_a_no_op(self) -> None:
        ok, message = desktop_brand.restore_copy()

        self.assertTrue(ok)
        self.assertIn("already", message)
        self.assertEqual(self.asar.read_bytes(), self.original)

    def test_restore_waits_for_the_app_to_close(self) -> None:
        desktop_brand.apply_copy()
        patched = self.asar.read_bytes()

        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            ok, _message = desktop_brand.restore_copy()

        self.assertFalse(ok)
        self.assertEqual(self.asar.read_bytes(), patched)

    # -- keeping it applied -------------------------------------------

    def test_sync_is_off_until_apply_was_used(self) -> None:
        self.assertEqual(desktop_brand.sync_copy(), "off")

    def test_sync_reports_ok_when_the_patch_is_current(self) -> None:
        desktop_brand.apply_copy()

        self.assertEqual(desktop_brand.sync_copy(), "ok")

    def test_sync_waits_while_the_app_is_open(self) -> None:
        import os

        desktop_brand.apply_copy()
        st = self.asar.stat()
        os.utime(self.asar, (st.st_atime, st.st_mtime + 2.0))

        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            self.assertEqual(desktop_brand.sync_copy(), "waiting")

    def test_an_update_over_the_patch_is_put_back(self) -> None:
        desktop_brand.apply_copy()
        self.asar.unlink()
        build_archive(self.install)

        self.assertEqual(desktop_brand.sync_copy(), "applied")
        bundle = self.read_entry(("out", "renderer", "assets", "main-TEST.js")).decode()
        self.assertIn("Free allowance used up", bundle)

    def test_a_request_made_while_the_app_is_open_lands_after_it_closes(self) -> None:
        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            ok, message = desktop_brand.apply_copy()
            self.assertFalse(ok)
            self.assertIn("is open", message)
            self.assertTrue(desktop_brand.copy_status()["waiting"])
            self.assertEqual(desktop_brand.sync_copy(), "waiting")

        self.assertEqual(desktop_brand.sync_copy(), "applied")
        self.assertFalse(desktop_brand.copy_status()["waiting"])
        bundle = self.read_entry(("out", "renderer", "assets", "main-TEST.js")).decode()
        self.assertIn("Free allowance used up", bundle)

    # -- persistent intents, locking and baseline safety -----------------

    def test_apply_request_on_patched_archive_still_clears_after_close(self) -> None:
        self.assertTrue(desktop_brand.apply_copy()[0])
        before = self.asar.read_bytes()
        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            ok, _message = desktop_brand.apply_copy()
            self.assertFalse(ok)
            status = desktop_brand.copy_status()
            self.assertTrue(status["waiting"])
            self.assertFalse(status["restore_waiting"])
            self.assertEqual(desktop_brand.sync_copy(), "waiting")
        self.assertEqual(desktop_brand.sync_copy(), "applied")
        self.assertFalse(desktop_brand.copy_status()["waiting"])
        self.assertFalse((self.state_dir / "wanted.flag").exists())
        self.assertEqual(self.asar.read_bytes(), before)

    def test_restore_while_open_is_finished_by_sync_after_close(self) -> None:
        desktop_brand.apply_copy()
        patched = self.asar.read_bytes()

        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            ok, message = desktop_brand.restore_copy()
            self.assertFalse(ok)
            self.assertIn("is open", message)
            status = desktop_brand.copy_status()
            self.assertTrue(status["waiting"])
            self.assertTrue(status["restore_waiting"])
            self.assertEqual(desktop_brand.sync_copy(), "waiting")
            self.assertEqual(self.asar.read_bytes(), patched)

        self.assertEqual(desktop_brand.sync_copy(), "restored")
        self.assertEqual(self.asar.read_bytes(), self.original)
        status = desktop_brand.copy_status()
        self.assertFalse(status["waiting"])
        self.assertFalse(status["restore_waiting"])
        self.assertFalse(desktop_brand._restore_intent_path().exists())
        self.assertFalse((self.state_dir / "header.bin").exists())

    def test_apply_and_restore_intents_replace_each_other(self) -> None:
        desktop_brand.apply_copy()
        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            desktop_brand.restore_copy()
            self.assertTrue(desktop_brand._restore_intent_path().is_file())
            desktop_brand.apply_copy()
            self.assertFalse(desktop_brand._restore_intent_path().exists())
            self.assertTrue((self.state_dir / "wanted.flag").is_file())

            desktop_brand.restore_copy()
            self.assertTrue(desktop_brand._restore_intent_path().is_file())
            self.assertFalse((self.state_dir / "wanted.flag").exists())

    def test_a_patched_archive_is_never_saved_as_the_restore_baseline(self) -> None:
        with mock.patch.object(desktop_brand, "_is_patched", return_value=True):
            ok, message = desktop_brand.apply_copy()

        self.assertTrue(ok, message)
        self.assertFalse((self.state_dir / "header.bin").exists())
        self.assertFalse(desktop_brand.copy_status()["restorable"])
        self.assertFalse((self.state_dir / "restore.flag").exists())

    def test_restore_intent_is_dropped_when_the_baseline_is_gone(self) -> None:
        desktop_brand.apply_copy()
        (self.state_dir / "header.bin").unlink()
        with mock.patch.object(desktop_brand, "app_is_open", return_value=True):
            self.assertFalse(desktop_brand.restore_copy()[0])
            self.assertTrue((self.state_dir / "restore.flag").is_file())

        result = desktop_brand.sync_copy()

        self.assertTrue(result.startswith("failed:"))
        self.assertFalse((self.state_dir / "restore.flag").exists())
        patched = self.read_entry(("out", "renderer", "assets", "main-TEST.js")).decode()
        self.assertIn("Free allowance used up", patched)

    def test_restore_intent_on_a_clean_archive_clears_itself(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "restore.flag").write_text("1", encoding="utf-8")

        self.assertEqual(desktop_brand.sync_copy(), "restored")
        self.assertEqual(self.asar.read_bytes(), self.original)
        self.assertFalse((self.state_dir / "restore.flag").exists())

    def test_patch_and_restore_use_a_lock_and_leave_no_temp_files(self) -> None:
        desktop_brand.apply_copy()
        resources = self.install / "resources"
        self.assertEqual(sorted(p.name for p in resources.iterdir()), ["app.asar"])
        self.assertTrue((self.state_dir / "brand.lock").is_file())

        desktop_brand.restore_copy()
        self.assertEqual(sorted(p.name for p in resources.iterdir()), ["app.asar"])

        with mock.patch.object(desktop_brand, "_entry_bytes", side_effect=ValueError("probe")):
            self.assertFalse(desktop_brand.apply_copy()[0])
        self.assertEqual(sorted(p.name for p in resources.iterdir()), ["app.asar"])


if __name__ == "__main__":
    unittest.main()
