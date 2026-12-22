"""Deleting a capture from the result screen: only the chosen file and its hashes."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("WIFI_TOOL_NO_BOARD", "1")

from wifi_tool import capture_store
from wifi_tool.models import CrackResult, Network, RunRequest
from wifi_tool.options import CrackOptions
from wifi_tool.ui import dialogs, state
from wifi_tool.ui.pages.network import result as result_screen


class CaptureStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.capture = self.folder / "Fixture-20261219-120000.pcapng"
        self.hash22000 = self.folder / "Fixture-20261219-120000.22000"
        self.hashhc = self.folder / "Fixture-20261219-120000.hc22000"
        self.essid = self.folder / "Fixture-20261219-120000.essid.txt"
        self.other = self.folder / "other.pcapng"
        for path in (self.capture, self.hash22000, self.hashhc, self.essid, self.other):
            path.write_bytes(b"fixture")

    def test_related_files_are_the_capture_and_same_stem_hashes_only(self):
        self.assertEqual(
            capture_store.related_files(self.capture),
            [self.capture, self.hash22000, self.hashhc],
        )
        self.assertEqual(capture_store.related_files(self.hash22000), [self.hash22000])

    def test_delete_removes_capture_and_hashes_but_leaves_unrelated_files(self):
        deleted = capture_store.delete_capture(self.capture)
        self.assertEqual(deleted, [self.capture, self.hash22000, self.hashhc])
        for path in deleted:
            self.assertFalse(path.exists())
        self.assertTrue(self.essid.exists())
        self.assertTrue(self.other.exists())

    def test_non_capture_suffix_is_refused_without_touching_it(self):
        with self.assertRaises(capture_store.CaptureDeleteError):
            capture_store.delete_capture(self.essid)
        self.assertTrue(self.essid.exists())

    def test_missing_file_reports_rather_than_pretending_success(self):
        missing = self.folder / "gone.pcap"
        with self.assertRaisesRegex(capture_store.CaptureDeleteError, "не найден"):
            capture_store.delete_capture(missing)


class ResultDeleteButtonTests(unittest.TestCase):
    def setUp(self):
        state.reset()
        dialogs.clear()
        self.addCleanup(state.reset)
        self.addCleanup(dialogs.clear)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.capture = self.folder / "run.pcapng"
        self.capture.write_bytes(b"cap")
        (self.folder / "run.22000").write_bytes(b"hash")
        self.request = RunRequest("file", CrackOptions(), capture_path=str(self.capture))
        state.result.set(CrackResult(network=Network("Fixture", "aa:bb:cc:dd:ee:ff"),
                                     method="захват", request=self.request))

    def labels(self):
        return [action.label for action in result_screen.result_actions()]

    def test_button_is_offered_for_an_existing_capture(self):
        self.assertIn("Удалить захват", self.labels())

    def test_button_is_not_offered_without_a_capture_file(self):
        state.result.set(CrackResult(network=Network("Fixture", "aa:bb:cc:dd:ee:ff"),
                                     method="захват",
                                     request=RunRequest("auto", CrackOptions())))
        self.assertNotIn("Удалить захват", self.labels())
        self.capture.unlink()
        (self.folder / "run.22000").unlink()
        state.result.set(CrackResult(network=Network("Fixture", "aa:bb:cc:dd:ee:ff"),
                                     method="захват", request=self.request))
        self.assertNotIn("Удалить захват", self.labels())

    def test_delete_requires_confirmation_and_defaults_to_cancel(self):
        action = next(a for a in result_screen.result_actions() if a.label == "Удалить захват")
        action.run()
        dialog = dialogs.stack.peek()[-1]
        self.assertEqual(dialog.title, "Удалить захват?")
        items = dialog.items
        cancel = next(i for i, item in enumerate(items) if item.label == "Отмена")
        confirm = next(i for i, item in enumerate(items) if item.label == "Удалить")
        self.assertEqual(dialog.selected, cancel, "the destructive choice must not be default")
        self.assertTrue(items[confirm].danger)
        self.assertTrue(self.capture.exists(), "opening the confirmation must not delete anything")
        dialogs.submit(confirm)
        self.assertFalse(self.capture.exists())
        self.assertFalse((self.folder / "run.22000").exists())
        self.assertNotIn("Удалить захват", self.labels())
        self.assertIn("Захват удалён", dialogs.stack.peek()[-1].title)
        self.assertIn("Удалён захват: run.pcapng", "\n".join(state.log.peek()))


if __name__ == "__main__":
    unittest.main()
