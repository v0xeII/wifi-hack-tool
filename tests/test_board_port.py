"""The stick on any computer, and one menu across screens.

Two promises are checked here, both about what stays the same when nothing else
does:

* the board is found by USB id automatically, and a port the user picked by
  hand is remembered and tried first -- including on a stick whose USB id is
  not in the known list;
* every screen offers the same shared commands in the same order, so the menu
  is one thing to learn. The spectrum screen used to fall through to the scan
  actions, which is exactly the kind of per-screen difference this fixes.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from wifi_tool import bruce, profiles, settings
from wifi_tool.models import Network
from wifi_tool.ui import commands, state


def fake_port(device, description="USB Serial", vid=None, pid=None):
    """What pyserial's comports() entry looks like for one port."""
    return SimpleNamespace(device=device, description=description, vid=vid, pid=pid)


class BoardPortTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, {settings.first_run.ENV_STATE_DIR: self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        # The UI suite turns the board off globally; this module is about it.
        off = patch.object(bruce, "DISABLED", False)
        off.start()
        self.addCleanup(off.stop)
        clear = patch.dict(os.environ, {"WIFI_TOOL_NO_BOARD": ""})
        clear.start()
        self.addCleanup(clear.stop)
        settings.forget()

    def test_chosen_port_survives_a_restart_and_can_be_reset(self):
        self.assertEqual(settings.board_port(), "")
        settings.set_board_port("COM7")
        self.assertEqual(settings.board_port(), "COM7")
        # A fresh read from disk, as the next launch would do it.
        settings._cache = None
        self.assertEqual(settings.board_port(), "COM7")
        settings.set_board_port("")
        self.assertEqual(settings.board_port(), "")

    def test_auto_detection_finds_known_usb_ids(self):
        ports = [fake_port("COM1", "Communications Port"),
                 fake_port("COM5", "CH9102", 0x1A86, 0x55D4)]
        with patch.object(bruce.list_ports, "comports", return_value=ports):
            found = bruce.find_boards()
        self.assertEqual([info.port for info in found], ["COM5"])

    def test_a_hand_picked_port_is_included_and_first_even_when_unknown(self):
        settings.set_board_port("COM9")
        ports = [fake_port("COM3", "CH340", 0x1A86, 0x7523),
                 fake_port("COM9", "USB Serial")]
        with patch.object(bruce.list_ports, "comports", return_value=ports):
            found = bruce.find_boards()
        self.assertEqual([info.port for info in found], ["COM9", "COM3"])

    def test_manual_picker_sees_every_port_not_only_boards(self):
        ports = [fake_port("COM1"), fake_port("COM5", "CH9102", 0x1A86, 0x55D4)]
        with patch.object(bruce.list_ports, "comports", return_value=ports):
            self.assertEqual({info.port for info in bruce.all_ports()}, {"COM1", "COM5"})


class SharedMenuTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, {settings.first_run.ENV_STATE_DIR: self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        state.reset()
        self.addCleanup(state.reset)
        history = patch.object(profiles, "HISTORY_ENABLED", True)
        history.start()
        self.addCleanup(history.stop)
        state.networks.set([Network("Home", "aa:bb:cc:dd:ee:ff", 6, 80,
                                    "WPA2-Personal", "CCMP")])
        state.selected.set(0)
        state.audit_network.set(state.networks.peek()[0])

    def labels(self, phase: str) -> list[str]:
        state.phase.set(phase)
        return [item.label for item in commands.available()]

    def test_every_screen_offers_the_same_shared_commands(self):
        shared = {"Параметры", "Стик и порт", "Справка", "Выход"}
        for phase in ("scan", "audit", "saved", "finder", "spectrum"):
            with self.subTest(phase=phase):
                self.assertTrue(shared <= set(self.labels(phase)),
                                f"{phase}: {sorted(shared - set(self.labels(phase)))}")

    def test_the_menu_has_no_duplicate_entries(self):
        for phase in ("start", "scan", "audit", "saved", "crack_form", "result",
                      "finder", "spectrum"):
            with self.subTest(phase=phase):
                labels = self.labels(phase)
                self.assertEqual(len(labels), len(set(labels)), phase)

    def test_the_spectrum_screen_gets_its_own_actions_not_the_scan_ones(self):
        labels = self.labels("spectrum")
        self.assertIn("Сканировать", labels)
        self.assertNotIn("Отчёт", labels)

    def test_a_blocking_flow_gets_only_its_own_commands(self):
        labels = self.labels("crack")
        self.assertNotIn("Стик и порт", labels)
        self.assertNotIn("Захваты с платы", labels)


if __name__ == "__main__":
    unittest.main()
