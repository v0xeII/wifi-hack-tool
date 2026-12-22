"""Unit tests for the stick open modem API and safe app-only flasher."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wifi_tool import bruce, flasher, settings


class CapabilitiesParserTests(unittest.TestCase):
    def test_detects_api_v2_ready_firmware(self):
        info = "Bruce vdev\nDevice: M5StickC Plus2\n# "
        wtinfo = (
            "WT_INFO board=M5StickC Plus2 heap=55139 psram=2086088 "
            "flash=8388608 api=2 caps=scan,clients,capture,find,spectrum,deauth,deauthap "
            "build=Dec 22 2026 16:40:00\n# "
        )
        caps = bruce.parse_capabilities(info, wtinfo)
        self.assertEqual(caps.status, "ready")
        self.assertEqual(caps.api_version, 2)
        self.assertEqual(caps.device, "M5StickC Plus2")
        self.assertEqual(caps.heap, 55139)
        self.assertEqual(caps.psram, 2086088)
        self.assertEqual(caps.flash, 8388608)
        self.assertTrue(caps.supports("scan"))
        self.assertTrue(caps.supports("clients"))
        self.assertTrue(caps.supports("deauthap"))
        self.assertFalse(caps.is_stock_bruce)
        self.assertFalse(caps.needs_flash)

    def test_detects_outdated_toolkit_without_wtscan(self):
        info = "Bruce vdev\nDevice: M5StickC Plus2\n# "
        wtinfo = "WT_INFO board=M5StickC Plus2 heap=55139 psram=2086088 flash=8388608 build=Dec 19 2026 15:48:18\n# "
        caps = bruce.parse_capabilities(info, wtinfo)
        self.assertEqual(caps.status, "outdated_toolkit")
        self.assertFalse(caps.supports("scan"))
        self.assertTrue(caps.supports("capture"))
        self.assertTrue(caps.needs_flash)
        self.assertFalse(caps.is_stock_bruce)

    def test_detects_stock_bruce(self):
        info = "Bruce v1.10\nDevice: M5StickC Plus2\n# "
        wtinfo = "ERROR: Command not found at 'wtinfo'\n# "
        caps = bruce.parse_capabilities(info, wtinfo)
        self.assertEqual(caps.status, "stock_bruce")
        self.assertTrue(caps.is_stock_bruce)
        self.assertTrue(caps.needs_flash)
        self.assertEqual(caps.device, "M5StickC Plus2")

    def test_detects_unknown_reply(self):
        caps = bruce.parse_capabilities("hello", "world")
        self.assertEqual(caps.status, "unknown")
        self.assertFalse(caps.needs_flash)


class ScanOutputParserTests(unittest.TestCase):
    def test_parses_utf8_cyrillic_spaces_dedups_and_sorts(self):
        home_hex = "Домашняя сеть".encode("utf-8").hex()
        cafe_hex = "Cafe Free".encode("utf-8").hex()
        raw = "\n".join([
            "COMMAND: wtscan",
            f"WT_AP bssid=AA:BB:CC:DD:EE:01 ch=6 rssi=-70 enc=WPA2-Personal ssid_hex={home_hex}",
            f"WT_AP bssid=aa:bb:cc:dd:ee:01 ch=6 rssi=-52 enc=WPA2-Personal ssid_hex={home_hex}",
            f"WT_AP bssid=11:22:33:44:55:66 ch=1 rssi=-45 enc=Open ssid_hex={cafe_hex}",
            "WT_SCAN_AP_END count=3",
        ])
        nets = bruce.parse_scan_output(raw)
        self.assertEqual(len(nets), 2)
        self.assertEqual(nets[0].ssid, "Cafe Free")
        self.assertEqual(nets[0].protection, "")
        self.assertEqual(nets[0].signal, 100)
        self.assertEqual(nets[1].ssid, "Домашняя сеть")
        self.assertEqual(nets[1].bssid, "aa:bb:cc:dd:ee:01")
        self.assertEqual(nets[1].protection, "CCMP")
        self.assertEqual(nets[1].signal, 96)
        self.assertEqual(nets[1].radio, "2.4 ГГц (стик)")


class BoardSendTimeoutTests(unittest.TestCase):
    def test_scan_networks_disables_idle_timeout(self):
        board = bruce.Board(bruce.BoardInfo(port="COM5", description="CH9102"))
        reply = (
            "COMMAND: wtscan\n"
            "WT_AP bssid=AA:BB:CC:DD:EE:01 ch=6 rssi=-60 enc=WPA2-Personal ssid_hex=54657374\n"
            "WT_SCAN_AP_END count=1\n# "
        )
        with patch.object(board, "send", return_value=reply) as mock_send:
            nets = board.scan_networks(timeout=15.0)
        mock_send.assert_called_once_with("wtscan", timeout=15.0, idle_timeout=None)
        self.assertEqual(len(nets), 1)
        self.assertEqual(nets[0].ssid, "Test")

    def test_parse_clients_output_and_scan_clients_command(self):
        raw = "\n".join([
            "COMMAND: wtclients 350 1,6,11",
            "WT_CLIENTS bssid=AA:BB:CC:DD:EE:01 count=4",
            "WT_CLIENTS bssid=11:22:33:44:55:66 count=1",
            "WT_CLIENTS bssid=bad count=3",
            "WT_CLIENTS_END total_aps=2 total_clients=5 channels=3 dwell_ms=350",
            "# ",
        ])
        parsed = bruce.parse_clients_output(raw)
        self.assertEqual(parsed, {"aabbccddeeff"[:-2] + "01": 4, "112233445566": 1})

        board = bruce.Board(bruce.BoardInfo(port="COM5", description="CH9102"))
        with patch.object(board, "send", return_value=raw) as mock_send:
            res = board.scan_clients([1, 6, 11, 6, 36], dwell_ms=350)
        mock_send.assert_called_once_with("wtclients 350 1,6,11", timeout=10.0, idle_timeout=None)
        self.assertEqual(res["aabbccddee01"], 4)
        self.assertEqual(res["112233445566"], 1)

        with patch.object(board, "send", return_value=raw) as mock_send_long:
            board.scan_clients([6], dwell_ms=3500)
        mock_send_long.assert_called_once_with("wtclients 3500 6", timeout=10.0, idle_timeout=None)


class FlasherSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _make_fw(self, name: str, first: bytes, size: int) -> Path:
        path = self.root / name
        path.write_bytes(first + b"\x00" * max(0, size - len(first)))
        return path

    def test_validate_rejects_bad_magic_tiny_and_oversized(self):
        bad_magic = self._make_fw("bad.bin", b"\x00", 200_000)
        with self.assertRaisesRegex(ValueError, "0xE9"):
            flasher.validate_firmware(bad_magic)

        tiny = self._make_fw("tiny.bin", b"\xe9", 1024)
        with self.assertRaisesRegex(ValueError, "мал"):
            flasher.validate_firmware(tiny)

        huge = self._make_fw("huge.bin", b"\xe9", flasher.MAX_APP_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "раздела app"):
            flasher.validate_firmware(huge)

        good = self._make_fw("good.bin", b"\xe9", 200_000)
        flasher.validate_firmware(good)

    def test_build_command_always_targets_app_offset_only(self):
        good = self._make_fw("good.bin", b"\xe9", 200_000)
        cmd = flasher.build_flash_command("COM5", good, esptool_cmd=["esptool.exe"])
        self.assertIn("0x10000", cmd)
        self.assertNotIn("0x0", cmd)
        self.assertIn("--flash_mode", cmd)
        self.assertIn("keep", cmd)
        self.assertEqual(cmd[-2:], ["0x10000", str(good)])
        self.assertIn("--port", cmd)
        self.assertEqual(cmd[cmd.index("--port") + 1], "COM5")


class ScanSourceSettingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict("os.environ", {settings.first_run.ENV_STATE_DIR: self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        settings.forget()
        self.addCleanup(settings.forget)

    def test_scan_source_persists_and_validates(self):
        self.assertEqual(settings.scan_source(), "auto")
        settings.set_scan_source("stick")
        self.assertEqual(settings.scan_source(), "stick")
        settings.set_scan_source("invalid")
        self.assertEqual(settings.scan_source(), "stick")
        settings.set_scan_source("pc")
        self.assertEqual(settings.scan_source(), "pc")


if __name__ == "__main__":
    unittest.main()
