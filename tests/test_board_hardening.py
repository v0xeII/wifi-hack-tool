"""Unit tests for M5StickC Plus 2 board protocol, flasher, and capture sync hardening.

Runs completely offline with no hardware, serial port, or esptool required.
"""
from __future__ import annotations

import os
import struct
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import bruce, finder, flasher, hc22000, spectrum  # noqa: E402
from wifi_tool.ui import board_captures  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_pcap_bytes() -> bytes:
    """Return a valid, empty libpcap little-endian file header (24 bytes)."""
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)


def _fake_firmware_bytes(*, magic: int = 0xE9, chip_id: int = 0x0000, size: int = 128 * 1024) -> bytes:
    header = bytearray(24)
    header[0] = magic
    header[12:14] = chip_id.to_bytes(2, "little")
    return bytes(header) + (b"\x00" * (size - 24))


class _FakeSerial:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.written: list[bytes] = []

    def reset_input_buffer(self) -> None:
        pass

    def write(self, data: bytes) -> int:
        self.written.append(data)
        return len(data)

    def flush(self) -> None:
        pass

    def read(self, size: int = 4096) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class _FakeRawBoard:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.written: list[bytes] = []
        self.drained = 0
        self.waited_ready = 0

    def _drain(self) -> None:
        self.drained += 1

    def write_raw(self, data: bytes) -> None:
        self.written.append(data)

    def read_raw(self, size: int = 4096) -> bytes:
        if not self.chunks:
            return b""
        return self.chunks.pop(0)

    def wait_ready(self, *, timeout: float = 1.5, initial: str = "") -> bool:
        self.waited_ready += 1
        return True


# ---------------------------------------------------------------------------
# 1. bruce.py: wtinfo telemetry, wtcaps parsing, line-buffered capture RX, open_first
# ---------------------------------------------------------------------------

def test_parse_capabilities_with_and_without_telemetry() -> None:
    wt_new = (
        "WT_INFO board=M5StickC Plus2 heap=123456 psram=2000000 flash=8388608 "
        "bat=87 uptime=420 fs_free=1500000 api=2 "
        "caps=scan,clients,wep,capture,pmkid,hunt,find,spectrum,deauth,deauthap,caps "
        "build=Dec 23 2026 16:00:00\n"
    )
    caps = bruce.parse_capabilities("Bruce 1.17\nDevice: M5StickC Plus2\n", wt_new)
    assert caps.status == "ready"
    assert caps.device == "M5StickC Plus2"
    assert caps.battery == 87
    assert caps.uptime == 420
    assert caps.fs_free == 1500000
    assert caps.supports("caps")
    assert caps.supports("pmkid")
    assert caps.supports("hunt")
    assert caps.supports("scan")

    # Backwards compatibility: older firmware without bat/uptime/fs_free.
    wt_old = (
        "WT_INFO board=M5StickC Plus2 heap=123456 flash=8388608 api=2 "
        "caps=scan,clients,capture build=Oct 1 2025 10:00:00\n"
    )
    old_caps = bruce.parse_capabilities("Bruce 1.17\n", wt_old)
    assert old_caps.status == "ready"
    assert old_caps.battery is None
    assert old_caps.uptime == 0
    assert old_caps.fs_free == 0
    assert not old_caps.supports("caps")
    print("parse_capabilities telemetry: ok")


def test_parse_caps_output() -> None:
    out = (
        "WT_CAP name=HS_aabbccddeeff_Home.pcap size=1234 crc32=0a1b2c3d\n"
        "WT_CAP name=HS_112233445566_Office.pcap size=567 crc32=BADCRC\n"
        "WT_CAPS_END count=2\n"
    )
    entries = bruce.parse_caps_output(out)
    assert len(entries) == 2
    assert entries[0].name == "HS_aabbccddeeff_Home.pcap"
    assert entries[0].path == f"{bruce.HANDSHAKE_DIR}/HS_aabbccddeeff_Home.pcap"
    assert entries[0].size == 1234
    assert entries[0].crc32 == "0a1b2c3d"
    assert entries[1].crc32 == ""  # malformed CRC ignored gracefully
    print("parse_caps_output: ok")


def test_capture_line_buffered_split_chunks() -> None:
    board = bruce.Board(bruce.BoardInfo(port="COM99"))
    # Split `clients=3 eapol=2 msg1=1 pmkid=1` across separate USB chunks!
    board._serial = _FakeSerial([
        b"Target BSSID: AA:BB:CC:DD:EE:FF\r\nclie",
        b"nts=3 eap",
        b"ol=2 msg1=1 pmk",
        b"id=1\r\n",
        b"Saved PMKID /BrucePCAP/handshakes/HS_aabbccddeeff_Test.pcap\r\n",
    ])
    seen_clients: list[tuple[int, int]] = []
    seen_pmkid: list[int] = []
    seen_lines: list[str] = []
    out = board._run_until_capture_ends(
        "capturehandshake -mac AA:BB:CC:DD:EE:FF -ssid Test -channel 6",
        timeout=3.0,
        on_output=seen_lines.append,
        on_clients=lambda c, e: seen_clients.append((c, e)),
        on_pmkid=seen_pmkid.append,
    )
    assert seen_clients == [(3, 2)], f"expected split clients/eapol parsed, got {seen_clients}"
    assert seen_pmkid == [1], f"expected split pmkid=1 parsed, got {seen_pmkid}"
    assert any("clients=3 eapol=2" in line for line in seen_lines), seen_lines
    assert "HS_aabbccddeeff_Test.pcap" in out
    assert bruce.Board.capture_saved(b"Saved PMKID /BrucePCAP/handshakes/test.pcap\n")
    print("capture line-buffered RX + PMKID telemetry: ok")


def test_open_first_busy_hint() -> None:
    info = bruce.BoardInfo(port="COM5", known=True, label="CH9102")

    def fake_open(self, *, timeout=6.0):
        raise bruce.BoardError(
            "COM5 отвечает, но не печатает консоль Bruce (получено: 'clients=1') — возможно, плата занята"
        )

    with (
        mock.patch.object(bruce, "find_boards", return_value=[info]),
        mock.patch.object(bruce, "_preferred_port", return_value=""),
        mock.patch.object(bruce.Board, "open", fake_open),
    ):
        res = bruce.open_first()
        assert res.board is None
        assert "Похоже, она занята" in res.reason, res.reason
    print("open_first busy hint: ok")


# ---------------------------------------------------------------------------
# 2. finder.py & spectrum.py: fast-fail on WT_ERR / command not found
# ---------------------------------------------------------------------------

def test_finder_fast_fail_and_cleanup() -> None:
    # devices() fails fast on command not found
    b1 = _FakeRawBoard([b"wtdevices 6 8\r\n", b"ERROR: command not found\r\n# "])
    t0 = time.monotonic()
    try:
        finder.FinderClient(b1).devices(6, 30)
    except finder.FinderError:
        pass
    else:
        raise AssertionError("devices() must raise FinderError on command not found")
    assert time.monotonic() - t0 < 2.0
    assert b1.drained == 1 and b1.waited_ready == 1

    # track() fails fast on WT_ERR without waiting 600s or sending brkfind
    b2 = _FakeRawBoard([b"wtfind AA:BB:CC:11:22:33 13\r\n", b"WT_ERR cannot start listener\r\n# "])
    t0 = time.monotonic()
    try:
        finder.FinderClient(b2).track("AA:BB:CC:11:22:33", 13, lambda _r: None, threading.Event())
    except finder.FinderError as exc:
        assert "WT_ERR" in str(exc)
    else:
        raise AssertionError("track() must raise FinderError on WT_ERR")
    assert time.monotonic() - t0 < 2.0
    assert b"brkfind\r\n" not in b2.written
    print("finder fast-fail: ok")


def test_spectrum_fast_fail() -> None:
    b1 = _FakeRawBoard([b"wtspectrum 12\r\n", b"command not found\r\n# "])
    t0 = time.monotonic()
    try:
        spectrum.SpectrumClient(b1).scan(12, timeout=20.0)
    except spectrum.SpectrumError:
        pass
    else:
        raise AssertionError("scan() must fail fast on command not found")
    assert time.monotonic() - t0 < 2.0
    assert b1.drained == 1 and b1.waited_ready == 1

    b2 = _FakeRawBoard([b"wtdeauth 6 10\r\n", b"WT_ERR deauth failed\r\n# "])
    try:
        spectrum.SpectrumClient(b2).deauth(6, 10, timeout=20.0)
    except spectrum.SpectrumError as exc:
        assert "WT_ERR" in str(exc)
    else:
        raise AssertionError("deauth() must raise on WT_ERR")
    print("spectrum fast-fail: ok")


# ---------------------------------------------------------------------------
# 3. flasher.py: chip_id validation + true wall-clock timeout
# ---------------------------------------------------------------------------

def test_flasher_validate_firmware_chip_id() -> None:
    with tempfile.TemporaryDirectory() as td:
        p_ok = Path(td) / "esp32.bin"
        p_ok.write_bytes(_fake_firmware_bytes(magic=0xE9, chip_id=0x0000))
        flasher.validate_firmware(p_ok)

        p_s3 = Path(td) / "esp32s3.bin"
        p_s3.write_bytes(_fake_firmware_bytes(magic=0xE9, chip_id=0x0009))
        try:
            flasher.validate_firmware(p_s3)
        except ValueError as exc:
            assert "chip_id=0x0009" in str(exc), str(exc)
        else:
            raise AssertionError("validate_firmware must reject non-ESP32 chip_id")

        p_bad = Path(td) / "bad.bin"
        p_bad.write_bytes(_fake_firmware_bytes(magic=0x00, chip_id=0x0000))
        try:
            flasher.validate_firmware(p_bad)
        except ValueError:
            pass
        else:
            raise AssertionError("validate_firmware must reject bad magic")
    print("flasher chip_id validation: ok")


def test_flasher_true_wall_clock_timeout() -> None:
    with tempfile.TemporaryDirectory() as td:
        fw = Path(td) / "esp32.bin"
        fw.write_bytes(_fake_firmware_bytes())
        # Subprocess that stays alive silently with stdout open (simulates hung esptool).
        hang_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
        with mock.patch.object(flasher, "build_flash_command", return_value=hang_cmd):
            t0 = time.monotonic()
            res = flasher.flash_app("COM5", firmware=fw, timeout=0.6)
            elapsed = time.monotonic() - t0
        assert not res.ok
        assert "таймаут" in res.message.lower(), res.message
        assert elapsed < 5.0, f"timeout did not enforce promptly: {elapsed:.2f}s"
    print("flasher true timeout: ok")


# ---------------------------------------------------------------------------
# 4. board_captures.py: wtcaps cache skip, CRC32 verification, legacy fallback
# ---------------------------------------------------------------------------

def test_board_captures_wtcaps_and_fallback() -> None:
    pcap_data = _minimal_pcap_bytes()
    good_crc = f"{zlib.crc32(pcap_data) & 0xFFFFFFFF:08x}"

    class _ManifestBoard:
        def __init__(self, entries, payload: bytes) -> None:
            self._entries = entries
            self._payload = payload
            self.read_calls = 0

        def list_captures_manifest(self):
            return self._entries

        def captures_present(self):
            raise AssertionError("should not fall back when manifest succeeds")

        def read_file(self, path: str, *, size: int = 0) -> bytes:
            self.read_calls += 1
            return self._payload

    with tempfile.TemporaryDirectory() as td:
        dest = Path(td)
        entry = bruce.RemoteFile(
            name="HS_aabbccddeeff_Home.pcap",
            path=f"{bruce.HANDSHAKE_DIR}/HS_aabbccddeeff_Home.pcap",
            size=len(pcap_data),
            crc32=good_crc,
        )
        # First sync: downloads and verifies CRC32.
        b1 = _ManifestBoard([entry], pcap_data)
        with mock.patch.object(hc22000, "convert", return_value=hc22000.ConversionReport()):
            res1 = board_captures.read_stored_captures(b1, dest)
        assert len(res1) == 1 and not res1[0].error, res1
        assert b1.read_calls == 1

        # Second sync: local file matches size + CRC32 -> 0 serial reads!
        b2 = _ManifestBoard([entry], pcap_data)
        with mock.patch.object(hc22000, "convert", return_value=hc22000.ConversionReport()):
            res2 = board_captures.read_stored_captures(b2, dest)
        assert len(res2) == 1 and not res2[0].error, res2
        assert b2.read_calls == 0, f"expected 0 reads on cache hit, got {b2.read_calls}"

        # Corrupted transfer: CRC32 mismatch reported as capture error.
        bad_entry = bruce.RemoteFile(
            name="HS_112233445566_Bad.pcap",
            path=f"{bruce.HANDSHAKE_DIR}/HS_112233445566_Bad.pcap",
            size=len(pcap_data),
            crc32="deadbeef",
        )
        b3 = _ManifestBoard([bad_entry], pcap_data)
        with mock.patch.object(hc22000, "convert", return_value=hc22000.ConversionReport()):
            res3 = board_captures.read_stored_captures(b3, dest)
        assert len(res3) == 1 and "CRC32" in res3[0].error, res3

        # Legacy board fallback: list_captures_manifest() -> None -> uses captures_present().
        class _LegacyBoard:
            def __init__(self) -> None:
                self.used_legacy = False

            def list_captures_manifest(self):
                return None

            def captures_present(self):
                self.used_legacy = True
                return [bruce.RemoteFile(
                    name="HS_998877665544_Old.pcap",
                    path=f"{bruce.HANDSHAKE_DIR}/HS_998877665544_Old.pcap",
                    size=len(pcap_data),
                )]

            def read_file(self, path: str, *, size: int = 0) -> bytes:
                return pcap_data

        legacy = _LegacyBoard()
        with mock.patch.object(hc22000, "convert", return_value=hc22000.ConversionReport()):
            res4 = board_captures.read_stored_captures(legacy, dest)
        assert legacy.used_legacy
        assert len(res4) == 1 and not res4[0].error, res4

        # Generic unittest.mock.Mock board (without explicit list_captures_manifest)
        # must also fall back cleanly to captures_present().
        mock_board = mock.Mock()
        mock_board.captures_present.return_value = [bruce.RemoteFile(
            name="HS_1234567890ab_Mock.pcap",
            path=f"{bruce.HANDSHAKE_DIR}/HS_1234567890ab_Mock.pcap",
            size=len(pcap_data),
        )]
        mock_board.read_file.return_value = pcap_data
        with mock.patch.object(hc22000, "convert", return_value=hc22000.ConversionReport()):
            res5 = board_captures.read_stored_captures(mock_board, dest)
        assert len(res5) == 1 and not res5[0].error, res5
        mock_board.captures_present.assert_called_once()
    print("board_captures wtcaps & fallback: ok")


def test_parse_hunt_and_start_hunt() -> None:
    p1 = bruce.parse_hunt_line("WT_HUNT ch=6 aps=12 pmkid=2 hs=1\r\n")
    assert p1 == {"event": "progress", "channel": 6, "aps": 12, "pmkid": 2, "hs": 1}, p1
    p2 = bruce.parse_hunt_line("WT_HUNT_END aps=15 hs=3\n")
    assert p2 == {"event": "end", "aps": 15, "hs": 3}, p2
    assert bruce.parse_hunt_line("noise line") is None

    # Normal run with progress callbacks
    board = bruce.Board(bruce.BoardInfo(port="COM99"))
    board._serial = _FakeSerial([
        b"WT_HUNT ch=1 aps=4 pmkid=1 hs=0\r\n",
        b"WT_HUNT ch=6 aps=9 pmkid=2 hs=1\r\n",
        b"WT_HUNT_END aps=9 hs=2\r\n# ",
    ])
    progress: list[dict] = []
    summary = board.start_hunt(30, on_progress=progress.append)
    assert board._serial.written[0] == b"wthunt 30\r\n"
    assert len(progress) == 2 and progress[-1]["channel"] == 6
    assert summary == {"aps": 9, "pmkid": 2, "hs": 2, "stopped": False}, summary

    # Stop event sends brkhunt and exits cleanly
    stop_ev = threading.Event()
    stop_ev.set()
    board2 = bruce.Board(bruce.BoardInfo(port="COM99"))
    board2._serial = _FakeSerial([b"WT_HUNT_END aps=3 hs=1\r\n# "])
    summary2 = board2.start_hunt(60, stop=stop_ev)
    assert b"brkhunt\r\n" in board2._serial.written
    assert summary2["stopped"] is True and summary2["hs"] == 1

    # Older firmware without wthunt raises BoardCommandError fast
    board3 = bruce.Board(bruce.BoardInfo(port="COM99"))
    board3._serial = _FakeSerial([b"ERROR: command not found\r\n# "])
    try:
        board3.start_hunt(30)
    except bruce.BoardCommandError:
        pass
    else:
        raise AssertionError("start_hunt must raise BoardCommandError on command not found")
    print("parse_hunt_line & start_hunt: ok")


def main() -> None:
    test_parse_capabilities_with_and_without_telemetry()
    test_parse_caps_output()
    test_capture_line_buffered_split_chunks()
    test_open_first_busy_hint()
    test_parse_hunt_and_start_hunt()
    test_finder_fast_fail_and_cleanup()
    test_spectrum_fast_fail()
    test_flasher_validate_firmware_chip_id()
    test_flasher_true_wall_clock_timeout()
    test_board_captures_wtcaps_and_fallback()
    print("ALL BOARD HARDENING TESTS OK")


if __name__ == "__main__":
    main()
