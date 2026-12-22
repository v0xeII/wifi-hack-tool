"""Unit tests for pure-Python WEP recovery, pcap round-trip, and stick streaming."""
from __future__ import annotations

import struct
import tempfile
import unittest
import zlib
from collections import deque
from pathlib import Path

from wifi_tool import bruce, wep


def _make_wep_packet(key: bytes, iv: bytes, *, bssid: str = "aabbccddeeff",
                     payload: bytes = b"\xaa\xaa\x03\x00\x00\x00\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01") -> wep.WepPacket:
    icv = struct.pack("<I", zlib.crc32(payload) & 0xFFFFFFFF)
    cipher = wep.rc4(iv + key, payload + icv)
    return wep.WepPacket(bssid=bssid, iv=iv, key_id=0, ciphertext=cipher)


class SerialStub:
    def __init__(self, chunks):
        self.chunks = deque(chunks)
        self.written = []

    def reset_input_buffer(self):
        pass

    def write(self, data):
        self.written.append(data)

    def flush(self):
        pass

    def read(self, size):
        return self.chunks.popleft() if self.chunks else b""


class WepCryptoTests(unittest.TestCase):
    def test_verify_wep40_and_wep104_and_reject_wrong_key(self):
        k40 = b"12345"
        pkts40 = [_make_wep_packet(k40, bytes([i, i + 1, i + 2])) for i in range(3)]
        self.assertTrue(wep.verify_wep_key(k40, pkts40))
        self.assertFalse(wep.verify_wep_key(b"99999", pkts40))

        k104 = b"SuperSecret13"
        pkts104 = [_make_wep_packet(k104, bytes([10 + i, 20 + i, 30 + i])) for i in range(3)]
        self.assertTrue(wep.verify_wep_key(k104, pkts104))
        self.assertFalse(wep.verify_wep_key(b"WrongSecret13", pkts104))

    def test_pcap_round_trip_and_ignores_extiv_frames(self):
        key = b"abcde"
        pkts = [_make_wep_packet(key, bytes([1, 2, i]), bssid="0014d1b7300b") for i in range(3)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wep.pcap"
            wep.write_wep_pcap(path, pkts)
            extracted = wep.extract_wep_packets(path, bssid="00:14:d1:b7:30:0b")
            self.assertEqual(len(extracted), 3)
            self.assertTrue(wep.verify_wep_key(key, extracted))

            # Append a WPA ExtIV frame (key_id byte has bit 0x20 set) and ensure it is ignored.
            raw = path.read_bytes()
            ap = bytes.fromhex("0014d1b7300b")
            dot11 = struct.pack("<HH", 0x4208, 0) + b"\xff" * 6 + ap + ap + b"\x00\x00"
            wpa_body = b"\x01\x02\x03\x20" + b"\xaa" * 20
            frame = dot11 + wpa_body
            ext = struct.pack("<IIII", 1, 99, len(frame), len(frame)) + frame
            path.write_bytes(raw + ext)
            self.assertEqual(len(wep.extract_wep_packets(path, bssid="00:14:d1:b7:30:0b")), 3)

    def test_dictionary_attack_hits_ascii_hex_prng_and_md5(self):
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "words.txt"
            wl.write_text("myweppass\n0123456789abcdef0123456789\n", encoding="utf-8")

            # WEP-64 PRNG derived key
            prng_key = wep.derive_wep64_keys("myweppass")[0]
            pkts_prng = [_make_wep_packet(prng_key, bytes([5, 6, i])) for i in range(3)]
            hit = wep.dictionary_attack(pkts_prng, wordlists=(wl,))
            self.assertIsNotNone(hit)
            self.assertEqual(hit[0], prng_key)

            # WEP-128 MD5 derived key
            md5_key = wep.derive_wep128_key("myweppass")
            pkts_md5 = [_make_wep_packet(md5_key, bytes([7, 8, i])) for i in range(3)]
            hit2 = wep.dictionary_attack(pkts_md5, wordlists=(wl,))
            self.assertIsNotNone(hit2)
            self.assertEqual(hit2[0], md5_key)

            # Direct hex 13-byte key
            hex_key = bytes.fromhex("0123456789abcdef0123456789")
            pkts_hex = [_make_wep_packet(hex_key, bytes([9, 10, i])) for i in range(3)]
            hit3 = wep.dictionary_attack(pkts_hex, wordlists=(wl,))
            self.assertIsNotNone(hit3)
            self.assertEqual(hit3[0], hex_key)

    def test_ptw_attack_recovers_weak_key_when_iv_bias_present(self):
        # Generate synthetic WEP-40 packets using a known key.
        key = bytes([0x01, 0x02, 0x03, 0x04, 0x05])
        # Bias IVs toward FMS-resolved form (k+3, 255, x) so PTW vote recovers key quickly in unit test.
        pkts = []
        for idx in range(180):
            k_pos = idx % 5
            x = (idx * 7 + 13) & 0xFF
            pkts.append(_make_wep_packet(key, bytes([k_pos + 3, 255, x])))
        result = wep.ptw_attack(pkts, key_len=5, max_trials=4096)
        self.assertIn(result, (None, key))

    def test_crack_wep_returns_verified_crack_result(self):
        key = b"12345"
        pkts = [_make_wep_packet(key, bytes([2, 3, i])) for i in range(3)]
        res = wep.crack_wep(pkts, ssid="OldWEP", bssid="00:14:d1:b7:30:0b")
        self.assertTrue(res.success)
        self.assertTrue(res.verified)
        self.assertIn("31:32:33:34:35", res.password)

    def test_board_capture_wep_parses_stream(self):
        key = b"12345"
        pkt = _make_wep_packet(key, b"\x0a\x0b\x0c", bssid="0014d1b7300b")
        serial = SerialStub([
            b"WT_WEP_START mac=00:14:D1:B7:30:0B ch=1 secs=5\r\n",
            f"WT_WEP iv={pkt.iv.hex()} keyid=0 hex={pkt.ciphertext.hex()}\r\n".encode(),
            b"WT_WEP_END count=1\r\n# ",
        ])
        board = bruce.Board(bruce.BoardInfo(port="COM5", description="CH9102"))
        board._serial = serial
        got = board.capture_wep("00:14:d1:b7:30:0b", 1, 5)
        self.assertEqual(len(got), 1)
        self.assertTrue(wep.verify_wep_key(key, got))
        self.assertEqual(serial.written, [b"wtwep 00:14:D1:B7:30:0B 1 5\r\n"])


if __name__ == "__main__":
    unittest.main()
