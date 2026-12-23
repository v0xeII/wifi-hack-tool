"""Regression tests for core engine fixes in hc22000, deauth, and auto."""
from __future__ import annotations

import hashlib
import hmac
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import auto, deauth, hc22000  # noqa: E402

AP = bytes.fromhex("aabbccddeeff")
STA = bytes.fromhex("112233445566")
BROADCAST = b"\xff\xff\xff\xff\xff\xff"
ANONCE = bytes(range(32, 64))
SNONCE = bytes(range(64, 96))
PMKID = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")


def _build_pcap(frames: list[bytes], linktype: int = 105) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for i, frame in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
    return out


def _real_mgmt(subtype: int, addr1: bytes, addr2: bytes, addr3: bytes, ssid: str) -> bytes:
    frame = bytes([subtype << 4, 0x00]) + b"\x00\x00" + addr1 + addr2 + addr3 + b"\x00\x00"
    if subtype in (0x08, 0x05):
        frame += b"\x00" * 12  # timestamp + interval + capability
    elif subtype == 0x01:
        frame += b"\x00" * 6  # capability + status + AID
    else:
        frame += b"\x00" * 4  # capability + listen interval
    return frame + bytes([0, len(ssid)]) + ssid.encode("utf-8")


def _eapol_key(
    key_info: int,
    nonce: bytes,
    mic: bytes,
    key_data: bytes = b"",
    *,
    replay: int = 1,
    version: int = 2,
) -> bytes:
    body = bytearray()
    body += b"\x02" + struct.pack(">H", key_info) + struct.pack(">H", 16)
    body += replay.to_bytes(8, "big")
    body += nonce.ljust(32, b"\x00")[:32]
    body += bytes(16) + bytes(16)
    body += mic.ljust(16, b"\x00")[:16]
    body += struct.pack(">H", len(key_data)) + key_data
    return bytes([version, 3]) + struct.pack(">H", len(body)) + bytes(body)


def _data_frame(to_ds: bool, from_ds: bool, a1: bytes, a2: bytes, a3: bytes, payload: bytes) -> bytes:
    fc0 = (2 << 2) | (0x08 << 4)
    fc1 = (1 if to_ds else 0) | (2 if from_ds else 0)
    header = bytes([fc0, fc1]) + b"\x00\x00" + a1 + a2 + a3 + b"\x00\x00\x00\x00"
    return header + hc22000._SNAP_EAPOL + payload


class Hc22000MgmtBssidTests(unittest.TestCase):
    def test_real_beacon_learns_bssid_from_addr3(self):
        # Standard IEEE 802.11 beacon: addr1=broadcast, addr2=BSSID, addr3=BSSID.
        beacon = _real_mgmt(0x08, BROADCAST, AP, AP, "RealBeaconNet")
        m1 = _eapol_key(0x008A, ANONCE, b"\x00" * 16, b"", replay=1)
        m2 = _eapol_key(0x010A, SNONCE, bytes(range(16)), b"", replay=1)
        frames = [
            beacon,
            _data_frame(False, True, STA, AP, AP, m1),
            _data_frame(True, False, AP, STA, AP, m2),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "real_beacon.pcap"
            pcap.write_bytes(_build_pcap(frames))
            report = hc22000.convert(pcap, essid_filter="RealBeaconNet")
        self.assertEqual(report.essids, 1)
        self.assertEqual(len(report.eapol), 1)
        self.assertIn(b"RealBeaconNet".hex(), report.eapol[0])
        self.assertIn(f"*{AP.hex()}*", report.eapol[0])

    def test_probe_and_assoc_response_do_not_map_sta_mac(self):
        # addr1 is the client STA; addr2 & addr3 are the AP BSSID.
        for subtype, name in ((0x05, "ProbeNet"), (0x01, "AssocNet")):
            essids: dict[str, str] = {}
            keys: list[hc22000.EapolKey] = []
            frame = _real_mgmt(subtype, STA, AP, AP, name)
            hc22000._handle_frame(hc22000.LINKTYPE_IEEE802_11, frame, essids, keys)
            self.assertEqual(essids, {hc22000.mac_str(AP): name}, subtype)
            self.assertNotIn(hc22000.mac_str(STA), essids)


class Hc22000PmkidKdeTests(unittest.TestCase):
    def test_extracts_pmkid_from_m1_vendor_specific_kde(self):
        # IEEE 802.11i PMKID KDE: 0xDD | 0x14 (20) | 00:0f:ac | 0x04 | 16-byte PMKID
        pmkid_kde = bytes([0xDD, 0x14]) + b"\x00\x0f\xac\x04" + PMKID
        m1 = _eapol_key(0x008A, ANONCE, b"\x00" * 16, pmkid_kde, replay=1)
        beacon = _real_mgmt(0x08, BROADCAST, AP, AP, "PmkidNet")
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "pmkid.pcap"
            pcap.write_bytes(_build_pcap([beacon, _data_frame(False, True, STA, AP, AP, m1)]))
            report = hc22000.convert(pcap)
        self.assertEqual(len(report.pmkid), 1)
        self.assertTrue(report.pmkid[0].startswith(f"WPA*01*{PMKID.hex()}*{AP.hex()}*{STA.hex()}*"))
        self.assertIn(b"PmkidNet".hex(), report.pmkid[0])

    def test_ignores_all_zero_pmkid_kde_and_handles_padding(self):
        zero_kde = bytes([0xDD, 0x14]) + b"\x00\x0f\xac\x04" + (b"\x00" * 16)
        other_kde = bytes([0xDD, 0x06]) + b"\x00\x50\xf2\x01\x01\x00"
        real_kde = bytes([0xDD, 0x14]) + b"\x00\x0f\xac\x04" + PMKID
        padding = b"\xdd\x00"
        self.assertEqual(hc22000._pmkids(zero_kde), [])
        self.assertEqual(hc22000._pmkids(other_kde + real_kde + padding), [PMKID])


class Hc22000MicVerificationTests(unittest.TestCase):
    def _signed_check(self, password: str, essid: str, key_info: int) -> hc22000.MicCheck:
        zeroed = _eapol_key(key_info, SNONCE, b"\x00" * 16, b"", replay=1)
        probe = hc22000.MicCheck(
            bssid=AP, sta=STA, anonce=ANONCE, snonce=SNONCE,
            mic=b"\x00" * 16, eapol=zeroed, essid=essid.encode("utf-8"),
        )
        ptk = hc22000.derive_ptk(password.encode("utf-8"), probe)
        assert ptk is not None
        ver = key_info & 0x0007
        if ver == 1:
            mic = hmac.new(ptk[:16], zeroed, hashlib.md5).digest()
        else:
            mic = hmac.new(ptk[:16], zeroed, hashlib.sha1).digest()[:16]
        return hc22000.MicCheck(
            bssid=AP, sta=STA, anonce=ANONCE, snonce=SNONCE,
            mic=mic, eapol=zeroed, essid=essid.encode("utf-8"),
        )

    def test_verify_password_wpa2_ccmp_hmac_sha1(self):
        check = self._signed_check("SuperSecret2026", "OfficeWiFi", 0x010A)  # ver 2
        self.assertTrue(hc22000.verify_password("SuperSecret2026", check))
        self.assertFalse(hc22000.verify_password("WrongPassword1", check))

    def test_verify_password_wpa1_tkip_hmac_md5(self):
        check = self._signed_check("LegacyWpa1Key", "OldRouter", 0x0109)  # ver 1
        self.assertTrue(hc22000.verify_password("LegacyWpa1Key", check))
        self.assertFalse(hc22000.verify_password("WrongPassword1", check))

    def test_prf512_matches_ieee80211i_layout(self):
        # IEEE 802.11i PRF: HMAC-SHA1(K, label || 0x00 || data || i) for i = 0,1,2,3
        key = b"\x0b" * 32
        label = b"Pairwise key expansion"
        data = b"\x01\x02\x03\x04"
        expected = b"".join(
            hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
            for i in range(4)
        )[:64]
        self.assertEqual(hc22000._prf512(key, label, data), expected)


class Hc22000MessageClassificationTests(unittest.TestCase):
    def _key(self, key_info: int) -> hc22000.EapolKey:
        return hc22000.EapolKey(
            src=STA, dst=AP, bssid=AP, replay=(1).to_bytes(8, "big"),
            descriptor_type=2, key_info=key_info, nonce=SNONCE,
            mic=b"\x11" * 16, key_data=b"", raw_eapol=b"\x00" * 99,
        )

    def test_m1_m2_m3_m4_classification(self):
        m1 = self._key(0x008A)
        m2 = self._key(0x010A)
        m3_real = self._key(0x13CA)
        m3_min = self._key(0x018A)
        m4 = self._key(0x030A)  # MIC=1, ACK=0, Secure=1

        self.assertTrue(m1.is_message1)
        self.assertFalse(m1.is_message2 or m1.is_message3 or m1.is_message4)

        self.assertTrue(m2.is_message2)
        self.assertFalse(m2.is_message1 or m2.is_message3 or m2.is_message4)

        self.assertTrue(m3_real.is_message3 and m3_min.is_message3)
        self.assertFalse(m3_real.is_message2 or m3_real.is_message4)

        self.assertTrue(m4.is_message4)
        self.assertFalse(m4.is_message2, "M4 must not be misclassified as M2")
        self.assertFalse(m4.is_message1 or m4.is_message3)

    def test_m4_alone_with_m1_does_not_emit_bogus_m2_record(self):
        beacon = _real_mgmt(0x08, BROADCAST, AP, AP, "M4Check")
        m1 = _eapol_key(0x008A, ANONCE, b"\x00" * 16, b"", replay=1)
        m4 = _eapol_key(0x030A, b"\x00" * 32, b"\x22" * 16, b"", replay=1)
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "m4.pcap"
            pcap.write_bytes(_build_pcap([
                beacon,
                _data_frame(False, True, STA, AP, AP, m1),
                _data_frame(True, False, AP, STA, AP, m4),
            ]))
            report = hc22000.convert(pcap)
        self.assertEqual(report.eapol, [])


class Hc22000EapolVersionSignatureTests(unittest.TestCase):
    def test_first_key_frame_detects_eapol_versions_1_2_and_3(self):
        for version in (1, 2, 3):
            with tempfile.TemporaryDirectory() as tmp:
                pcap = Path(tmp) / f"v{version}.pcap"
                m2 = _eapol_key(0x010A, SNONCE, b"\xaa" * 16, b"", version=version)
                pcap.write_bytes(_build_pcap([_data_frame(True, False, AP, STA, AP, m2)]))
                offset = hc22000.first_key_frame(pcap)
                self.assertIsNotNone(offset, f"version {version} not detected")
                after = offset + len(hc22000.EAPOL_KEY_SIGNATURE)
                self.assertIsNone(hc22000.first_key_frame(pcap, after))


class DeauthFrameAndRadiotapTests(unittest.TestCase):
    def test_build_frame_is_26_bytes_with_le_uint16_reason(self):
        frame = deauth.build_frame("aa:bb:cc:dd:ee:ff", reason=deauth.REASON_CODE)
        self.assertEqual(len(frame), 26)
        self.assertEqual(frame[24:26], struct.pack("<H", deauth.REASON_CODE))

        frame2 = deauth.build_frame("aa:bb:cc:dd:ee:ff", reason=0x0102)
        self.assertEqual(len(frame2), 26)
        self.assertEqual(frame2[24:26], b"\x02\x01")

    def test_send_prepends_radiotap_only_for_dlt_127(self):
        class Recorder:
            def __init__(self) -> None:
                self.frames: list[bytes] = []

            def send(self, data: bytes) -> int:
                self.frames.append(data)
                return len(data)

        rec_rt = Recorder()
        kicker_rt = deauth.Kicker(handle=rec_rt, datalink=127)
        deauth.send(kicker_rt, "aa:bb:cc:dd:ee:ff", count=1)
        self.assertEqual(len(rec_rt.frames), 1)
        self.assertTrue(rec_rt.frames[0].startswith(deauth.RADIOTAP_MIN_HEADER))
        self.assertEqual(len(rec_rt.frames[0]), 8 + 26)

        rec_raw = Recorder()
        kicker_raw = deauth.Kicker(handle=rec_raw, datalink=105)
        deauth.send(kicker_raw, "aa:bb:cc:dd:ee:ff", count=1)
        self.assertEqual(len(rec_raw.frames), 1)
        self.assertEqual(len(rec_raw.frames[0]), 26)
        self.assertEqual(rec_raw.frames[0][0], 0xC0)

    def test_sequence_number_increments_and_wraps_12bit(self):
        class Recorder:
            def __init__(self) -> None:
                self.frames: list[bytes] = []

            def send(self, data: bytes) -> int:
                self.frames.append(data)
                return len(data)

        rec = Recorder()
        kicker = deauth.Kicker(handle=rec, datalink=105, seq=0x0FFE)
        sent = deauth.send(kicker, "aa:bb:cc:dd:ee:ff", count=4)
        self.assertEqual(sent, 4)
        seqs = [struct.unpack_from("<H", f, 22)[0] >> 4 for f in rec.frames]
        self.assertEqual(seqs, [0x0FFE, 0x0FFF, 0x0000, 0x0001])
        self.assertEqual(kicker.seq, 0x0002)

    def test_bidirectional_unicast_deauth_sends_both_directions(self):
        class Recorder:
            def __init__(self) -> None:
                self.frames: list[bytes] = []

            def send(self, data: bytes) -> int:
                self.frames.append(data)
                return len(data)

        rec = Recorder()
        kicker = deauth.Kicker(handle=rec, datalink=105)
        sent = deauth.send(
            kicker, "aa:bb:cc:dd:ee:ff", count=1, clients=("11:22:33:44:55:66",)
        )
        # 1 broadcast (AP->FF) + 2 unicast (AP->STA and STA->AP)
        self.assertEqual(sent, 3)
        self.assertEqual(len(rec.frames), 3)
        ap_b = bytes.fromhex("aabbccddeeff")
        sta_b = bytes.fromhex("112233445566")
        # Frame 0: broadcast AP -> FF:FF:FF:FF:FF:FF
        self.assertEqual((rec.frames[0][4:10], rec.frames[0][10:16], rec.frames[0][16:22]),
                         (BROADCAST, ap_b, ap_b))
        # Frame 1: unicast AP -> STA
        self.assertEqual((rec.frames[1][4:10], rec.frames[1][10:16], rec.frames[1][16:22]),
                         (sta_b, ap_b, ap_b))
        # Frame 2: unicast STA -> AP
        self.assertEqual((rec.frames[2][4:10], rec.frames[2][10:16], rec.frames[2][16:22]),
                         (ap_b, sta_b, ap_b))
        # Sequence numbers increment across all 3 frames
        seqs = [struct.unpack_from("<H", f, 22)[0] >> 4 for f in rec.frames]
        self.assertEqual(seqs, [0, 1, 2])

    def test_dlt_163_avs_is_rejected_by_open_kicker(self):
        from unittest.mock import patch
        from wifi_tool.capturer import Interface

        class FakeAvsHandle:
            def __init__(self) -> None:
                self.closed = False

            def datalink(self) -> int:
                return 163

            def close(self) -> None:
                self.closed = True

        class FakeNative:
            def ismonitor(self) -> bool:
                return True

        self.assertNotIn(163, deauth.RAW_DOT11_DLT)
        self.assertEqual(deauth.RAW_DOT11_DLT, frozenset({105, 127}))
        handle = FakeAvsHandle()
        iface = Interface(1, "Wi-Fi", capture_id=r"\Device\NPF_{12345678-1234-1234-1234-1234567890AB}")
        with patch.object(deauth, "_scapy", return_value=(lambda d, monitor=False: handle, lambda d: FakeNative())):
            with self.assertRaises(deauth.InjectionUnavailable):
                deauth.open_kicker(iface)
        self.assertTrue(handle.closed)


class AutoMaskCandidatesTests(unittest.TestCase):
    def test_stage_candidates_handles_all_hashcat_charsets(self):
        cases = [
            ("?d?d?d?d?d?d?d?d", 10 ** 8),
            ("MyHome?d?d", 10 ** 2),
            ("MyHome?l?l?l?l", 26 ** 4),
            ("?u?u?d?d?s", 26 * 26 * 10 * 10 * 33),
            ("?a?a", 95 ** 2),
            ("?h?h?h?h", 16 ** 4),
            ("?H?H", 16 ** 2),
            ("?b", 256),
            ("??d?d", 10),
        ]
        for mask, expected in cases:
            stage = auto.Stage("mask", mask, mask=mask)
            self.assertEqual(stage.candidates(), float(expected), mask)


if __name__ == "__main__":
    unittest.main()
