"""Tests for OUI vendor lookup, curated WPA2 rules pack, batch cracking, and auto hook."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import auto, batch_crack, cracker, hc22000, loot, oui, rules_pack  # noqa: E402

AP = bytes.fromhex("50ff20112233")  # Keenetic OUI
STA = bytes.fromhex("112233445566")
BROADCAST = b"\xff\xff\xff\xff\xff\xff"
PMKID = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
ANONCE = bytes(range(32, 64))


def _mini_pmkid_pcap(ssid: str = "Keenetic-1234") -> bytes:
    beacon = (
        bytes([0x80, 0x00]) + b"\x00\x00" + BROADCAST + AP + AP + b"\x00\x00"
        + b"\x00" * 12 + bytes([0, len(ssid)]) + ssid.encode("utf-8")
    )
    kde = bytes([0xDD, 0x14]) + b"\x00\x0f\xac\x04" + PMKID
    body = bytearray()
    body += b"\x02" + struct.pack(">H", 0x008A) + struct.pack(">H", 16)
    body += (1).to_bytes(8, "big") + ANONCE + bytes(16) + bytes(16) + bytes(16)
    body += struct.pack(">H", len(kde)) + kde
    eapol = bytes([2, 3]) + struct.pack(">H", len(body)) + bytes(body)
    data = (
        bytes([0x88, 0x02]) + b"\x00\x00" + STA + AP + AP + b"\x00\x00\x00\x00"
        + hc22000._SNAP_EAPOL + eapol
    )
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    for i, frame in enumerate((beacon, data)):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
    return out


class OuiTests(unittest.TestCase):
    def test_builtin_table_size_and_format(self) -> None:
        self.assertGreaterEqual(len(oui.OUI_VENDORS), 150)
        for prefix, vendor in oui.OUI_VENDORS.items():
            self.assertEqual(len(prefix), 8, prefix)
            self.assertEqual(prefix, prefix.lower(), prefix)
            self.assertTrue(vendor)

    def test_lookup_vendor_and_hints(self) -> None:
        self.assertEqual(oui.lookup_vendor("50:FF:20:AA:BB:CC"), "Keenetic")
        self.assertEqual(oui.lookup_vendor("14-cc-20-11-22-33"), "TP-Link")
        self.assertEqual(oui.lookup_vendor("00e0fc123456"), "Huawei")
        self.assertEqual(oui.lookup_vendor("00:0c:42"), "MikroTik")
        self.assertEqual(oui.lookup_vendor("02:de:ad:be:ef:00"), "")
        self.assertEqual(oui.lookup_vendor("not-a-mac"), "")

        self.assertTrue(oui.vendor_hints("14:cc:20:11:22:33"))
        self.assertTrue(oui.vendor_hints("50:ff:20:11:22:33"))
        self.assertEqual(oui.vendor_hints("02:de:ad:be:ef:00"), ())


class RulesPackTests(unittest.TestCase):
    def test_curated_rules_count_and_ensure_wpa_rules(self) -> None:
        self.assertGreaterEqual(len(rules_pack.CURATED_WPA_RULES), 150)
        self.assertEqual(len(rules_pack.CURATED_WPA_RULES), len(set(rules_pack.CURATED_WPA_RULES)))
        with tempfile.TemporaryDirectory() as tmp:
            rules_dir = Path(tmp) / "rules"
            path1 = rules_pack.ensure_wpa_rules(rules_dir)
            self.assertTrue(path1.is_file())
            lines = [ln for ln in path1.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
            self.assertEqual(len(lines), len(rules_pack.CURATED_WPA_RULES))
            # Idempotent second call
            path2 = rules_pack.ensure_wpa_rules(rules_dir)
            self.assertEqual(path1, path2)

    def test_find_strong_rules_prefers_user_ruleset_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            assets = Path(tmp) / "assets"
            # Fallback writes bundled wpa_curated.rule
            fallback = rules_pack.find_strong_rules(assets)
            self.assertIsNotNone(fallback)
            self.assertEqual(fallback.name, rules_pack.WPA_RULES_FILENAME)
            # User-supplied hob064.rule takes precedence
            hob = assets / "rules" / "hob064.rule"
            hob.write_text(":\nc\n", encoding="utf-8")
            self.assertEqual(rules_pack.find_strong_rules(assets), hob)
            # OneRuleToRuleThemStill.rule outranks hob064.rule
            one_rule = assets / "rules" / "OneRuleToRuleThemStill.rule"
            one_rule.write_text(":\nc\n", encoding="utf-8")
            self.assertEqual(rules_pack.find_strong_rules(assets), one_rule)


class BatchCrackTests(unittest.TestCase):
    def test_collect_batch_hashes_merges_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cap_dir = Path(tmp) / "captures"
            cap_dir.mkdir()
            h1 = "WPA*01*" + ("11" * 16) + "*aabbccddeeff*112233445566*4f776e***1"
            h2 = "WPA*02*" + ("22" * 16) + "*aabbccddeeff*112233445566*4f776e*" + ("33" * 32) + "*0103*82"
            (cap_dir / "a.22000").write_text(f"{h1}\n{h2}\n{h1}\nnot-a-hash\n", encoding="utf-8")
            (cap_dir / "b.hc22000").write_text(f"{h2}\n", encoding="utf-8")
            (cap_dir / "c.pcap").write_bytes(_mini_pmkid_pcap("Keenetic-1234"))
            (cap_dir / "broken.pcapng").write_text("ERR: corrupt\n", encoding="utf-8")
            (cap_dir / "notes.txt").write_text("ignore me\n", encoding="utf-8")

            out_file = Path(tmp) / "merged.22000"
            total, scanned = batch_crack.collect_batch_hashes(cap_dir, out_file)
            self.assertEqual(scanned, 4)
            self.assertEqual(total, 3)  # h1, h2, and PMKID from c.pcap
            lines = out_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(any(PMKID.hex() in ln for ln in lines))

    def test_run_batch_cracks_once_and_records_loot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cap_dir = root / "captures"
            cap_dir.mkdir()
            (cap_dir / "net.pcap").write_bytes(_mini_pmkid_pcap("Keenetic-1234"))
            exe = root / "hashcat.exe"
            wl = root / "words.txt"
            loot_file = root / "loot.jsonl"
            exe.write_text("x\n", encoding="utf-8")
            wl.write_text("secret1234\n", encoding="utf-8")

            essid_hex = b"Keenetic-1234".hex()
            show_map = {f"{PMKID.hex()}:50ff20112233:112233445566:{essid_hex}": "secret1234"}
            with patch.object(cracker, "crack", AsyncMock(return_value=cracker.CrackOutcome(cracked=True, password="secret1234", elapsed=0.4))) as crack_mock, \
                    patch.object(cracker, "show_cracked", return_value=show_map):
                res = batch_crack.run_batch(
                    cap_dir, wordlist=wl, hashcat=exe, loot_path=loot_file,
                )

            crack_mock.assert_awaited_once()
            self.assertEqual(res.total_hashes, 1)
            self.assertEqual(res.files_scanned, 1)
            self.assertEqual(len(res.cracked), 1)
            self.assertEqual(res.cracked[0].ssid, "Keenetic-1234")
            self.assertEqual(res.cracked[0].bssid, "50:ff:20:11:22:33")
            self.assertEqual(res.cracked[0].password, "secret1234")
            stored = loot.load_entries(path=loot_file, include_potfile=False)
            self.assertEqual(len(stored), 1)
            self.assertEqual(stored[0].password, "secret1234")

    def test_run_batch_empty_dir_returns_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = batch_crack.run_batch(Path(tmp))
            self.assertEqual(res.total_hashes, 0)
            self.assertEqual(res.files_scanned, 0)
            self.assertEqual(res.cracked, [])
            self.assertTrue(res.note)


class AutoStrongRulesHookTests(unittest.TestCase):
    def test_build_ladder_adds_targeted_strong_rules_when_supplied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            targeted = root / "targeted.txt"
            best66 = root / "best66.rule"
            targeted.write_text("MyWiFi1234\n", encoding="utf-8")
            best66.write_text(":\nc\n", encoding="utf-8")
            strong = rules_pack.find_strong_rules(root / "assets")
            self.assertIsNotNone(strong)

            stages = auto.build_ladder(
                targeted=targeted, rules=best66, strong_rules=strong, include_hybrid=False,
            )
            keys = [s.key for s in stages]
            self.assertEqual(keys[:3], ["targeted", "targeted_rules", "targeted_strong_rules"])
            self.assertEqual(stages[2].rules, strong)

            # Same rule file passed as both rules and strong_rules is not duplicated
            stages_dedup = auto.build_ladder(
                targeted=targeted, rules=strong, strong_rules=strong, include_hybrid=False,
            )
            self.assertNotIn("targeted_strong_rules", [s.key for s in stages_dedup])


if __name__ == "__main__":
    unittest.main(verbosity=2)
