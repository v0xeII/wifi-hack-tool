"""Tests for RU/CIS human-password keyspace, dates, phone masks, and ladder wiring."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import auto, cracker, hc22000, hybrid, keyspace, options, pipeline, profiles  # noqa: E402
from wifi_tool.models import Network  # noqa: E402


class DateGeneratorTests(unittest.TestCase):
    def test_dates_are_valid_calendar_dates_and_deduplicated(self) -> None:
        dates = keyspace.generate_dates(1950, 2026)
        self.assertEqual(len(dates), len(set(dates)))
        self.assertTrue(all(len(d) == 8 and d.isdigit() for d in dates))
        # Leap year valid, non-leap and impossible dates excluded
        self.assertIn("29022000", dates)
        self.assertIn("20000229", dates)
        self.assertNotIn("29021999", dates)
        self.assertNotIn("19990229", dates)
        self.assertNotIn("30022000", dates)
        self.assertNotIn("20000230", dates)
        self.assertNotIn("31042005", dates)
        self.assertNotIn("20050431", dates)

    def test_dates_prioritize_1970_to_2010_first(self) -> None:
        dates = keyspace.generate_dates(1950, 2026)
        self.assertLess(dates.index("01011985"), dates.index("01011955"))
        self.assertLess(dates.index("31122010"), dates.index("01012015"))
        self.assertEqual(keyspace.generate_dates(2025, 2020), [])


class RuCisBasesAndCandidatesTests(unittest.TestCase):
    def test_bases_size_ascii_bounds_and_coverage(self) -> None:
        bases = keyspace.generate_ru_cis_bases()
        self.assertGreaterEqual(len(bases), 200)
        self.assertLessEqual(len(bases), 450)
        self.assertEqual(len(bases), len(set(bases)))
        for base in bases:
            raw = base.encode("ascii")
            self.assertTrue(4 <= len(raw) <= 24, base)
        for expected in (
            "ghbdtn", "gfhjkm", "vjcrdf", "rjvg.nth",
            "sasha", "moscow", "rostelecom", "spartak", "semya",
        ):
            self.assertIn(expected, bases)

    def test_candidates_are_valid_wpa_psk_and_deduplicated(self) -> None:
        candidates = keyspace.generate_ru_cis_candidates()
        self.assertEqual(len(candidates), len(set(candidates)))
        for cand in candidates:
            self.assertEqual(cand, cand.strip())
            raw = cand.encode("utf-8")
            self.assertTrue(8 <= len(raw) <= 63, cand)
        cand_set = set(candidates)
        for expected in ("15051990", "19900515", "ghbdtn123", "Gfhjkm2024", "sasha1234", "Moscow2025"):
            self.assertIn(expected, cand_set)

    def test_ru_phone_masks_validate_and_have_exact_keyspace(self) -> None:
        masks = keyspace.ru_phone_masks()
        self.assertEqual(len(masks), len(keyspace.RU_PHONE_PREFIXES))
        for mask, prefix in zip(masks, keyspace.RU_PHONE_PREFIXES):
            self.assertEqual(mask, f"{prefix}?d?d?d?d?d?d?d")
            options.validate_mask(mask)
            self.assertEqual(hybrid.mask_keyspace(mask), 10_000_000.0)

    def test_writers_return_exact_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wl_path = Path(tmp) / "sub" / "ru_cis.txt"
            bases_path = Path(tmp) / "sub" / "ru_bases.txt"
            n_wl = keyspace.write_ru_cis_wordlist(wl_path)
            n_bases = keyspace.write_ru_cis_bases(bases_path)
            self.assertEqual(n_wl, len(wl_path.read_text(encoding="utf-8").splitlines()))
            self.assertEqual(n_bases, len(bases_path.read_text(encoding="utf-8").splitlines()))
            self.assertGreater(n_wl, 50_000)
            self.assertGreaterEqual(n_bases, 200)


class LadderAndPipelineIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.quick = self.root / "quick.txt"
        self.rockyou = self.root / "rockyou.txt"
        self.rules = self.root / "best66.rule"
        self.ru_cis = self.root / "ru_cis.txt"
        self.ru_bases = self.root / "ru_bases.txt"
        self.quick.write_text("password\n", encoding="utf-8")
        self.rockyou.write_text("12345678\n", encoding="utf-8")
        self.rules.write_text(":\nc\n", encoding="utf-8")
        self.ru_cis.write_text("15051990\n", encoding="utf-8")
        self.ru_bases.write_text("ghbdtn\n", encoding="utf-8")

    def test_build_ladder_orders_ru_cis_hybrid_bases_and_phones(self) -> None:
        stages = auto.build_ladder(
            quick=self.quick,
            rockyou=self.rockyou,
            rules=self.rules,
            ru_cis=self.ru_cis,
            ru_cis_count=100,
            ru_cis_bases=self.ru_bases,
            include_ru_phones=True,
        )
        keys = [s.key for s in stages]
        self.assertLess(keys.index("quick"), keys.index("ru_cis"))
        self.assertLess(keys.index("ru_cis"), keys.index("rockyou"))

        mut_idx = keys.index("mutations")
        first_digit_idx = keys.index("digits")
        last_digit_idx = len(keys) - 1 - keys[::-1].index("digits")
        for hybrid_key in ("hybrid_ru_bases_d2", "hybrid_ru_bases_d4"):
            idx = keys.index(hybrid_key)
            self.assertTrue(mut_idx < idx < first_digit_idx, keys)
            self.assertEqual(stages[idx].attack_mode, hybrid.HYBRID_WORDLIST_MASK)

        phone_indices = [i for i, k in enumerate(keys) if k == "ru_phones"]
        self.assertEqual(len(phone_indices), len(keyspace.RU_PHONE_PREFIXES))
        self.assertTrue(all(i > last_digit_idx for i in phone_indices), keys)

    async def test_pipeline_auto_attack_wires_and_cleans_ru_cis_temp_files(self) -> None:
        exe = self.root / "hashcat.exe"
        hashes = self.root / "net.22000"
        exe.write_text("x\n", encoding="utf-8")
        hashes.write_text("WPA*02*fixture\n", encoding="utf-8")
        report = hc22000.ConversionReport(eapol=["WPA*02*fixture"])
        ready = pipeline.Readiness(hashcat=exe, wordlist=self.rockyou, rules=self.rules)
        net = Network("OwnNet", "aa:bb:cc:dd:ee:ff", 6, 80, "WPA2-Personal", "CCMP")

        seen_paths: list[Path] = []
        seen_keys: list[str] = []
        real_build = auto.build_ladder

        def spy_build(**kwargs):
            stages = real_build(**kwargs)
            for key in ("ru_cis", "ru_cis_bases"):
                p = kwargs.get(key)
                self.assertIsNotNone(p)
                self.assertTrue(Path(p).is_file())
                seen_paths.append(Path(p))
            self.assertTrue(kwargs.get("include_ru_phones"))
            seen_keys.extend(s.key for s in stages)
            return stages[:2]  # keep mocked run short

        async def fake_crack(*args, **kwargs):
            return cracker.CrackOutcome(cracked=True, password="ghbdtn123")

        with patch.object(profiles, "HISTORY_ENABLED", False), \
                patch.object(auto, "build_ladder", side_effect=spy_build), \
                patch.object(cracker, "crack", side_effect=fake_crack):
            result = await pipeline.auto_attack(
                net, readiness=ready, hash_path=hashes, report=report,
                hashcat_path=exe, total_runtime=60,
            )

        self.assertTrue(result.success)
        self.assertIn("ru_cis", seen_keys)
        self.assertIn("hybrid_ru_bases_d2", seen_keys)
        self.assertIn("hybrid_ru_bases_d4", seen_keys)
        self.assertIn("ru_phones", seen_keys)
        # Temporary workdir (including ru_cis.txt and ru_cis_bases.txt) is cleaned up
        for p in seen_paths:
            self.assertFalse(p.exists(), f"temp file not cleaned up: {p}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
