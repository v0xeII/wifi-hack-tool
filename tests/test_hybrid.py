"""Tests for hashcat hybrid (-a 6, -a 7) and combinator (-a 1) attacks."""
from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import auto, cracker, hybrid  # noqa: E402


class FakeProcess:
    def __init__(self, code: int = 0, output: bytes = b"") -> None:
        self.returncode = code
        self.stdout = asyncio.StreamReader()
        if output:
            self.stdout.feed_data(output)
        self.stdout.feed_eof()

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9

    async def wait(self) -> int:
        return self.returncode


class CommandBuildingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.exe = Path("C:/tools/hashcat.exe")
        self.hashes = Path("C:/work/net.22000")
        self.wl1 = Path("C:/work/words.txt")
        self.wl2 = Path("C:/work/extra.txt")
        self.rules = Path("C:/tools/rules/best66.rule")

    def test_mode_6_wordlist_plus_mask_order_and_no_rules(self) -> None:
        cmd = cracker._build_command(
            self.exe, self.hashes, self.wl1, self.rules, None,
            mask="?d?d?d?d", attack_mode=6,
        )
        self.assertEqual(cmd[cmd.index("-a") + 1], "6")
        self.assertNotIn("-r", cmd)
        self.assertEqual(cmd[-3:], [str(self.hashes), str(self.wl1), "?d?d?d?d"])

    def test_mode_6_auto_inferred_when_wordlist_and_mask_both_given(self) -> None:
        cmd = cracker._build_command(
            self.exe, self.hashes, self.wl1, None, None, mask="?d?d",
        )
        self.assertEqual(cmd[cmd.index("-a") + 1], "6")
        self.assertNotIn("-r", cmd)
        self.assertEqual(cmd[-3:], [str(self.hashes), str(self.wl1), "?d?d"])

    def test_mode_7_mask_plus_wordlist_order_and_no_rules(self) -> None:
        cmd = cracker._build_command(
            self.exe, self.hashes, self.wl1, self.rules, None,
            mask="?d?d", attack_mode=7,
        )
        self.assertEqual(cmd[cmd.index("-a") + 1], "7")
        self.assertNotIn("-r", cmd)
        self.assertEqual(cmd[-3:], [str(self.hashes), "?d?d", str(self.wl1)])

    def test_mode_1_combinator_order_and_no_rules(self) -> None:
        cmd = cracker._build_command(
            self.exe, self.hashes, self.wl1, self.rules, None,
            second_wordlist=self.wl2,
        )
        self.assertEqual(cmd[cmd.index("-a") + 1], "1")
        self.assertNotIn("-r", cmd)
        self.assertEqual(cmd[-3:], [str(self.hashes), str(self.wl1), str(self.wl2)])

    def test_mode_0_keeps_rules_and_mode_3_keeps_mask(self) -> None:
        cmd0 = cracker._build_command(self.exe, self.hashes, self.wl1, self.rules, None)
        self.assertEqual(cmd0[cmd0.index("-a") + 1], "0")
        self.assertIn("-r", cmd0)
        self.assertEqual(cmd0[-1], str(self.wl1))

        cmd3 = cracker._build_command(self.exe, self.hashes, None, None, None, mask="?d" * 8)
        self.assertEqual(cmd3[cmd3.index("-a") + 1], "3")
        self.assertNotIn("-r", cmd3)
        self.assertEqual(cmd3[-1], "?d" * 8)

    def test_invalid_attack_mode_raises(self) -> None:
        with self.assertRaises(cracker.HashcatError):
            cracker._build_command(self.exe, self.hashes, self.wl1, None, None, attack_mode=9)


class CrackAsyncTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.exe = root / "hashcat.exe"
        self.hashes = root / "net.22000"
        self.wl1 = root / "wl1.txt"
        self.wl2 = root / "wl2.txt"
        self.rules = root / "best66.rule"
        for p in (self.exe, self.hashes, self.wl1, self.wl2, self.rules):
            p.write_text("fixture\n", encoding="utf-8")

    async def test_crack_hybrid_6_and_7_and_combinator_1(self) -> None:
        cases = [
            (6, {"wordlist": self.wl1, "mask": "?d?d?d?d", "rules": self.rules},
             lambda cmd: cmd[-3:] == [str(self.hashes.resolve()), str(self.wl1.resolve()), "?d?d?d?d"]),
            (7, {"wordlist": self.wl1, "mask": "?d?d", "rules": self.rules, "attack_mode": 7},
             lambda cmd: cmd[-3:] == [str(self.hashes.resolve()), "?d?d", str(self.wl1.resolve())]),
            (1, {"wordlist": self.wl1, "second_wordlist": self.wl2, "rules": self.rules},
             lambda cmd: cmd[-3:] == [str(self.hashes.resolve()), str(self.wl1.resolve()), str(self.wl2.resolve())]),
        ]
        for expected_mode, kwargs, check_tail in cases:
            with self.subTest(mode=expected_mode):
                proc = FakeProcess(0)
                with patch.object(cracker.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)) as launch, \
                        patch.object(cracker, "show_cracked", return_value={"h": "pass2026"}):
                    out = await cracker.crack(self.hashes, hashcat=self.exe, **kwargs)
                cmd = list(launch.call_args.args)
                self.assertEqual(cmd[cmd.index("-a") + 1], str(expected_mode))
                self.assertNotIn("-r", cmd)
                self.assertTrue(check_tail(cmd), cmd)
                self.assertTrue(out.cracked)
                self.assertEqual(out.password, "pass2026")

    async def test_crack_rejects_invalid_hybrid_mask_and_missing_second_wordlist(self) -> None:
        for bad_mask in ("", "--bad", "?1?d"):
            with self.subTest(mask=bad_mask), self.assertRaises(cracker.HashcatError):
                await cracker.crack(self.hashes, self.wl1, hashcat=self.exe, mask=bad_mask, attack_mode=6)
        with self.assertRaises(cracker.HashcatError):
            await cracker.crack(self.hashes, self.wl1, hashcat=self.exe,
                                second_wordlist=Path(self.tmp.name) / "missing.txt", attack_mode=1)


class KeyspaceAndLadderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.quick = self.root / "probable-wpa.txt"
        self.targeted = self.root / "targeted.txt"
        self.rockyou = self.root / "rockyou-wpa.txt"
        self.rules = self.root / "best66.rule"
        # 109 bytes -> 10.0 estimated lines at MEAN_CANDIDATE_BYTES=10.9
        self.quick.write_bytes(b"a" * 109)
        self.targeted.write_bytes(b"b" * 218)
        self.rockyou.write_bytes(b"c" * 1090)
        self.rules.write_text(":\nc\n$1\n", encoding="utf-8")

    def test_hybrid_and_combinator_keyspace_math(self) -> None:
        self.assertEqual(hybrid.hybrid_candidates(4800, "?d?d"), 480_000.0)
        self.assertEqual(hybrid.hybrid_candidates(4800, "?d?d?d?d"), 48_000_000.0)
        self.assertEqual(hybrid.hybrid_candidates(100, "?l?d"), 26_000.0)
        self.assertEqual(hybrid.hybrid_candidates(100, "??d?d"), 1_000.0)
        self.assertEqual(hybrid.hybrid_candidates(0, "?d?d"), 0.0)
        self.assertEqual(hybrid.combinator_candidates(100, 250), 25_000.0)

        stage6 = auto.Stage("h6", "h6", wordlist=self.quick, mask="?d?d?d", attack_mode=6)
        stage7 = auto.Stage("h7", "h7", wordlist=self.targeted, mask="?d?d", attack_mode=7)
        stage1 = auto.Stage("c1", "c1", wordlist=self.quick, second_wordlist=self.targeted, attack_mode=1)
        self.assertAlmostEqual(stage6.candidates(), 10.0 * 1000.0, delta=1e-6)
        self.assertAlmostEqual(stage7.candidates(), 20.0 * 100.0, delta=1e-6)
        self.assertAlmostEqual(stage1.candidates(), 10.0 * 20.0, delta=1e-6)

    def test_build_ladder_places_hybrid_after_mutations_and_before_digits(self) -> None:
        stages = auto.build_ladder(
            targeted=self.targeted,
            quick=self.quick,
            rockyou=self.rockyou,
            rules=self.rules,
        )
        keys = [s.key for s in stages]
        mut_idx = keys.index("mutations")
        first_digit_idx = keys.index("digits")
        hybrid_indices = [i for i, k in enumerate(keys) if k.startswith("hybrid_")]
        self.assertTrue(hybrid_indices, keys)
        self.assertTrue(all(mut_idx < i < first_digit_idx for i in hybrid_indices), keys)
        modes = {stages[i].attack_mode for i in hybrid_indices}
        self.assertEqual(modes, {6, 7})

    def test_build_ladder_can_disable_hybrid(self) -> None:
        stages = auto.build_ladder(
            targeted=self.targeted, quick=self.quick, include_hybrid=False,
        )
        self.assertFalse(any(s.key.startswith("hybrid_") for s in stages))

    async def test_run_ladder_executes_hybrid_stage_and_stops_on_crack(self) -> None:
        stages = auto.build_ladder(
            targeted=self.targeted,
            quick=self.quick,
            rockyou=self.rockyou,
            rules=self.rules,
        )
        seen: list[tuple[str, int | None, str | None]] = []

        class Outcome:
            def __init__(self, cracked: bool) -> None:
                self.cracked = cracked
                self.password = "summer2025" if cracked else ""

        async def runner(stage: auto.Stage, timeout: float) -> Outcome:
            self.assertGreater(timeout, 0)
            seen.append((stage.key, stage.attack_mode, stage.mask))
            return Outcome(cracked=stage.key == "hybrid_quick_d4")

        outcome, winner = await auto.run_ladder(stages, runner, total_runtime=600)
        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.cracked)
        self.assertIsNotNone(winner)
        self.assertEqual(winner.key, "hybrid_quick_d4")
        self.assertEqual(winner.attack_mode, 6)
        self.assertEqual(winner.mask, "?d?d?d?d")
        self.assertIn(("hybrid_prefix_quick_d2", 7, "?d?d"), seen)

    async def test_pipeline_auto_attack_forwards_attack_mode_and_second_wordlist(self) -> None:
        from wifi_tool import hc22000, pipeline, profiles
        from wifi_tool.models import Network

        exe = self.root / "hashcat.exe"
        hashes = self.root / "net.22000"
        exe.write_text("x\n", encoding="utf-8")
        hashes.write_text("WPA*02*fixture\n", encoding="utf-8")
        report = hc22000.ConversionReport(eapol=["WPA*02*fixture"])
        ready = pipeline.Readiness(hashcat=exe, wordlist=self.rockyou, rules=self.rules)
        net = Network("OwnNet", "aa:bb:cc:dd:ee:ff", 6, 80, "WPA2-Personal", "CCMP")
        custom_stages = [
            auto.Stage("p7", "prefix", wordlist=self.quick, mask="?d?d", attack_mode=7),
            auto.Stage("c1", "comb", wordlist=self.quick, second_wordlist=self.targeted, attack_mode=1),
        ]
        recorded: list[tuple[int | None, Path | None]] = []

        async def fake_crack(*args, **kwargs):
            recorded.append((kwargs.get("attack_mode"), kwargs.get("second_wordlist")))
            return cracker.CrackOutcome(cracked=len(recorded) == 2, password="found" if len(recorded) == 2 else "")

        with patch.object(profiles, "HISTORY_ENABLED", False), \
                patch.object(auto, "build_ladder", return_value=custom_stages), \
                patch.object(cracker, "crack", side_effect=fake_crack):
            result = await pipeline.auto_attack(
                net, readiness=ready, hash_path=hashes, report=report,
                hashcat_path=exe, total_runtime=60,
            )
        self.assertTrue(result.success)
        self.assertEqual(recorded, [(7, None), (1, self.targeted)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
