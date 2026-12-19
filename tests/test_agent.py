"""Tests for the headless agent audit runner.

Everything runs against injected scan/readiness/attack functions: the test
pins the JSON contract an AI agent consumes (status names, password only on
``found``/``unconfirmed``, explicit failure reasons) without touching a radio.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import agent, pipeline  # noqa: E402
from wifi_tool.models import CrackResult, Network  # noqa: E402


def net(ssid: str, bssid: str, signal: int, *, auth: str = "WPA2-Personal",
        protection: str = "CCMP", channel: int = 6) -> Network:
    return Network(ssid=ssid, bssid=bssid, channel=channel, signal=signal,
                   auth=auth, protection=protection)


def args(**over: object) -> argparse.Namespace:
    base = dict(
        scan_only=False, live=False, capture_seconds=10, deauth=False,
        runtime=5.0, mask=None, wordlist=None, ssid=None, max_networks=0,
        capture_dir=Path(tempfile.mkdtemp(prefix="wt-agent-test-")),
        scan_timeout=5.0, quiet=True,
    )
    base.update(over)
    return argparse.Namespace(**base)


def main() -> None:
    # --- grouping: one target per SSID, strongest BSSID wins ----------------
    a = net("Home", "AA:00:00:00:00:01", -80)
    b = net("Home", "AA:00:00:00:00:02", -50)
    c = net("Home", "AA:00:00:00:00:03", -65)
    hidden1 = net("", "BB:00:00:00:00:01", -40)
    hidden2 = net("", "BB:00:00:00:00:02", -70)
    grouped = agent.group_networks([a, b, c, hidden1, hidden2])
    # Strongest signal first; hidden SSIDs stay separate targets because they
    # cannot be grouped by name.
    assert [n.bssid for n in grouped] == [
        "BB:00:00:00:00:01", "AA:00:00:00:00:02", "BB:00:00:00:00:02",
    ], grouped
    entry = agent.make_entry(b, status="scanned", networks=[a, b, c])
    assert entry["bssids"] == [a.bssid, b.bssid, c.bssid], entry
    assert entry["channels"] == [6], entry
    print("grouping: ok")

    # --- saved capture lookup by BSSID in the file name ---------------------
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "HS_AA0000000002_Home.22000").write_bytes(b"x")
        hit = folder / "HS_AA0000000002_Home.pcap"
        hit.write_bytes(b"y")
        (folder / "HS_AA0000000001_Home.pcap").write_bytes(b"z")
        found = agent.find_saved_capture(b, folder)
        assert found == hit, found
        assert agent.find_saved_capture(net("No", "CC:00:00:00:00:99", -60), folder) is None
        assert agent.find_saved_capture(b, folder / "missing") is None
    print("saved capture lookup: ok")

    # --- full audit with injected pipeline ----------------------------------
    networks = [
        net("OpenCafe", "11:00:00:00:00:01", -55, auth="Open", protection="None"),
        net("Strong", "11:00:00:00:00:02", -60),
        net("Weak", "11:00:00:00:00:03", -70),
        net("Stale", "11:00:00:00:00:04", -65),
        net("Blocked", "11:00:00:00:00:05", -75),
        net("OldWEP", "11:00:00:00:00:06", -85, auth="WEP", protection="WEP"),
    ]

    async def scan_fn(*, on_log, timeout):
        return networks

    async def attack_fn(network: Network, **kwargs):
        assert kwargs["readiness"] is None
        if network.ssid == "Strong":
            return CrackResult(network=network, password="correct horse",
                               success=True, method="hashcat", verified=True,
                               elapsed=1.5)
        if network.ssid == "Weak":
            return CrackResult(network=network, success=False,
                               method="ladder", verified=False, elapsed=2.0,
                               error="", remedy="Добавьте RockYou")
        if network.ssid == "Stale":
            return CrackResult(network=network, password="oldpass",
                               success=False, method="profile", verified=False)
        if network.ssid == "Blocked":
            raise pipeline.PipelineError("Нет адаптера в режиме монитора",
                                         remedy="Смените адаптер")
        return CrackResult(network=network, success=True, password="x",
                           method="wep", verified=True)

    payload = asyncio.run(agent.run_audit(
        args(), scan_fn=scan_fn, readiness_fn=lambda: None, attack_fn=attack_fn,
    ))
    by_ssid = {e["ssid"]: e for e in payload["networks"]}
    assert by_ssid["OpenCafe"]["status"] == "open"
    assert by_ssid["OpenCafe"]["password"] is None
    assert by_ssid["Strong"]["status"] == "found"
    assert by_ssid["Strong"]["password"] == "correct horse"
    assert by_ssid["Strong"]["verified"] is True
    assert by_ssid["Weak"]["status"] == "not_found"
    assert by_ssid["Weak"]["password"] is None
    assert by_ssid["Weak"]["remedy"] == "Добавьте RockYou"
    assert by_ssid["Stale"]["status"] == "unconfirmed"
    assert by_ssid["Stale"]["password"] == "oldpass"
    assert by_ssid["Blocked"]["status"] == "error"
    assert "монитора" in by_ssid["Blocked"]["error"]
    assert by_ssid["Blocked"]["remedy"] == "Смените адаптер"
    # WEP is not crackable by the offline ladder: the attack fake must never
    # be called for it, and the record says unsupported instead of an error.
    assert by_ssid["OldWEP"]["status"] == "unsupported", by_ssid["OldWEP"]
    assert by_ssid["OldWEP"]["password"] is None
    assert payload["ok"] is True
    assert payload["summary"]["found"] == 1
    assert payload["summary"]["found_passwords"] == 1
    assert payload["summary"]["targets"] == 6
    assert payload["summary"]["networks_scanned"] == 6
    json.dumps(payload, ensure_ascii=False)  # must be JSON-serialisable
    text = agent.format_text(payload)
    assert "correct horse" in text and "Strong" in text, text
    print("audit statuses: ok")

    # --- --scan-only and --ssid filter --------------------------------------
    called: list[str] = []

    async def attack_spy(network: Network, **kwargs):
        called.append(network.ssid)
        return CrackResult(network=network, success=False)

    payload = asyncio.run(agent.run_audit(
        args(scan_only=True, ssid=["Strong"]),
        scan_fn=scan_fn, readiness_fn=lambda: None, attack_fn=attack_spy,
    ))
    assert [e["ssid"] for e in payload["networks"]] == ["Strong"], payload
    assert payload["networks"][0]["status"] == "scanned"
    assert payload["networks"][0]["password"] is None
    assert called == []
    print("scan-only and ssid filter: ok")

    # --- max-networks limit is reported, not silently dropped ----------------
    payload = asyncio.run(agent.run_audit(
        args(scan_only=True, max_networks=2),
        scan_fn=scan_fn, readiness_fn=lambda: None, attack_fn=attack_spy,
    ))
    assert len(payload["networks"]) == 2
    assert payload["summary"]["skipped_limit"] == 4, payload["summary"]
    print("max-networks: ok")

    # --- a failing scan is an error payload with exit code 1 ----------------
    async def broken_scan(*, on_log, timeout):
        raise pipeline.PipelineError("netsh недоступен")

    payload = asyncio.run(agent.run_audit(
        args(), scan_fn=broken_scan, readiness_fn=lambda: None, attack_fn=attack_spy,
    ))
    assert payload["ok"] is False
    assert payload["error"] == "netsh недоступен", payload
    assert "netsh недоступен" in agent.format_json(payload)
    print("scan failure payload: ok")

    # --- CLI argument validation --------------------------------------------
    for bad in (["--runtime", "0"], ["--capture-seconds", "0"],
                ["--max-networks", "-1"], ["--mask", "bad?mask"]):
        try:
            agent.main(bad)
        except SystemExit as exc:
            assert exc.code == 2, (bad, exc.code)
        else:
            raise AssertionError(f"expected parser error for {bad}")
    print("cli validation: ok")

    print("ALL OK")


if __name__ == "__main__":
    main()
