"""Unit tests for wifi_tool.analyzer, wifi_tool.wpasec, and new CLI hooks (offline)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import analyzer, cli, loot, wpasec  # noqa: E402
from wifi_tool.models import Network  # noqa: E402


def _ie(tag: int, body: bytes) -> bytes:
    return bytes((tag, len(body))) + body


def _rsn_ie(*, mfpc: bool = False, mfpr: bool = False) -> bytes:
    # Version=1, Group=CCMP, Pairwise count=1 (CCMP), AKM count=1 (PSK), RSN Caps
    caps = (0x0080 if mfpc else 0) | (0x0040 if mfpr else 0)
    body = (
        struct.pack("<H", 1)
        + b"\x00\x0f\xac\x04"
        + struct.pack("<H", 1)
        + b"\x00\x0f\xac\x04"
        + struct.pack("<H", 1)
        + b"\x00\x0f\xac\x02"
        + struct.pack("<H", caps)
    )
    return _ie(0x30, body)


def _wps_ie(*, locked: bool = False) -> bytes:
    # Microsoft OUI 00:50:F2 + type 0x04 + Version TLV (0x104A) + AP Setup Locked (0x1057)
    tlvs = struct.pack(">HHB", 0x104A, 1, 0x10)
    if locked:
        tlvs += struct.pack(">HHB", 0x1057, 1, 1)
    else:
        tlvs += struct.pack(">HHB", 0x1057, 1, 0)
    return _ie(0xDD, b"\x00\x50\xf2\x04" + tlvs)


def _beacon_frame(bssid_hex: str, ssid: str, ies: bytes) -> bytes:
    bssid = bytes.fromhex(bssid_hex.replace(":", ""))
    dst = b"\xff\xff\xff\xff\xff\xff"
    # FC=0x0080 (Beacon: type 0, subtype 8), dur=0, addr1=dst, addr2=bssid, addr3=bssid, seq=0
    hdr = struct.pack("<HH", 0x0080, 0) + dst + bssid + bssid + struct.pack("<H", 0)
    fixed = b"\x00" * 12  # timestamp(8) + interval(2) + capability(2)
    ssid_ie = _ie(0x00, ssid.encode("utf-8"))
    # Include a decoy non-WPS vendor IE before the real ones to test multi-0xDD walking
    decoy_vendor = _ie(0xDD, b"\x00\x50\xf2\x02\x00\x01")
    return hdr + fixed + ssid_ie + decoy_vendor + ies


def _write_pcap_dot11(path: Path, frames: list[bytes]) -> Path:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    chunks = [header]
    for idx, frame in enumerate(frames):
        chunks.append(struct.pack("<IIII", 1700000000, idx, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))
    return path


def test_analyzer_capture() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pcap = Path(tmp) / "beacons.pcap"
        frames = [
            # AP 1: PMF required, no WPS -> deauth_viable=False
            _beacon_frame("aa:bb:cc:00:00:01", "SecureCorp", _rsn_ie(mfpc=True, mfpr=True)),
            # AP 2: PMF capable, WPS unlocked -> deauth_viable=True
            _beacon_frame("aa:bb:cc:00:00:02", "HomeRouter", _rsn_ie(mfpc=True, mfpr=False) + _wps_ie(locked=False)),
            # AP 3: PMF none, WPS locked -> deauth_viable=True
            _beacon_frame("aa:bb:cc:00:00:03", "OldAP", _rsn_ie(mfpc=False, mfpr=False) + _wps_ie(locked=True)),
        ]
        _write_pcap_dot11(pcap, frames)

        results = analyzer.analyze_capture(pcap)
        by_bssid = {r["bssid"]: r for r in results}
        assert len(by_bssid) == 3, results

        r1 = by_bssid["aa:bb:cc:00:00:01"]
        assert r1["ssid"] == "SecureCorp"
        assert r1["pmf"] == "required"
        assert r1["wps"] is False and r1["wps_locked"] is False
        assert r1["deauth_viable"] is False

        r2 = by_bssid["aa:bb:cc:00:00:02"]
        assert r2["ssid"] == "HomeRouter"
        assert r2["pmf"] == "capable"
        assert r2["wps"] is True and r2["wps_locked"] is False
        assert r2["deauth_viable"] is True

        r3 = by_bssid["aa:bb:cc:00:00:03"]
        assert r3["ssid"] == "OldAP"
        assert r3["pmf"] == "none"
        assert r3["wps"] is True and r3["wps_locked"] is True
        assert r3["deauth_viable"] is True

        # Format output
        table = analyzer.format_analysis(results)
        assert "SecureCorp" in table and "locked" in table
    print("analyzer capture: ok")


def test_detect_rogue_aps() -> None:
    nets = [
        # Legitimate dual-band mesh (same auth -> no alert)
        Network(ssid="MeshHome", bssid="11:11:11:11:11:01", auth="WPA2-Personal", protection="CCMP"),
        Network(ssid="MeshHome", bssid="11:11:11:11:11:02", auth="WPA2-Personal", protection="CCMP"),
        # Evil Twin downgrade: WPA2 + Open on same SSID
        Network(ssid="CoffeeShop", bssid="22:22:22:22:22:01", auth="WPA2-Personal", protection="CCMP"),
        Network(ssid="CoffeeShop", bssid="22:22:22:22:22:02", auth="Open", protection="None"),
        # Auth mismatch: Enterprise + Personal on same SSID
        Network(ssid="CorpWiFi", bssid="33:33:33:33:33:01", auth="WPA2-Enterprise", protection="CCMP"),
        Network(ssid="CorpWiFi", bssid="33:33:33:33:33:02", auth="WPA2-Personal", protection="CCMP"),
    ]
    anomalies = analyzer.detect_rogue_aps(nets)
    by_ssid = {a["ssid"]: a for a in anomalies}
    assert "MeshHome" not in by_ssid, anomalies
    assert by_ssid["CoffeeShop"]["type"] == "security_downgrade"
    assert by_ssid["CoffeeShop"]["severity"] == "high"
    assert by_ssid["CorpWiFi"]["type"] == "auth_mismatch"
    assert by_ssid["CorpWiFi"]["severity"] == "medium"
    print("detect_rogue_aps: ok")


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def test_wpasec_client() -> None:
    # parse_potfile_lines handles colons in password and deduplicates
    sample_pot = (
        "# comment\n"
        "aabbccddeeff:112233445566:HomeNet:MyPass:With:Colons\n"
        "aabbccddeeff:998877665544:HomeNet:MyPass:With:Colons\n"
        "112233445566:abcdef123456:Cafe:guest1234\n"
        "malformed-line\n"
    )
    parsed = wpasec.parse_potfile_lines(sample_pot)
    assert len(parsed) == 2, parsed
    assert parsed[0].bssid == "aa:bb:cc:dd:ee:ff"
    assert parsed[0].ssid == "HomeNet"
    assert parsed[0].password == "MyPass:With:Colons"
    assert parsed[0].source == "wpa-sec"

    with tempfile.TemporaryDirectory() as tmp:
        cap = Path(tmp) / "test.pcapng"
        cap.write_bytes(b"\x0a\x0d\x0d\x0aFAKEPCAP")
        loot_path = Path(tmp) / "loot.jsonl"

        # Missing key fails cleanly
        ok, msg = wpasec.upload_capture(cap, "")
        assert not ok and "API" in msg

        # Mocked upload_capture
        captured_reqs: list[urllib.request.Request] = []

        def fake_urlopen(req, timeout=60.0):
            captured_reqs.append(req)
            if "?submit" in req.full_url:
                return _FakeResponse(b"Capture uploaded and queued.")
            if "?api&dl=1" in req.full_url:
                return _FakeResponse(sample_pot.encode("utf-8"))
            raise AssertionError(f"unexpected url: {req.full_url}")

        with mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
            ok, msg = wpasec.upload_capture(cap, "test-secret-key")
            assert ok and "uploaded" in msg, (ok, msg)
            assert captured_reqs[0].get_header("Cookie") == "key=test-secret-key"
            assert "multipart/form-data" in captured_reqs[0].get_header("Content-type")
            assert b"FAKEPCAP" in captured_reqs[0].data

            # sync_potfile records new entries and is idempotent on second call
            added1 = wpasec.sync_potfile("test-secret-key", loot_path=loot_path)
            assert len(added1) == 2, added1
            stored = loot.load_entries(path=loot_path, include_potfile=False)
            assert len(stored) == 2
            added2 = wpasec.sync_potfile("test-secret-key", loot_path=loot_path)
            assert added2 == [], added2

        # HTTP error returns (False, ...)
        http_err = urllib.error.HTTPError("https://wpa-sec.stanev.org/?submit", 403, "Forbidden", {}, None)
        with mock.patch.object(urllib.request, "urlopen", side_effect=http_err):
            ok, msg = wpasec.upload_capture(cap, "bad-key")
            assert not ok and "403" in msg
    print("wpasec client: ok")


def test_cli_hooks() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pcap = Path(tmp) / "cli.pcap"
        _write_pcap_dot11(pcap, [_beacon_frame("aa:bb:cc:00:00:09", "CliAP", _rsn_ie(mfpc=True, mfpr=True))])

        # --analyze --json
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli._run_analyze([str(pcap), "--json"])
        assert rc == 0
        data = json.loads(buf.getvalue())
        assert len(data) == 1 and data[0]["pmf"] == "required" and data[0]["deauth_viable"] is False

        # --wpasec-upload & --wpasec-sync via WPASEC_KEY env + mocked urlopen
        old_key = os.environ.get("WPASEC_KEY")
        old_state = os.environ.get("WIFI_TOOL_STATE_DIR")
        os.environ["WPASEC_KEY"] = "env-test-key"
        os.environ["WIFI_TOOL_STATE_DIR"] = tmp
        try:
            def fake_urlopen(req, timeout=60.0):
                if "?submit" in req.full_url:
                    return _FakeResponse(b"OK")
                return _FakeResponse(b"112233445566:aabbccddeeff:SyncedNet:SyncedPass99\n")

            with mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
                buf_up = io.StringIO()
                with contextlib.redirect_stdout(buf_up):
                    rc_up = cli._run_wpasec_upload([str(pcap)])
                assert rc_up == 0 and "OK" in buf_up.getvalue()

                buf_sync = io.StringIO()
                with contextlib.redirect_stdout(buf_sync):
                    rc_sync = cli._run_wpasec_sync(["--json"])
                assert rc_sync == 0
                synced = json.loads(buf_sync.getvalue())
                assert len(synced) == 1 and synced[0]["ssid"] == "SyncedNet"
        finally:
            if old_key is None:
                os.environ.pop("WPASEC_KEY", None)
            else:
                os.environ["WPASEC_KEY"] = old_key
            if old_state is None:
                os.environ.pop("WIFI_TOOL_STATE_DIR", None)
            else:
                os.environ["WIFI_TOOL_STATE_DIR"] = old_state
    print("cli hooks: ok")


def main() -> None:
    test_analyzer_capture()
    test_detect_rogue_aps()
    test_wpasec_client()
    test_cli_hooks()
    print("ALL OK")


if __name__ == "__main__":
    main()
