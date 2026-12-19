"""Tests for the sound finder's Windows half.

The radio lives on the board; everything here is the pure protocol and the
hot/cold mapping, so it runs with no board, no terminal and no sound device.
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wifi_tool import finder  # noqa: E402


class FakeBoard:
    """Just enough of bruce.Board for the finder client: raw write and read."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.written: list[bytes] = []

    def write_raw(self, data: bytes) -> None:
        self.written.append(data)

    def read_raw(self, size: int = 4096) -> bytes:
        if not self.chunks:
            return b""
        return self.chunks.pop(0)

    def send(self, command: str, *, timeout: float = 6.0) -> str:
        self.written.append(command.encode())
        return "WT_SCAN channel=6 secs=8\nWT_DEV mac=AA:BB:CC:11:22:33 rssi=-67 peak=-55 frames=120 channel=6\nWT_SCAN_END count=1\n"


def main() -> None:
    # --- MAC normalisation ---------------------------------------------------
    assert finder.normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert finder.normalize_mac(" aa:bb:cc:dd:ee:ff ") == "AA:BB:CC:DD:EE:FF"
    assert finder.normalize_mac("not a mac") == ""
    assert finder.normalize_mac("AA:BB:CC:DD:EE") == ""
    print("mac normalisation: ok")

    # --- device list parsing -------------------------------------------------
    lines = [
        "WT_SCAN channel=6 secs=8",
        "WT_DEV mac=AA:BB:CC:11:22:33 rssi=-67 peak=-55 frames=120",
        "WT_DEV mac=DE:AD:BE:EF:00:01 rssi=-88 peak=-80 frames=3",
        "WT_DEV mac=garbage rssi=x",
        "WT_SCAN_END count=2",
    ]
    devices = finder.parse_devices(lines)
    assert [d.mac for d in devices] == ["AA:BB:CC:11:22:33", "DE:AD:BE:EF:00:01"], devices
    assert devices[0].rssi == -67 and devices[0].peak == -55 and devices[0].frames == 120
    with_channel = finder.parse_devices(
        ["WT_DEV mac=AA:BB:CC:11:22:33 rssi=-60 peak=-50 frames=9 channel=6"])
    assert with_channel[0].channel == 6, with_channel
    print("device parsing: ok")

    # --- RSSI stream parsing -------------------------------------------------
    assert finder.parse_rssi("WT_RSSI -72") == -72
    assert finder.parse_rssi("WT_RSSI -127") == -127
    assert finder.parse_rssi("WT_DONE") is None
    assert finder.parse_rssi("# prompt") is None
    print("rssi parsing: ok")

    # --- proximity mapping ---------------------------------------------------
    assert finder.proximity(-95) == 0
    assert finder.proximity(-35) == 100
    assert finder.proximity(-130) == 0, "below the range clamps, not negative"
    assert finder.proximity(0) == 100, "above the range clamps"
    assert finder.proximity(-65) == 50, finder.proximity(-65)
    values = [finder.proximity(r) for r in range(-95, -34)]
    assert values == sorted(values), "closer must never read as farther"
    print("proximity: ok")

    # --- tone mapping --------------------------------------------------------
    assert finder.beep_interval(-95) == 1200
    assert finder.beep_interval(-35) == 80
    assert finder.beep_frequency(-95) == 300
    assert finder.beep_frequency(-35) == 2000
    for rssi in range(-95, -34):
        assert finder.beep_interval(rssi) >= finder.beep_interval(rssi + 1)
        assert finder.beep_frequency(rssi) <= finder.beep_frequency(rssi + 1)
    print("tone mapping: ok")

    # --- client against a fake board ----------------------------------------
    board = FakeBoard([
        b"wtdevices 6 8\r\n",
        b"WT_SCAN channel=6 secs=8\nWT_DEV mac=AA:BB:CC:11:22:33 rssi=-67 peak=-55 frames=120 channel=6\n",
        b"WT_SCAN_END count=1\n# ",
    ])
    client = finder.FinderClient(board)
    devices = client.devices(6, 8)
    assert [d.mac for d in devices] == ["AA:BB:CC:11:22:33"], devices
    assert board.written == [b"wtdevices 6 8\r\n"], board.written
    print("client device scan: ok")

    samples: list[int] = []
    stop = threading.Event()

    def on_rssi(rssi: int) -> None:
        samples.append(rssi)
        if len(samples) == 2:
            stop.set()

    board = FakeBoard([b"wtfind echo\r\n", b"WT_RSSI -70\nWT_RSSI -61\n"])
    finder.FinderClient(board).track("aa:bb:cc:11:22:33", 6, on_rssi, stop)
    assert samples == [-70, -61], samples
    assert board.written[0] == b"wtfind AA:BB:CC:11:22:33 6\r\n", board.written
    assert board.written[-1] == b"brkfind\r\n", board.written
    print("client tracking: ok")

    # The board's own tone follows the same sound toggle as the PC beeper.
    samples = []
    stop = threading.Event()
    sound_on = [True]

    def on_rssi_toggle(rssi: int) -> None:
        samples.append(rssi)
        sound_on[0] = False
        if len(samples) == 2:
            stop.set()

    board = FakeBoard([
        b"WT_FIND mac=AA:BB:CC:11:22:33 channel=6\n",
        b"WT_RSSI -70\n",
        b"WT_RSSI -61\n",
    ])
    finder.FinderClient(board).track(
        "AA:BB:CC:11:22:33", 6, on_rssi_toggle, stop, sound=lambda: sound_on[0])
    assert samples == [-70, -61], samples
    assert board.written == [
        b"wtfind AA:BB:CC:11:22:33 6\r\n",
        b"wtbeep 1\r\n",
        b"wtbeep 0\r\n",
        b"brkfind\r\n",
    ], board.written
    print("client board beep toggle: ok")

    try:
        finder.FinderClient(FakeBoard([])).track("nope", 6, lambda r: None, threading.Event())
    except ValueError:
        print("client rejects a bad MAC: ok")
    else:
        raise AssertionError("a bad MAC must be rejected before it reaches the board")

    print("ALL OK")


if __name__ == "__main__":
    main()
