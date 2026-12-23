"""Sound finder for one Wi-Fi device, with a Bruce board doing the radio.

The board runs ``wtfind`` (see firmware ``src/wifi_toolkit/wt_serial.cpp``):
it parks the radio on one channel and streams the smoothed RSSI of the chosen
MAC as ``WT_RSSI <dbm>`` lines until it reads ``brkfind``. This module is the
Windows half -- protocol parsing, the hot/cold mapping and the beeper -- with
no UI in it, so the logic can be tested without a board or a terminal.

Pure functions first (``proximity``, ``parse_devices`` ...), then the small
serial client and the sounder thread.
"""
from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

try:  # Windows only; the rest of the app must keep working without it.
    import winsound
except ImportError:  # pragma: no cover - non-Windows
    winsound = None

#: RSSI range the tone is mapped over. Below -95 dBm is "nothing", above -35
#: is "right on top of it" -- both are outside what a 2.4 GHz phone radio shows.
WEAK_DBM = -95
STRONG_DBM = -35

_DEVICE = re.compile(
    r"^WT_DEV mac=(?P<mac>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}) "
    r"rssi=(?P<rssi>-?\d+) peak=(?P<peak>-?\d+) frames=(?P<frames>\d+)"
    r"(?: channel=(?P<channel>\d+))?$")
_RSSI = re.compile(r"^WT_RSSI (?P<rssi>-?\d+)$")
_MAC = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")


@dataclass(frozen=True)
class FinderDevice:
    """One transmitter the board heard on the chosen channel."""

    mac: str
    rssi: int
    peak: int = 0
    frames: int = 0
    channel: int = 0


class FinderError(RuntimeError):
    """The board answered the finder protocol with an error or not at all."""


def normalize_mac(text: str) -> str:
    """``aa-bb-cc-dd-ee-ff`` -> ``AA:BB:CC:DD:EE:FF``; empty if it is not a MAC."""
    candidate = text.strip().replace("-", ":").upper()
    return candidate if _MAC.match(candidate) else ""


def parse_devices(lines) -> list[FinderDevice]:
    """The ``WT_DEV`` lines of a ``wtdevices`` answer, malformed ones skipped."""
    found: list[FinderDevice] = []
    for line in lines:
        match = _DEVICE.match(line.strip())
        if match is None:
            continue
        found.append(FinderDevice(
            mac=match.group("mac").upper(),
            rssi=int(match.group("rssi")),
            peak=int(match.group("peak")),
            frames=int(match.group("frames")),
            channel=int(match.group("channel") or 0),
        ))
    return found


def parse_rssi(line: str) -> int | None:
    """The dBm of one ``WT_RSSI`` line, or None for anything else.

    ``-127`` is the board's "not heard right now" marker; it is returned as is
    so the caller can decide whether to keep showing the last real value.
    """
    match = _RSSI.match(line.strip())
    return int(match.group("rssi")) if match else None


def proximity(rssi: int) -> int:
    """0..100 -- how close the device reads, clamped to the mapped range."""
    span = STRONG_DBM - WEAK_DBM
    value = round((rssi - WEAK_DBM) * 100 / span)
    return max(0, min(100, value))


def beep_interval(rssi: int) -> int:
    """Milliseconds between beeps: ~1200 far away, ~80 on top of the device."""
    return round(1200 - proximity(rssi) * (1200 - 80) / 100)


def beep_frequency(rssi: int) -> int:
    """Tone pitch in Hz: low when far, high when close."""
    return round(300 + proximity(rssi) * (2000 - 300) / 100)


class Sounder:
    """Background beeper driven by the latest RSSI.

    Separate thread on purpose: ``winsound.Beep`` blocks for the length of the
    tone, and doing that on the UI thread would freeze the graph.
    """

    def __init__(self) -> None:
        self._rssi: int | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def update(self, rssi: int) -> None:
        self._rssi = rssi

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="finder-sounder", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            rssi = self._rssi
            if rssi is None or winsound is None:
                self._stop.wait(0.1)
                continue
            try:
                winsound.Beep(beep_frequency(rssi), 30)
            except RuntimeError:  # no sound device
                self._stop.wait(0.5)
                continue
            self._stop.wait(beep_interval(rssi) / 1000)


class FinderClient:
    """Speaks the WT_ protocol over an already opened :class:`bruce.Board`."""

    def __init__(self, board) -> None:
        self.board = board

    def _drain_board(self) -> None:
        drain = getattr(self.board, "_drain", None)
        if callable(drain):
            drain()

    def _wait_ready(self, initial: bytes = b"") -> None:
        wait = getattr(self.board, "wait_ready", None)
        if callable(wait):
            wait(timeout=1.5, initial=initial.decode("utf-8", "replace"))

    def devices(self, channel: int, seconds: int = 8) -> list[FinderDevice]:
        """Every transmitter the board hears for ``seconds`` on ``channel``.

        Read raw rather than through ``send``: the command answers only at the
        end, and ``send`` gives up after a second of silence -- which is exactly
        what a working scan looks like from the host side.
        """
        self._drain_board()
        self.board.write_raw(f"wtdevices {channel} {seconds}\r\n".encode())
        deadline = time.monotonic() + seconds + 8
        buffer = b""
        lines: list[str] = []
        while time.monotonic() < deadline:
            chunk = self.board.read_raw(4096)
            if not chunk:
                continue
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                text = line.decode("utf-8", "replace")
                lines.append(text)
                if "command not found" in text.lower():
                    self._wait_ready(buffer)
                    raise FinderError("прошивка стика не поддерживает wtdevices")
                if text.startswith("WT_SCAN_END"):
                    self._wait_ready(buffer)
                    return parse_devices(lines)
                if text.startswith("WT_ERR"):
                    self._wait_ready(buffer)
                    raise FinderError(text.strip())
        raise FinderError("плата не закончила сканирование устройств")

    def track(self, mac: str, channel: int, on_rssi, stop: threading.Event,
              *, sound: Callable[[], bool] | None = None) -> None:
        """Stream RSSI for ``mac`` until ``stop`` is set.

        ``on_rssi`` receives the dBm of every sample (-127 means "not heard
        right now"). The board command is stopped with the ``brkfind`` word,
        which the firmware reads from the raw line.

        ``sound`` is polled while streaming: its boolean result is pushed to
        the board as raw ``wtbeep 1``/``wtbeep 0`` lines, so the stick's own
        metal-detector tone follows the same toggle as the PC beeper. When it
        is not given the firmware keeps its default (tone on).
        """
        target = normalize_mac(mac)
        if not target:
            raise ValueError(f"Некорректный MAC: {mac!r}")
        self._drain_board()
        self.board.write_raw(f"wtfind {target} {channel}\r\n".encode())
        deadline = time.monotonic() + 600
        buffer = b""
        started = False
        failed_early = False
        sent_sound: bool | None = None

        def sync_sound() -> None:
            nonlocal sent_sound
            if not started or sound is None:
                return
            wanted = bool(sound())
            if wanted == sent_sound:
                return
            line = "wtbeep 1\r\n" if wanted else "wtbeep 0\r\n"
            self.board.write_raw(line.encode())
            sent_sound = wanted

        try:
            while not stop.is_set() and time.monotonic() < deadline:
                chunk = self.board.read_raw(4096)
                if not chunk:
                    sync_sound()
                    continue
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    text = line.decode("utf-8", "replace")
                    if "command not found" in text.lower():
                        failed_early = True
                        self._wait_ready(buffer)
                        raise FinderError("прошивка стика не поддерживает wtfind")
                    if text.startswith("WT_ERR"):
                        failed_early = True
                        self._wait_ready(buffer)
                        raise FinderError(text.strip())
                    if text.startswith("WT_FIND"):
                        started = True
                        sync_sound()
                    rssi = parse_rssi(text)
                    if rssi is not None:
                        on_rssi(rssi)
                sync_sound()
        finally:
            if not failed_early:
                self.board.write_raw(b"brkfind\r\n")
                self._wait_ready()
