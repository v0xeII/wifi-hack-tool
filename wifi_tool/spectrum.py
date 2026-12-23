"""nRF24 channel-energy spectrum and busiest-channel deauth.

The board's nRF24 has no 802.11 receiver. Firmware ``wtspectrum`` sweeps the
RPD carrier-detect bit over the 80 one-megahertz RF channels 2400..2479 MHz
and folds them onto Wi-Fi channels 1..13, reporting a 0..100 activity estimate
per channel. That is a coarse energy picture, not calibrated dBm and not
decoded frames; channel 14 (2484 MHz centre) lies outside the nRF24 sweep.

Pure decoding lives here so it can be checked without a board; the serial
client just writes ``wtspectrum`` / ``wtdeauth`` and reads the answer.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

#: Wi-Fi channels the nRF24 sweep covers.
WIFI_CHANNELS = tuple(range(1, 14))
#: RF channels in Bruce's nRF spectrum sweep: 2400..2479 MHz, 1 MHz steps.
NRF_BINS = 80
NRF_BASE_MHZ = 2400
#: The RPD accumulator in firmware settles toward 125, which is 100%.
NRF_FULL_SCALE = 125

_SPEC = re.compile(r"^WT_SPEC levels=(?P<levels>\d+(?:,\d+){12}) busiest=(?P<busiest>\d+)\s*$")
_DEAUTH = re.compile(r"^WT_DEAUTH channel=(?P<channel>\d+) frames=(?P<frames>\d+) secs=(?P<secs>\d+)\s*$")


class SpectrumError(RuntimeError):
    """The board answered the spectrum protocol with an error or not at all."""


@dataclass(frozen=True)
class SpectrumResult:
    #: 13 integers, 0..100: one level per Wi-Fi channel 1..13.
    levels: tuple[int, ...]
    #: 1..13, or 0 when every level is zero.
    busiest: int


@dataclass(frozen=True)
class DeauthResult:
    channel: int
    frames: int
    seconds: int


def wifi_center_mhz(channel: int) -> int:
    """Centre frequency of a 2.4 GHz Wi-Fi channel."""
    if channel < 1 or channel > 14:
        raise ValueError(f"Wi-Fi channel out of range: {channel}")
    if channel == 14:
        return 2484
    return 2407 + 5 * channel


def channel_bins(channel: int) -> range:
    """nRF sweep bin indices that fall inside the channel's 22 MHz footprint."""
    if not 1 <= channel <= len(WIFI_CHANNELS):
        raise ValueError(f"channel {channel} is not covered by the nRF24 sweep")
    center = wifi_center_mhz(channel)
    low = max(NRF_BASE_MHZ, center - 11)
    high = min(NRF_BASE_MHZ + NRF_BINS - 1, center + 11)
    return range(low - NRF_BASE_MHZ, high - NRF_BASE_MHZ + 1)


def map_bins_to_channels(bins) -> tuple[int, ...]:
    """Average 80 sweep bins (0..125) into 13 Wi-Fi channel levels (0..100)."""
    if len(bins) != NRF_BINS:
        raise ValueError(f"expected {NRF_BINS} bins, got {len(bins)}")
    cleaned = [max(0, min(NRF_FULL_SCALE, int(value))) for value in bins]
    levels = []
    for channel in WIFI_CHANNELS:
        inside = channel_bins(channel)
        average = sum(cleaned[index] for index in inside) / len(inside)
        levels.append(round(average * 100 / NRF_FULL_SCALE))
    return tuple(levels)


def busiest_channel(levels) -> int:
    """Channel 1..13 with the highest level, lowest channel on a tie, 0 if flat."""
    best = 0
    for index, level in enumerate(levels[:len(WIFI_CHANNELS)]):
        if level > 0 and (best == 0 or level > levels[best - 1]):
            best = index + 1
    return best


def parse_spectrum(line: str) -> SpectrumResult | None:
    match = _SPEC.match(line.strip())
    if match is None:
        return None
    levels = tuple(int(part) for part in match.group("levels").split(","))
    return SpectrumResult(levels=levels, busiest=int(match.group("busiest")))


def parse_deauth(line: str) -> DeauthResult | None:
    match = _DEAUTH.match(line.strip())
    if match is None:
        return None
    return DeauthResult(channel=int(match.group("channel")), frames=int(match.group("frames")),
                        seconds=int(match.group("secs")))


def channel_label(level: int) -> str:
    """Short colour-coded description for a channel level."""
    if level >= 70:
        return "сильный"
    if level >= 40:
        return "средний"
    if level > 0:
        return "слабый"
    return "тихо"


class SpectrumClient:
    """Speaks the WT_ spectrum protocol over an opened :class:`bruce.Board`."""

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

    def scan(self, sweeps: int = 12, timeout: float = 20.0) -> SpectrumResult:
        sweeps = max(1, min(40, int(sweeps)))
        self._drain_board()
        self.board.write_raw(f"wtspectrum {sweeps}\r\n".encode())
        deadline = time.monotonic() + timeout
        buffer = b""
        while time.monotonic() < deadline:
            chunk = self.board.read_raw(4096)
            if not chunk:
                continue
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                text = line.decode("utf-8", "replace").strip()
                if "command not found" in text.lower():
                    self._wait_ready(buffer)
                    raise SpectrumError("прошивка стика не поддерживает wtspectrum")
                if text.startswith("WT_ERR"):
                    self._wait_ready(buffer)
                    raise SpectrumError(text)
                parsed = parse_spectrum(text)
                if parsed is not None:
                    self._wait_ready(buffer)
                    return parsed
        raise SpectrumError("плата не ответила на wtspectrum (nRF24 не найден или занят SPI)")

    def deauth(self, channel: int, seconds: int = 10, *,
               timeout: float | None = None) -> DeauthResult:
        if not 1 <= channel <= len(WIFI_CHANNELS):
            raise ValueError(f"канал {channel} не входит в 1..13")
        seconds = max(1, min(120, int(seconds)))
        self._drain_board()
        self.board.write_raw(f"wtdeauth {channel} {seconds}\r\n".encode())
        deadline = time.monotonic() + (timeout if timeout is not None else seconds + 20.0)
        buffer = b""
        while time.monotonic() < deadline:
            chunk = self.board.read_raw(4096)
            if not chunk:
                continue
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                text = line.decode("utf-8", "replace").strip()
                if "command not found" in text.lower():
                    self._wait_ready(buffer)
                    raise SpectrumError("прошивка стика не поддерживает wtdeauth")
                if text.startswith("WT_ERR"):
                    self._wait_ready(buffer)
                    raise SpectrumError(text)
                parsed = parse_deauth(text)
                if parsed is not None:
                    self._wait_ready(buffer)
                    return parsed
        raise SpectrumError("плата не ответила на wtdeauth")
