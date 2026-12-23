"""Content-indexed cache over local captures and ROI target prioritization.

Unlike filename-only matching (which misses ``{ssid}-{stamp}.pcapng`` files
saved by :mod:`wifi_tool.pipeline`), this module inspects capture contents
once per ``(path, mtime_ns, size)`` and caches the BSSIDs, ESSIDs, hash types,
and client counts found inside ``.pcap``, ``.pcapng``, ``.cap``, ``.22000``,
and ``.hc22000`` files.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from . import hc22000, stations, wep
from .loot import LootEntry
from .models import Network
from .options import ensure_captures_dir

CAPTURE_SUFFIXES = frozenset({".pcap", ".pcapng", ".cap", ".22000", ".hc22000"})
_HASH_SUFFIXES = frozenset({".22000", ".hc22000"})
_HEX12_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])", re.IGNORECASE)


@dataclass(frozen=True)
class CaptureRecord:
    """Indexed metadata for one capture or hc22000 file."""

    path: Path
    mtime: float
    size: int
    bssids: frozenset[str] = frozenset()
    essids: frozenset[str] = frozenset()
    has_pmkid: bool = False
    has_eapol: bool = False
    has_wep: bool = False
    clients: int = 0

    @property
    def has_hash(self) -> bool:
        return self.has_pmkid or self.has_eapol or self.has_wep


def _norm_bssid(value: str) -> str:
    compact = (value or "").replace(":", "").replace("-", "").strip().lower()
    if len(compact) == 12 and all(ch in "0123456789abcdef" for ch in compact):
        return compact
    return ""


def _parse_hc22000_lines(lines: Iterable[str]) -> tuple[set[str], set[str], bool, bool]:
    bssids: set[str] = set()
    essids: set[str] = set()
    has_pmkid = False
    has_eapol = False
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        parts = line.split("*")
        if len(parts) < 6:
            continue
        if line.startswith("WPA*01*"):
            has_pmkid = True
        elif line.startswith("WPA*02*"):
            has_eapol = True
        else:
            continue
        bssid = _norm_bssid(parts[3])
        if bssid:
            bssids.add(bssid)
        if parts[5]:
            try:
                name = bytes.fromhex(parts[5]).decode("utf-8", "replace").strip()
                if name:
                    essids.add(name)
            except ValueError:
                pass
    return bssids, essids, has_pmkid, has_eapol


def _index_file(path: Path, mtime: float, size: int) -> CaptureRecord:
    suffix = path.suffix.lower()
    bssids: set[str] = set()
    essids: set[str] = set()
    has_pmkid = False
    has_eapol = False
    has_wep = False
    clients = 0

    # Filename hint: Bruce captures embed BSSID in the stem (HS_<bssid>_<ssid>).
    compact_stem = path.stem.lower().replace(":", "").replace("-", "")
    for match in _HEX12_RE.findall(compact_stem):
        bssids.add(match.lower())

    if suffix in _HASH_SUFFIXES:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            hb, he, has_pmkid, has_eapol = _parse_hc22000_lines(text.splitlines())
            bssids |= hb
            essids |= he
        except OSError:
            pass
    else:
        try:
            report = hc22000.convert(path)
            hb, he, has_pmkid, has_eapol = _parse_hc22000_lines(report.pmkid + report.eapol)
            bssids |= hb
            essids |= he
        except (hc22000.CaptureFormatError, OSError, ValueError):
            pass

        try:
            raw_stations = stations._raw_station_for(path)
            for ap_hex, (macs, _rand) in raw_stations.items():
                norm = _norm_bssid(ap_hex)
                if norm:
                    bssids.add(norm)
                clients += len(macs)
        except Exception:  # noqa: BLE001
            pass

        try:
            wep_pkts = wep.extract_wep_packets(path)
            if wep_pkts:
                has_wep = True
                for pkt in wep_pkts:
                    norm = _norm_bssid(pkt.bssid)
                    if norm:
                        bssids.add(norm)
        except Exception:  # noqa: BLE001
            pass

    return CaptureRecord(
        path=path,
        mtime=mtime,
        size=size,
        bssids=frozenset(bssids),
        essids=frozenset(essids),
        has_pmkid=has_pmkid,
        has_eapol=has_eapol,
        has_wep=has_wep,
        clients=clients,
    )


#: Cache keyed by directory -> (dir_signature, records).
_CACHE: dict[Path, tuple[tuple, list[CaptureRecord]]] = {}


def forget() -> None:
    """Clear the in-memory capture index cache."""
    _CACHE.clear()


def index_captures(captures_dir: Path | None = None) -> list[CaptureRecord]:
    """Return indexed metadata for all capture/hash files, newest first."""
    folder = Path(captures_dir) if captures_dir is not None else ensure_captures_dir()
    if not folder.is_dir():
        return []
    files: list[tuple[Path, int, int, float]] = []
    try:
        for entry in folder.iterdir():
            if not entry.is_file() or entry.suffix.lower() not in CAPTURE_SUFFIXES:
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            files.append((entry, st.st_mtime_ns, st.st_size, st.st_mtime))
    except OSError:
        return []

    files.sort(key=lambda item: (-item[1], item[0].name.lower()))
    signature = tuple((str(p), mtime_ns, size) for p, mtime_ns, size, _ in files)
    cached = _CACHE.get(folder)
    if cached is not None and cached[0] == signature:
        return list(cached[1])

    records = [_index_file(p, mtime, size) for p, _ns, size, mtime in files]
    _CACHE[folder] = (signature, records)
    return list(records)


def find_for(
    bssid: str,
    ssid: str = "",
    captures_dir: Path | None = None,
) -> Path | None:
    """Find the best matching capture/hash file for ``bssid`` or ``ssid``.

    Priority:
    1. BSSID match with valid hash (PMKID/EAPOL/WEP), newest first.
    2. ESSID match with valid hash, newest first.
    3. Any BSSID match, newest first.
    4. Any ESSID match, newest first.
    """
    want_bssid = _norm_bssid(bssid)
    want_ssid = (ssid or "").strip().casefold()
    if not want_bssid and not want_ssid:
        return None
    records = index_captures(captures_dir)
    if not records:
        return None

    bssid_hash: list[CaptureRecord] = []
    ssid_hash: list[CaptureRecord] = []
    bssid_any: list[CaptureRecord] = []
    ssid_any: list[CaptureRecord] = []

    for rec in records:
        b_match = bool(want_bssid and want_bssid in rec.bssids)
        s_match = bool(want_ssid and any(name.casefold() == want_ssid for name in rec.essids))
        if b_match:
            if rec.has_hash:
                bssid_hash.append(rec)
            else:
                bssid_any.append(rec)
        elif s_match:
            if rec.has_hash:
                ssid_hash.append(rec)
            else:
                ssid_any.append(rec)

    for bucket in (bssid_hash, ssid_hash, bssid_any, ssid_any):
        if bucket:
            return bucket[0].path
    return None


def prioritize_targets(
    networks: Sequence[Network],
    index: Sequence[CaptureRecord] | None = None,
    loot_entries: Sequence[LootEntry] | None = None,
) -> list[Network]:
    """Rank targets by pentest ROI without mutating ``networks``.

    Scoring favours:
    - Uncracked targets that already have a valid hash on disk (+60)
    - Uncracked targets with an existing local capture (+20)
    - Crackable WPA/WPA2-PSK targets (+30) over WEP (+10) and unsupported (0)
    - Active clients observed in local captures (+1 per client, capped at +10)
    - Already-cracked targets in ``loot_entries`` are deprioritized (-40)
    Ties break by stronger signal, then SSID, then BSSID.
    """
    records = list(index) if index is not None else []
    loot_bssids = {_norm_bssid(e.bssid) for e in (loot_entries or ()) if _norm_bssid(e.bssid)}
    loot_ssids = {e.ssid.strip().casefold() for e in (loot_entries or ()) if e.ssid.strip()}

    def score(net: Network) -> tuple[int, int, str, str]:
        pts = 0
        norm_b = _norm_bssid(net.bssid)
        norm_s = (net.ssid or "").strip().casefold()

        if net.crackable:
            pts += 30
        elif net.is_wep:
            pts += 10

        has_hash = False
        has_cap = False
        clients = 0
        for rec in records:
            matched = (norm_b and norm_b in rec.bssids) or (
                norm_s and any(name.casefold() == norm_s for name in rec.essids)
            )
            if matched:
                has_cap = True
                if rec.has_hash:
                    has_hash = True
                clients = max(clients, rec.clients)
        if has_hash:
            pts += 60
        elif has_cap:
            pts += 20
        pts += min(10, clients)

        already_cracked = (norm_b and norm_b in loot_bssids) or (norm_s and norm_s in loot_ssids)
        if already_cracked:
            pts -= 40

        return (-pts, -int(net.signal), norm_s, norm_b)

    return sorted(networks, key=score)
