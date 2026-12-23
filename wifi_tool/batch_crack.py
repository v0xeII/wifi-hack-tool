"""Batch `.22000` hash collection and single-pass hashcat cracking.

Merges all `.22000`/`.hc22000` and `.pcap`/`.pcapng`/`.cap` captures from a
directory into one deduplicated hc22000 file, runs hashcat once over the whole
batch, and records every recovered credential into ``wifi_tool.loot``.
"""
from __future__ import annotations

import asyncio
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import cracker, hc22000, loot, options
from .loot import LootEntry
from .models import CrackResult, Network

_HASH_SUFFIXES = frozenset({".22000", ".hc22000"})
_RAW_SUFFIXES = frozenset({".pcap", ".pcapng", ".cap"})


@dataclass
class BatchResult:
    """Summary of one batch cracking pass across a captures directory."""

    total_hashes: int
    files_scanned: int
    cracked: list[LootEntry] = field(default_factory=list)
    elapsed: float = 0.0
    note: str = ""


def _valid_hash_line(line: str) -> bool:
    return line.startswith("WPA*01*") or line.startswith("WPA*02*")


def collect_batch_hashes(captures_dir: Path, out_file: Path) -> tuple[int, int]:
    """Collect and deduplicate hc22000 records from ``captures_dir`` into ``out_file``.

    Returns ``(total_unique_hashes, files_scanned)``.
    """
    folder = Path(captures_dir)
    out = Path(out_file)
    if not folder.is_dir():
        return 0, 0

    files_scanned = 0
    unique_lines: list[str] = []
    seen: set[str] = set()

    def add(line: str) -> None:
        cleaned = line.strip()
        if cleaned and _valid_hash_line(cleaned) and cleaned not in seen:
            seen.add(cleaned)
            unique_lines.append(cleaned)

    for path in sorted(folder.iterdir()):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix in _HASH_SUFFIXES:
            files_scanned += 1
            try:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    add(line)
            except OSError:
                continue
        elif suffix in _RAW_SUFFIXES:
            files_scanned += 1
            try:
                report = hc22000.convert(path)
            except (hc22000.CaptureFormatError, OSError, ValueError):
                continue
            for line in report.pmkid + report.eapol:
                add(line)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(f"{ln}\n" for ln in unique_lines), encoding="utf-8")
    return len(unique_lines), files_scanned


def _entry_from_show(identifier: str, password: str) -> LootEntry:
    """Convert a ``cracker.show_cracked`` ``<mic>:<ap>:<sta>:<essid_hex>`` key."""
    parts = identifier.split(":")
    bssid = ""
    ssid = ""
    if len(parts) >= 4:
        raw_ap = parts[1].strip().lower()
        if len(raw_ap) == 12:
            bssid = ":".join(raw_ap[i : i + 2] for i in range(0, 12, 2))
        else:
            bssid = raw_ap
        try:
            ssid = bytes.fromhex(parts[3].strip()).decode("utf-8", "replace")
        except ValueError:
            ssid = ""
    return LootEntry(
        ssid=ssid,
        bssid=bssid,
        password=password,
        method="batch hashcat",
        verified=True,
        source="loot",
    )


async def run_batch_async(
    captures_dir: Path | None = None,
    *,
    wordlist: Path | None = None,
    rules: Path | None = None,
    mask: str | None = None,
    timeout: float | None = None,
    hashcat: Path | None = None,
    potfile: Path | None = None,
    loot_path: Path | None = None,
) -> BatchResult:
    """Async implementation of :func:`run_batch`."""
    started = time.monotonic()
    folder = Path(captures_dir) if captures_dir is not None else options.ensure_captures_dir()

    with tempfile.TemporaryDirectory(prefix="wifi_tool_batch_") as tmp:
        merged = Path(tmp) / "batch.22000"
        total_hashes, files_scanned = collect_batch_hashes(folder, merged)
        if total_hashes == 0:
            return BatchResult(
                total_hashes=0,
                files_scanned=files_scanned,
                cracked=[],
                elapsed=time.monotonic() - started,
                note="Хэши для пакетного подбора не найдены.",
            )

        exe = Path(hashcat) if hashcat is not None else cracker.find_hashcat()
        if exe is None or not exe.exists():
            return BatchResult(
                total_hashes=total_hashes,
                files_scanned=files_scanned,
                cracked=[],
                elapsed=time.monotonic() - started,
                note="hashcat не найден.",
            )

        wl = Path(wordlist) if wordlist is not None else None
        if mask is None and wl is None:
            wl = options.find_wordlist() or options.find_quick_wordlist()
        if mask is None and (wl is None or not wl.is_file()):
            return BatchResult(
                total_hashes=total_hashes,
                files_scanned=files_scanned,
                cracked=[],
                elapsed=time.monotonic() - started,
                note="Словарь не найден.",
            )

        pot = Path(potfile) if potfile is not None else (exe.parent / "wifi_tool.potfile")
        try:
            outcome = await cracker.crack(
                merged,
                wl,
                rules,
                hashcat=exe,
                mask=mask,
                timeout=timeout,
                potfile=pot,
            )
        except cracker.HashcatError as exc:
            return BatchResult(
                total_hashes=total_hashes,
                files_scanned=files_scanned,
                cracked=[],
                elapsed=time.monotonic() - started,
                note=str(exc),
            )

        found = await asyncio.to_thread(cracker.show_cracked, exe, merged, pot)

    cracked: list[LootEntry] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for identifier, password in found.items():
        entry = _entry_from_show(identifier, password)
        dedup = (entry.bssid.lower(), entry.ssid, entry.password)
        if dedup in seen_keys:
            continue
        seen_keys.add(dedup)
        cracked.append(entry)
        res = CrackResult(
            network=Network(ssid=entry.ssid, bssid=entry.bssid),
            password=entry.password,
            success=True,
            method=entry.method,
            elapsed=outcome.elapsed,
            verified=True,
        )
        loot.record_result(res, path=loot_path)

    note = ""
    if not cracked:
        if outcome.timed_out:
            note = "Достигнут лимит времени; новых паролей не найдено."
        elif outcome.cancelled:
            note = "Пакетный подбор отменён."
        else:
            note = "Новых паролей не найдено."

    return BatchResult(
        total_hashes=total_hashes,
        files_scanned=files_scanned,
        cracked=cracked,
        elapsed=time.monotonic() - started,
        note=note,
    )


def run_batch(
    captures_dir: Path | None = None,
    *,
    wordlist: Path | None = None,
    rules: Path | None = None,
    mask: str | None = None,
    timeout: float | None = None,
    hashcat: Path | None = None,
    potfile: Path | None = None,
    loot_path: Path | None = None,
) -> BatchResult:
    """Collect hashes from ``captures_dir``, crack once with hashcat, and record loot."""
    return asyncio.run(
        run_batch_async(
            captures_dir,
            wordlist=wordlist,
            rules=rules,
            mask=mask,
            timeout=timeout,
            hashcat=hashcat,
            potfile=potfile,
            loot_path=loot_path,
        )
    )
