"""Persistent loot store (JSONL) and hashcat potfile reader.

Stores recovered Wi-Fi credentials in ``%LOCALAPPDATA%\\WifiTool\\loot.jsonl``
(or ``WIFI_TOOL_STATE_DIR`` in tests) using atomic writes so a crash never
corrupts previously recovered keys. Also merges entries from hashcat's
``wifi_tool.potfile`` on read so keys cracked earlier are never invisible.
"""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from . import cracker, first_run
from .models import CrackResult

FILE_NAME = "loot.jsonl"


@dataclass
class LootEntry:
    """One recovered Wi-Fi credential."""

    ssid: str
    bssid: str
    password: str
    method: str = ""
    capture_path: str = ""
    timestamp: str = ""
    verified: bool = False
    source: str = "loot"


def _norm_bssid(value: str) -> str:
    return (value or "").replace(":", "").replace("-", "").strip().lower()


def _format_bssid(value: str) -> str:
    compact = _norm_bssid(value)
    if len(compact) == 12 and all(ch in "0123456789abcdef" for ch in compact):
        return ":".join(compact[i : i + 2] for i in range(0, 12, 2))
    return (value or "").strip()


def _dedup_key(entry: LootEntry) -> tuple[str, str, str]:
    return (_norm_bssid(entry.bssid), entry.ssid, entry.password)


def loot_file(path: Path | None = None) -> Path:
    """Location of the JSONL loot store."""
    return Path(path) if path is not None else (first_run.state_dir() / FILE_NAME)


def _decode_potfile_plain(raw: str) -> str:
    text = raw.strip()
    if text.startswith("$HEX[") and text.endswith("]"):
        inner = text[5:-1]
        try:
            return bytes.fromhex(inner).decode("utf-8", "replace")
        except ValueError:
            return text
    return text


def _parse_potfile_line(line: str) -> LootEntry | None:
    """Parse one hashcat mode 22000 potfile line into a :class:`LootEntry`.

    Hashcat 22000 writes ``<mic_or_pmkid>:<mac_ap>:<mac_sta>:<essid_hex>:<plain>``
    (or ``WPA*01*...`` / ``WPA*02*...:<plain>`` in older/custom potfiles).
    """
    raw = line.rstrip("\r\n")
    if not raw or ":" not in raw:
        return None
    if raw.startswith("WPA*"):
        head, _, plain = raw.partition(":")
        parts = head.split("*")
        if len(parts) < 6:
            return None
        bssid = _format_bssid(parts[3])
        try:
            ssid = bytes.fromhex(parts[5]).decode("utf-8", "replace")
        except ValueError:
            ssid = ""
        password = _decode_potfile_plain(plain)
    else:
        parts = raw.split(":", 4)
        if len(parts) < 5:
            return None
        _mic, mac_ap, _mac_sta, essid_hex, plain = parts
        bssid = _format_bssid(mac_ap)
        try:
            ssid = bytes.fromhex(essid_hex).decode("utf-8", "replace")
        except ValueError:
            ssid = ""
        password = _decode_potfile_plain(plain)
    if not password:
        return None
    return LootEntry(
        ssid=ssid,
        bssid=bssid,
        password=password,
        method="hashcat potfile",
        capture_path="",
        timestamp="",
        verified=True,
        source="potfile",
    )


def _default_potfile() -> Path | None:
    exe = cracker.find_hashcat()
    if exe is None:
        return None
    candidate = exe.parent / "wifi_tool.potfile"
    return candidate if candidate.is_file() else None


def _read_jsonl(target: Path) -> list[LootEntry]:
    """Read valid entries from ``target`` in file order (oldest first)."""
    if not target.is_file():
        return []
    entries: list[LootEntry] = []
    try:
        raw = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        password = str(data.get("password") or "")
        if not password:
            continue
        entries.append(
            LootEntry(
                ssid=str(data.get("ssid") or ""),
                bssid=_format_bssid(str(data.get("bssid") or "")),
                password=password,
                method=str(data.get("method") or ""),
                capture_path=str(data.get("capture_path") or ""),
                timestamp=str(data.get("timestamp") or ""),
                verified=bool(data.get("verified", False)),
                source=str(data.get("source") or "loot"),
            )
        )
    return entries


def _write_jsonl_atomic(target: Path, entries: Iterable[LootEntry]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(
        json.dumps(asdict(entry), ensure_ascii=False) + "\n" for entry in entries
    )
    fd, tmp_name = tempfile.mkstemp(prefix=".loot-", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def record_result(result: CrackResult, *, path: Path | None = None) -> LootEntry | None:
    """Persist a successful :class:`CrackResult` to the JSONL loot store.

    Returns ``None`` if the result did not recover a password. Deduplicates
    against existing entries with the same ``(bssid, ssid, password)``.
    """
    if not (result and result.success and result.password):
        return None
    target = loot_file(path)
    existing = _read_jsonl(target)
    capture_path = ""
    if result.request is not None and getattr(result.request, "capture_path", ""):
        capture_path = str(result.request.capture_path)
    entry = LootEntry(
        ssid=result.network.ssid or "",
        bssid=_format_bssid(result.network.bssid or ""),
        password=result.password,
        method=result.method or "",
        capture_path=capture_path,
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        verified=bool(result.verified),
        source="loot",
    )
    wanted = _dedup_key(entry)
    for prior in existing:
        if _dedup_key(prior) == wanted:
            return prior
    existing.append(entry)
    try:
        _write_jsonl_atomic(target, existing)
    except OSError:
        return None
    return entry


def load_entries(
    *,
    path: Path | None = None,
    include_potfile: bool = True,
    potfile: Path | None = None,
) -> list[LootEntry]:
    """Load recovered credentials, newest first, optionally merged with potfile."""
    target = loot_file(path)
    jsonl_entries = list(reversed(_read_jsonl(target)))
    out: list[LootEntry] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in jsonl_entries:
        key = _dedup_key(entry)
        if key not in seen:
            seen.add(key)
            out.append(entry)

    if include_potfile:
        pot = Path(potfile) if potfile is not None else _default_potfile()
        if pot is not None and pot.is_file():
            try:
                lines = pot.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            for line in reversed(lines):
                parsed = _parse_potfile_line(line)
                if parsed is None:
                    continue
                key = _dedup_key(parsed)
                if key not in seen:
                    seen.add(key)
                    out.append(parsed)
    return out


def lookup(
    bssid: str = "",
    ssid: str = "",
    *,
    path: Path | None = None,
    include_potfile: bool = True,
) -> LootEntry | None:
    """Find the newest stored credential matching ``bssid`` or ``ssid``."""
    norm_bssid = _norm_bssid(bssid)
    norm_ssid = (ssid or "").strip().casefold()
    if not norm_bssid and not norm_ssid:
        return None
    entries = load_entries(path=path, include_potfile=include_potfile)
    if norm_bssid:
        for entry in entries:
            if _norm_bssid(entry.bssid) == norm_bssid:
                return entry
    if norm_ssid:
        for entry in entries:
            if entry.ssid.strip().casefold() == norm_ssid:
                return entry
    return None
