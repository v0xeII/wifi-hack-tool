"""Opt-in stdlib-only client for wpa-sec (https://wpa-sec.stanev.org).

Never transmits anything automatically and never embeds an API key: callers
must pass ``api_key`` explicitly or set the ``WPASEC_KEY`` environment variable.
"""
from __future__ import annotations

import os
import urllib.error
import urllib.request
from pathlib import Path
from uuid import uuid4

from . import loot
from .loot import LootEntry
from .models import CrackResult, Network

DEFAULT_BASE_URL = "https://wpa-sec.stanev.org"
ENV_API_KEY = "WPASEC_KEY"
USER_AGENT = "wifi_tool/0.1"


def resolve_api_key(api_key: str | None = None) -> str:
    """Return explicit ``api_key`` or ``WPASEC_KEY`` from environment."""
    return (api_key or os.environ.get(ENV_API_KEY) or "").strip()


def _format_bssid(value: str) -> str:
    compact = (value or "").replace(":", "").replace("-", "").strip().lower()
    if len(compact) == 12 and all(ch in "0123456789abcdef" for ch in compact):
        return ":".join(compact[i : i + 2] for i in range(0, 12, 2))
    return (value or "").strip()


def _build_multipart(field_name: str, filename: str, payload: bytes) -> tuple[bytes, str]:
    boundary = f"----WifiToolBoundary{uuid4().hex}"
    safe_name = filename.replace('"', "_")
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("utf-8")
    return head + payload + tail, f"multipart/form-data; boundary={boundary}"


def upload_capture(
    path: Path,
    api_key: str,
    *,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = 60.0,
) -> tuple[bool, str]:
    """Upload a capture file to wpa-sec via ``POST /?submit``."""
    key = resolve_api_key(api_key)
    if not key:
        return False, f"Не задан API-ключ wpa-sec (передайте ключ или {ENV_API_KEY})."
    target = Path(path)
    if not target.is_file():
        return False, f"Файл захвата не найден: {target}"
    try:
        raw = target.read_bytes()
    except OSError as exc:
        return False, f"Не удалось прочитать {target.name}: {exc}"

    body, content_type = _build_multipart("file", target.name, raw)
    url = base_url.rstrip("/") + "/?submit"
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Cookie": f"key={key}",
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            text = resp.read().decode("utf-8", "replace").strip()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace").strip()
        except Exception:  # noqa: BLE001
            pass
        return False, f"HTTP {exc.code}: {detail or exc.reason}"
    except (urllib.error.URLError, OSError) as exc:
        return False, f"Сетевая ошибка wpa-sec: {exc}"

    low = text.lower()
    if status >= 400 or "not a valid key" in low or "invalid key" in low:
        return False, text or f"HTTP {status}"
    return True, text or f"Загружено ({target.name}, {len(raw)} байт)"


def parse_potfile_lines(text: str) -> list[LootEntry]:
    """Parse wpa-sec potfile lines (``bssid:client:ssid:password``)."""
    entries: list[LootEntry] = []
    seen: set[tuple[str, str, str]] = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":", 3)
        if len(parts) < 4:
            continue
        bssid_raw, _client, ssid, password = parts
        if not password:
            continue
        bssid = _format_bssid(bssid_raw)
        key = (bssid.replace(":", "").lower(), ssid, password)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            LootEntry(
                ssid=ssid,
                bssid=bssid,
                password=password,
                method="wpa-sec",
                capture_path="",
                timestamp="",
                verified=True,
                source="wpa-sec",
            )
        )
    return entries


def sync_potfile(
    api_key: str,
    *,
    base_url: str = DEFAULT_BASE_URL,
    loot_path: Path | None = None,
    timeout: float = 60.0,
) -> list[LootEntry]:
    """Download cracked keys via ``GET /?api&dl=1`` and record new ones in loot."""
    key = resolve_api_key(api_key)
    if not key:
        raise ValueError(f"Не задан API-ключ wpa-sec (передайте ключ или {ENV_API_KEY}).")

    url = base_url.rstrip("/") + "/?api&dl=1"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Cookie": f"key={key}",
            "User-Agent": USER_AGENT,
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", "replace")

    parsed = parse_potfile_lines(text)
    existing = loot.load_entries(path=loot_path, include_potfile=False)
    existing_keys = {
        (e.bssid.replace(":", "").lower(), e.ssid, e.password) for e in existing
    }

    added: list[LootEntry] = []
    for entry in parsed:
        dedup = (entry.bssid.replace(":", "").lower(), entry.ssid, entry.password)
        if dedup in existing_keys:
            continue
        result = CrackResult(
            network=Network(ssid=entry.ssid, bssid=entry.bssid),
            password=entry.password,
            success=True,
            method="wpa-sec",
            verified=True,
        )
        stored = loot.record_result(result, path=loot_path)
        if stored is not None:
            existing_keys.add(dedup)
            added.append(entry)
    return added
