"""Read-only environment diagnostics for CLI (``--doctor``) and support triage."""
from __future__ import annotations

import platform
import sys
from pathlib import Path
from typing import Any

from . import (
    __version__,
    app_dir,
    capturer,
    converter,
    cracker,
    first_run,
    installer,
    loot,
    options,
    pipeline,
    wep,
)
from .assets import is_admin


def _list_com_ports() -> list[dict[str, str]]:
    try:
        from serial.tools import list_ports  # noqa: PLC0415

        ports = []
        for port in list_ports.comports():
            ports.append(
                {
                    "device": str(getattr(port, "device", "") or ""),
                    "description": str(getattr(port, "description", "") or ""),
                    "hwid": str(getattr(port, "hwid", "") or ""),
                }
            )
        return ports
    except Exception:  # noqa: BLE001
        return []


def _count_captures(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    suffixes = frozenset({".pcap", ".pcapng", ".cap", ".22000", ".hc22000"})
    try:
        return sum(
            1 for p in directory.iterdir()
            if p.is_file() and p.suffix.lower() in suffixes
        )
    except OSError:
        return 0


def collect_diagnostics() -> dict[str, Any]:
    """Collect a safe, read-only diagnostics snapshot. Never raises on missing hardware."""
    warnings: list[str] = []
    errors: list[str] = []

    admin = False
    try:
        admin = bool(is_admin())
    except Exception:  # noqa: BLE001
        pass
    if not admin:
        warnings.append("Запущено без прав администратора (живой захват недоступен).")

    npcap: dict[str, Any] = {"installed": False, "dot11": False}
    try:
        raw_npcap = installer.npcap_state()
        npcap = {
            k: (str(v) if isinstance(v, Path) else v)
            for k, v in raw_npcap.items()
        }
    except Exception:  # noqa: BLE001
        pass
    if not npcap.get("installed"):
        warnings.append("Npcap не установлен.")
    elif not npcap.get("dot11"):
        warnings.append("Npcap установлен без поддержки raw 802.11 (monitor mode).")

    hashcat_path = cracker.find_hashcat()
    if hashcat_path is None:
        errors.append("hashcat не найден.")

    wpawolf_path = converter.find_wpawolf()
    aircrack_path = wep.find_aircrack()

    wl_main = options.find_wordlist(options.ASSETS_DIR)
    wl_rockyou = options.find_rockyou(options.ASSETS_DIR)
    wl_quick = options.find_quick_wordlist(options.ASSETS_DIR)
    wl_extra = options.find_extra_wordlist(options.ASSETS_DIR)
    rules_path = pipeline._find_rules(hashcat_path)
    if wl_main is None:
        warnings.append("Основной словарь не найден в assets/.")

    backends: list[dict[str, Any]] = []
    try:
        for backend in capturer.discover_backends():
            backends.append(
                {
                    "key": backend.key,
                    "title": backend.title,
                    "available": bool(backend.available),
                    "exe": str(backend.exe) if backend.exe else None,
                }
            )
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Ошибка проверки инструментов захвата: {exc}")

    if not any(b["available"] for b in backends):
        warnings.append("Не найден инструмент захвата (cap80211 / tshark).")

    com_ports = _list_com_ports()
    captures_dir = options.ensure_captures_dir()
    captures_count = _count_captures(captures_dir)

    loot_entries: list[loot.LootEntry] = []
    try:
        loot_entries = loot.load_entries(include_potfile=True)
    except Exception:  # noqa: BLE001
        pass

    return {
        "tool": "wifi_tool.doctor",
        "version": __version__,
        "ok": len(errors) == 0,
        "python": {
            "version": platform.python_version(),
            "executable": sys.executable,
            "platform": platform.platform(),
        },
        "paths": {
            "app_dir": str(app_dir()),
            "state_dir": str(first_run.state_dir()),
            "captures_dir": str(captures_dir),
            "loot_file": str(loot.loot_file()),
        },
        "admin": admin,
        "npcap": npcap,
        "tools": {
            "hashcat": str(hashcat_path) if hashcat_path else None,
            "wpawolf": str(wpawolf_path) if wpawolf_path else None,
            "aircrack": str(aircrack_path) if aircrack_path else None,
            "rules": str(rules_path) if rules_path else None,
        },
        "wordlists": {
            "main": str(wl_main) if wl_main else None,
            "rockyou": str(wl_rockyou) if wl_rockyou else None,
            "quick": str(wl_quick) if wl_quick else None,
            "extra": str(wl_extra) if wl_extra else None,
        },
        "capture_backends": backends,
        "com_ports": com_ports,
        "counts": {
            "captures": captures_count,
            "loot": len(loot_entries),
            "com_ports": len(com_ports),
        },
        "warnings": warnings,
        "errors": errors,
    }


def format_diagnostics(data: dict[str, Any]) -> str:
    """Render diagnostics dict as a concise, human-readable report."""
    py = data.get("python") or {}
    tools = data.get("tools") or {}
    wls = data.get("wordlists") or {}
    npcap = data.get("npcap") or {}
    counts = data.get("counts") or {}
    paths = data.get("paths") or {}

    lines = [
        f"Wi-Fi Tool Doctor (v{data.get('version', '?')})",
        f"Python: {py.get('version', '?')} ({py.get('platform', '?')})",
        f"Администратор: {'да' if data.get('admin') else 'нет'}",
        (
            f"Npcap: {'установлен' if npcap.get('installed') else 'нет'} | "
            f"raw 802.11: {'вкл' if npcap.get('dot11') else 'выкл'}"
        ),
        f"hashcat: {tools.get('hashcat') or 'нет'}",
        f"wpawolf: {tools.get('wpawolf') or 'нет'}",
        f"aircrack-ng: {tools.get('aircrack') or 'нет'}",
        f"Правила: {tools.get('rules') or 'нет'}",
        (
            f"Словари: main={wls.get('main') or 'нет'} | "
            f"rockyou={'да' if wls.get('rockyou') else 'нет'} | "
            f"quick={'да' if wls.get('quick') else 'нет'} | "
            f"extra={'да' if wls.get('extra') else 'нет'}"
        ),
    ]

    backends = data.get("capture_backends") or []
    avail = [b.get("key", "?") for b in backends if b.get("available")]
    lines.append(f"Инструменты захвата: {', '.join(avail) if avail else 'нет'}")

    ports = data.get("com_ports") or []
    port_names = [p.get("device", "") for p in ports if p.get("device")]
    lines.append(f"COM-порты ({len(port_names)}): {', '.join(port_names) if port_names else 'нет'}")

    lines.append(
        f"Файлы: захватов={counts.get('captures', 0)} ({paths.get('captures_dir', '')}) | "
        f"найденных ключей={counts.get('loot', 0)}"
    )

    for err in data.get("errors") or []:
        lines.append(f"  [ERR] {err}")
    for warn in data.get("warnings") or []:
        lines.append(f"  [WARN] {warn}")
    lines.append("Статус: " + ("OK" if data.get("ok") else "ЕСТЬ ОШИБКИ"))
    return "\n".join(lines)
