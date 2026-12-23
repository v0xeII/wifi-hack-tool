"""Export and clipboard helpers for results, loot, and headless agent reports."""
from __future__ import annotations

import copy
import csv
import io
import json
import os
import subprocess
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .loot import LootEntry
from .models import CrackResult

_REDACTED = "[REDACTED]"
_SUPPORTED_FORMATS = frozenset({"md", "markdown", "json", "csv"})


def _normalize_format(fmt: str) -> str:
    clean = (fmt or "md").strip().lower().lstrip(".")
    if clean == "markdown":
        clean = "md"
    if clean not in _SUPPORTED_FORMATS:
        raise ValueError(f"Неподдерживаемый формат экспорта: {fmt!r} (доступны md, json, csv)")
    return clean


def _secret(value: str | None, redact: bool) -> str:
    if not value:
        return ""
    return _REDACTED if redact else value


def _md_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def copy_to_clipboard(text: str) -> tuple[bool, str]:
    """Copy ``text`` to the OS clipboard; returns ``(ok, message)``. Never raises."""
    if text is None:
        return False, "Нечего копировать"
    data = str(text)
    if os.name == "nt":
        ok, msg = _copy_windows_ctypes(data)
        if ok:
            return True, msg
        ok, msg2 = _copy_windows_clip_exe(data)
        if ok:
            return True, msg2
        return False, msg2 or msg
    for cmd in (["pbcopy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        try:
            proc = subprocess.run(
                cmd,
                input=data.encode("utf-8"),
                capture_output=True,
                timeout=5,
            )
            if proc.returncode == 0:
                return True, "Скопировано в буфер обмена"
        except (OSError, subprocess.TimeoutExpired):
            continue
    return False, "Буфер обмена недоступен в этом окружении"


def _copy_windows_ctypes(text: str) -> tuple[bool, str]:
    try:
        import ctypes
        from ctypes import wintypes

        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        user32.EmptyClipboard.argtypes = []
        user32.EmptyClipboard.restype = wintypes.BOOL
        user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        user32.SetClipboardData.restype = wintypes.HANDLE
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = wintypes.BOOL
        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
        kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalLock.restype = wintypes.LPVOID
        kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalUnlock.restype = wintypes.BOOL
        kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalFree.restype = wintypes.HGLOBAL

        encoded = (text + "\x00").encode("utf-16-le")
        if not user32.OpenClipboard(None):
            return False, "Не удалось открыть буфер обмена Windows"
        hglobal = None
        try:
            user32.EmptyClipboard()
            hglobal = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
            if not hglobal:
                return False, "Не удалось выделить память для буфера обмена"
            ptr = kernel32.GlobalLock(hglobal)
            if not ptr:
                kernel32.GlobalFree(hglobal)
                return False, "Не удалось заблокировать память буфера обмена"
            try:
                ctypes.memmove(ptr, encoded, len(encoded))
            finally:
                kernel32.GlobalUnlock(hglobal)
            if not user32.SetClipboardData(CF_UNICODETEXT, hglobal):
                kernel32.GlobalFree(hglobal)
                return False, "Не удалось записать данные в буфер обмена"
            hglobal = None  # ownership transferred to the clipboard
            return True, "Скопировано в буфер обмена"
        finally:
            user32.CloseClipboard()
    except Exception as exc:  # noqa: BLE001
        return False, f"Ошибка буфера обмена: {exc}"


def _copy_windows_clip_exe(text: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["clip.exe"],
            input=text.encode("utf-16-le"),
            capture_output=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, "Скопировано в буфер обмена"
        return False, f"clip.exe вернул код {proc.returncode}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"clip.exe недоступен: {exc}"


def _write_text(out_path: Path, content: str) -> Path:
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def export_result(
    result: CrackResult,
    out_path: Path,
    fmt: str = "md",
    redact: bool = False,
) -> Path:
    """Export one :class:`CrackResult` as Markdown, JSON, or CSV."""
    kind = _normalize_format(fmt)
    net = result.network
    password = _secret(result.password, redact)
    record = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ssid": net.ssid,
        "bssid": net.bssid,
        "channel": net.channel,
        "signal": net.signal,
        "auth": net.auth,
        "protection": net.protection,
        "success": bool(result.success),
        "verified": result.verified,
        "password": password,
        "method": result.method,
        "elapsed_seconds": round(max(0.0, float(result.elapsed)), 3),
        "error": result.error,
        "remedy": result.remedy,
        "summary": result.summary,
    }
    if kind == "json":
        return _write_text(out_path, json.dumps(record, ensure_ascii=False, indent=2) + "\n")
    if kind == "csv":
        buf = io.StringIO()
        fields = list(record.keys())
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        writer.writerow(record)
        return _write_text(out_path, buf.getvalue())

    status = "НАЙДЕН" if result.success else "НЕ НАЙДЕН"
    lines = [
        f"# Отчёт аудита Wi-Fi: {net.label}",
        "",
        f"- **Статус:** {status}",
        f"- **SSID:** {net.ssid or '(hidden)'}",
        f"- **BSSID:** `{net.bssid or '—'}`",
        f"- **Канал / Сигнал:** {net.channel or '—'} / {net.signal}%",
        f"- **Защита:** {net.auth or '—'} / {net.protection or '—'}",
        f"- **Пароль:** `{password or '—'}`",
        f"- **Подтверждён:** {result.verified}",
        f"- **Метод:** {result.method or '—'}",
        f"- **Время:** {record['elapsed_seconds']} с",
    ]
    if result.summary:
        lines.append(f"- **Сводка:** {result.summary}")
    if result.error:
        lines.append(f"- **Ошибка:** {result.error}")
    if result.remedy:
        lines.append(f"- **Рекомендация:** {result.remedy}")
    lines.append("")
    return _write_text(out_path, "\n".join(lines))


def export_loot(
    entries: Sequence[LootEntry],
    out_path: Path,
    fmt: str = "md",
    redact: bool = False,
) -> Path:
    """Export a list of :class:`LootEntry` records as Markdown, JSON, or CSV."""
    kind = _normalize_format(fmt)
    rows: list[dict[str, Any]] = []
    for entry in entries:
        row = asdict(entry)
        row["password"] = _secret(entry.password, redact)
        rows.append(row)

    if kind == "json":
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "count": len(rows),
            "redacted": bool(redact),
            "entries": rows,
        }
        return _write_text(out_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")

    if kind == "csv":
        buf = io.StringIO()
        fields = ["ssid", "bssid", "password", "method", "verified", "source", "timestamp", "capture_path"]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        return _write_text(out_path, buf.getvalue())

    lines = [
        "# Найденные ключи Wi-Fi (Loot)",
        "",
        f"Всего записей: **{len(rows)}**" + (" *(пароли скрыты)*" if redact else ""),
        "",
        "| SSID | BSSID | Пароль | Метод | Источник | Время |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(
                (
                    _md_cell(row["ssid"] or "(hidden)"),
                    f"`{_md_cell(row['bssid'] or '—')}`",
                    f"`{_md_cell(row['password'] or '—')}`",
                    _md_cell(row["method"] or "—"),
                    _md_cell(row["source"] or "—"),
                    _md_cell(row["timestamp"] or "—"),
                )
            )
            + " |"
        )
    lines.append("")
    return _write_text(out_path, "\n".join(lines))


def export_agent_report(
    payload: dict[str, Any],
    out_path: Path,
    fmt: str = "md",
    redact: bool = False,
) -> Path:
    """Export a headless ``wifi_tool.agent`` payload as Markdown, JSON, or CSV."""
    kind = _normalize_format(fmt)
    data = copy.deepcopy(payload)
    networks = data.get("networks") or []
    if redact:
        for entry in networks:
            if isinstance(entry, dict) and entry.get("password"):
                entry["password"] = _REDACTED

    if kind == "json":
        return _write_text(out_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")

    if kind == "csv":
        buf = io.StringIO()
        fields = [
            "ssid", "bssid", "channel", "signal", "auth", "protection",
            "status", "password", "verified", "method", "source",
            "capture_file", "elapsed_seconds", "error", "note",
        ]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for entry in networks:
            if isinstance(entry, dict):
                writer.writerow(entry)
        return _write_text(out_path, buf.getvalue())

    summary = data.get("summary") or {}
    readiness = data.get("readiness") or {}
    lines = [
        "# Отчёт автоматического аудита Wi-Fi",
        "",
        f"- **Дата:** {data.get('generated_at') or '—'}",
        f"- **Статус:** {'OK' if data.get('ok') else 'ОШИБКА'}",
        f"- **Сетей просканировано:** {summary.get('networks_scanned', 0)}",
        f"- **Целей проверено:** {summary.get('targets', 0)}",
        f"- **Найдено паролей:** {summary.get('found_passwords', summary.get('found', 0))}",
    ]
    if readiness:
        lines.append(
            f"- **Окружение:** адаптер `{readiness.get('adapter') or 'нет'}`, "
            f"hashcat `{'да' if readiness.get('hashcat') else 'нет'}`, "
            f"админ `{'да' if readiness.get('admin') else 'нет'}`"
        )
    if data.get("error"):
        lines.append(f"- **Ошибка:** {data['error']}")
    lines.extend(
        [
            "",
            "| SSID | BSSID | Кан. | Сигнал | Защита | Статус | Пароль | Метод |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for entry in networks:
        if not isinstance(entry, dict):
            continue
        lines.append(
            "| "
            + " | ".join(
                (
                    _md_cell(entry.get("ssid") or "(hidden)"),
                    f"`{_md_cell(entry.get('bssid') or '—')}`",
                    _md_cell(entry.get("channel") or "—"),
                    f"{entry.get('signal', 0)}%",
                    _md_cell(entry.get("auth") or "—"),
                    _md_cell(entry.get("status") or "—"),
                    f"`{_md_cell(entry.get('password') or '—')}`",
                    _md_cell(entry.get("method") or "—"),
                )
            )
            + " |"
        )
    lines.append("")
    return _write_text(out_path, "\n".join(lines))
