"""Stick setup helpers: COM port selection, firmware status, and probing.

The board is detected by USB id automatically. When a stick enumerates with an
unlisted id or multiple serial ports exist, the user chooses a port inside
``Настройки → Стик``. The choice is persisted in :mod:`wifi_tool.settings`.
"""
from __future__ import annotations

from .. import bruce, settings
from . import controller, state


def status_text() -> str:
    """One line: what the background probe currently knows about the stick."""
    value = state.board.peek()
    caps = state.board_caps.peek()
    if isinstance(value, str) and value:
        port = value.split()[0] if value.split() else value
        if caps is not None:
            if caps.is_stock_bruce:
                return f"{port} · обычный Bruce (нужна прошивка WiFi Toolkit)"
            if caps.status == "outdated_toolkit":
                return f"{port} · WiFi Toolkit (устаревшая, без wtscan)"
            if caps.status == "ready":
                dev = caps.device or "M5StickC"
                return f"{port} · WiFi Toolkit API v{caps.api_version} ({dev})"
        return value
    if not bruce.available():
        return "нет pyserial · установите зависимости (uv sync)"
    return "не найден · подключите M5StickC кабелем"


def short_status() -> str:
    """Header-sized version: ``COM5``, ``COM5 (Bruce)`` or ``нет``."""
    value = state.board.peek()
    caps = state.board_caps.peek()
    if isinstance(value, str) and value:
        short = value.split("(")[0].strip() or value
        if caps is not None and caps.is_stock_bruce:
            return f"{short.split()[0]} (Bruce)"
        return short
    return "нет"


def choose_port(port: str) -> None:
    """Persist a COM port (or ``""`` for auto-detection) and re-probe."""
    settings.set_board_port(port)
    state.push_log(f"Стик: выбран порт {port}" if port
                   else "Стик: автоопределение порта по USB")
    controller.probe_board()


def check_connection() -> None:
    """Refresh visible COM ports and re-probe the stick."""
    state.scan_notice.set("Стик: проверяю связь…")
    state.push_log("Стик: проверяю связь…")
    controller.refresh_stick_ports()
    controller.probe_board()


#: Backwards-compatible aliases kept for any direct callers.
_choose = choose_port
_check = check_connection


def open_board_setup() -> None:
    """Open the stick wizard inside Настройки (no floating popup)."""
    controller.open_settings("stick")
