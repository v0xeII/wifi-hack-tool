"""nRF24 2.4 GHz spectrum: per-Wi-Fi-channel energy bars and busiest deauth.

The board's nRF24 sweeps the 80 one-megahertz RF channels and firmware folds
them onto Wi-Fi channels 1..13 as 0..100 activity estimates. The screen shows
those bars, marks the busiest channel and offers a broadcast deauth on it.
"""
from __future__ import annotations

from opentui import Box, Column, Row, Text, component
from opentui.hooks import use_keyboard, use_terminal_dimensions

from ...spectrum import WIFI_CHANNELS, channel_label
from .. import controls, motion, state
from ..actions import Action, group_actions, key_of
from ..controller import (back_from_spectrum, deauth_busiest_channel,
                          refresh_spectrum)
from ..theme import (ACCENT, ERROR, MAX_WORKSPACE_WIDTH, TEXT_PRIMARY,
                     TEXT_SECONDARY, WARNING, signal_bar)
from ..widgets import (action_list, col, list_viewport, truncate, workspace,
                       workspace_footer, workspace_header, workspace_section)


def spectrum_actions() -> list[Action]:
    scanning = state.spectrum_scanning.peek()
    deauthing = state.spectrum_deauthing.peek()
    busiest = state.spectrum_busiest.peek()
    return group_actions([
        Action("Сканирование..." if scanning else "Сканировать",
               refresh_spectrum, primary=True, enabled=not scanning and not deauthing,
               category="Основное"),
        Action(f"Deauth канала {busiest}" if busiest else "Deauth (нет активного канала)",
               deauth_busiest_channel, enabled=bool(busiest) and not scanning and not deauthing,
               danger=True, category="Основное"),
        Action("Назад", back_from_spectrum, category="Переходы"),
    ])


def _on_key(event) -> None:
    if state.phase.peek() != "spectrum":
        return
    event.stop_propagation()
    key = key_of(event)
    if key in controls.ESCAPE:
        back_from_spectrum()
        return
    if controls.handle_action_key(event, "spectrum", spectrum_actions(),
                                  regions=("list",), default="list"):
        return
    if key == "r":
        refresh_spectrum()
    elif key == "d":
        deauth_busiest_channel()


@component
def SpectrumScreen() -> Box:
    terminal_width, height = use_terminal_dimensions()
    width = min(terminal_width, MAX_WORKSPACE_WIDTH)
    use_keyboard(_on_key)

    levels = state.spectrum_levels()
    busiest = state.spectrum_busiest()
    scanning = state.spectrum_scanning()
    deauthing = state.spectrum_deauthing()
    status = state.spectrum_status()
    actions = spectrum_actions()
    inner = max(8, width - 4)
    bar_width = max(8, min(34, inner - 30))

    context = "nRF24 · каналы 1–13 · оценка энергии RPD, не dBm" + (
        " · deauth..." if deauthing else " · сканирование..." if scanning else "")

    if levels:
        room = max(3, height - 12 - len(actions))
        cursor = busiest - 1 if 1 <= busiest <= len(levels) else 0
        token = (width, tuple(levels), busiest)
        _, indices = motion.window("spectrum", len(levels), room, cursor, token=token)
        rows = []
        for index in indices:
            channel = index + 1
            level = levels[index]
            peak = channel == busiest
            bar, color = signal_bar(level, width=bar_width)
            rows.append(Row(
                col("›" if peak else "", 2, fg=ACCENT),
                col(f"канал {channel:>2}", 10, fg=WARNING if peak else TEXT_PRIMARY, bold=peak),
                Text(bar, fg=color if not peak else WARNING, flex_shrink=0, wrap_mode="none"),
                col(f" {level:3d}%", 6, fg=TEXT_PRIMARY if peak else TEXT_SECONDARY),
                col(channel_label(level), 8, fg=TEXT_SECONDARY),
                height=1, flex_shrink=0,
            ))
        scroll = (len(levels), room, 0) if len(levels) > room else None
        body = list_viewport("Каналы", *rows, height=min(room, len(rows)) + 2,
                             focused=True, scroll=scroll)
    else:
        message = status or ("Сканирование nRF24..." if scanning
                             else "Нужен nRF24 на плате. Нажмите Enter для сканирования.")
        body = workspace_section("Каналы", Column(
            Text(truncate(message, inner), fg=TEXT_SECONDARY, height=1,
                 flex_shrink=0, wrap_mode="none")), height=3, flex_shrink=0)

    return workspace(
        workspace_header("Спектр 2.4 ГГц", context, width=width),
        body,
        workspace_section("", Column(
            Text(truncate(status or "Enter — сканировать, D — deauth канала", inner),
                 fg=TEXT_SECONDARY, height=1, flex_shrink=0, wrap_mode="none")),
            height=2, flex_shrink=0),
        Box(height=1, flex_shrink=0),
        action_list("spectrum", actions, width=width, regions=("list",), default="list"),
        Box(flex_grow=1),
        workspace_footer(width=width,
                         hint="Enter — действие · R — сканировать · D — deauth · Esc — назад"),
        width=terminal_width, height=height,
    )
