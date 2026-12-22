"""nRF24 2.4 GHz spectrum widget for Главная (right panel + compact strip + expanded view)."""
from __future__ import annotations

from opentui import Box, Column, Row, Text, click_handler

from ....spectrum import channel_label
from ... import controls, motion, state
from ...actions import Action, group_actions, key_of
from ...controller import (back_from_spectrum, deauth_busiest_channel,
                           open_spectrum, refresh_spectrum)
from ...theme import (ACCENT, OUTLINE, TEXT_PRIMARY, TEXT_SECONDARY, WARNING,
                      signal_bar)
from ...widgets import (action_bar, action_bar_height, col, list_viewport,
                        text_line, truncate, workspace_section)
from .widgets import HomeWidget, register_widget

#: Block glyphs for the 13-channel summary, weakest to strongest.
_LEVEL_BARS = " ▁▂▃▄▅▆▇█"
SIDE_PANEL_WIDTH = 30


def is_present() -> bool:
    """True only when nRF24 responded AND spectrum data exists."""
    return bool(state.nrf24_present.peek() and state.spectrum_levels.peek())


def render_compact(width: int) -> Box:
    """One-line nRF24 summary used on narrow terminals when nRF24 is present."""
    levels = state.spectrum_levels.peek()
    busiest = state.spectrum_busiest.peek()
    bars = "".join(_LEVEL_BARS[min(8, max(0, int(level) * 9 // 100))] for level in levels)
    label = f"nRF24  {bars}  ch{busiest or '?'} · N скан · D deauth"
    return Box(text_line(label, max(8, width - 4), color=TEXT_SECONDARY),
               padding_x=2, height=1, flex_shrink=0,
               on_mouse_down=click_handler(open_spectrum))


def render_side_panel(height: int, *, panel_width: int = SIDE_PANEL_WIDTH) -> Box:
    """Compact rounded nRF24 panel docked on the right side of Главная."""
    levels = state.spectrum_levels.peek()
    busiest = state.spectrum_busiest.peek()
    scanning = state.spectrum_scanning.peek()
    deauthing = state.spectrum_deauthing.peek()
    inner = max(8, panel_width - 4)
    room = max(1, height - 2)
    bar_w = max(4, min(12, inner - 11))

    rows: list = []
    if deauthing:
        rows.append(text_line(f"Deauth ch{busiest or '?'}…", inner, color=WARNING, bold=True))
    elif scanning:
        rows.append(text_line("Сканирую 2.4 ГГц…", inner, color=ACCENT))

    slots = max(1, room - len(rows) - 1)
    for index, level in enumerate(levels[:slots]):
        ch = index + 1
        peak = ch == busiest
        bar, color = signal_bar(level, width=bar_w)
        rows.append(Row(
            col(f"{ch:02d} ", 3, fg=WARNING if peak else TEXT_SECONDARY, bold=peak),
            Text(bar, fg=WARNING if peak else color, flex_shrink=0, wrap_mode="none"),
            col(f" {level:3d}%", 5, fg=TEXT_PRIMARY if peak else TEXT_SECONDARY),
            height=1, flex_shrink=0,
        ))

    if len(rows) < room:
        footer = f"ch{busiest or '?'} · N скан · D deauth"
        rows.append(text_line(footer, inner, color=TEXT_SECONDARY))

    return Box(
        Column(*rows[:room]),
        width=panel_width, height=height,
        border=True, border_style="rounded", border_color=OUTLINE,
        title=" nRF24 2.4 ГГц ", padding_x=1,
        flex_shrink=0, overflow="hidden",
        on_mouse_down=click_handler(open_spectrum),
    )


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
    ])


def handle_key(event) -> None:
    if state.phase.peek() != "spectrum":
        return
    event.stop_propagation()
    key = key_of(event)
    if key in controls.ESCAPE:
        back_from_spectrum()
        return
    if controls.handle_action_key(event, "spectrum", spectrum_actions(),
                                  regions=("list",), default="list", horizontal=True):
        return
    if key == "r":
        refresh_spectrum()
    elif key == "d":
        deauth_busiest_channel()


def render_expanded(width: int, height: int) -> tuple[str, str, list, str]:
    """Expanded 13-channel nRF24 view rendered inside Главная."""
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

    bar_h = action_bar_height(actions, width)
    if levels:
        room = max(3, height - 10 - bar_h)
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
        channels_box = list_viewport("Каналы", *rows, height=min(room, len(rows)) + 2,
                                     focused=True, border_style="rounded", scroll=scroll)
    else:
        message = status or ("Сканирование nRF24..." if scanning
                             else "Нужен nRF24 на плате. Нажмите Enter для сканирования.")
        channels_box = workspace_section("Каналы", Column(
            Text(truncate(message, inner), fg=TEXT_SECONDARY, height=1,
                 flex_shrink=0, wrap_mode="none")), height=3, flex_shrink=0)

    body = [
        channels_box,
        workspace_section("", Column(
            Text(truncate(status or "Enter — сканировать, D — deauth канала", inner),
                 fg=TEXT_SECONDARY, height=1, flex_shrink=0, wrap_mode="none")),
            height=1, flex_shrink=0),
        Box(flex_grow=1),
        action_bar("spectrum", actions, width=width, regions=("list",), default="list"),
    ]
    hint = "Enter действие · R сканировать · D deauth · Esc назад"
    return "Главная · спектр 2.4 ГГц", context, body, hint


SPECTRUM_WIDGET = HomeWidget(
    id="nrf24_spectrum",
    title="Спектр nRF24",
    is_visible=is_present,
    render_compact=render_compact,
    open_expanded=open_spectrum,
)
register_widget(SPECTRUM_WIDGET)
