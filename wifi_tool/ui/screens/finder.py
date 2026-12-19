"""Sound finder: follow one Wi-Fi device the board hears.

The board is the radio (firmware ``wt_finder.cpp``): it parks on the network's
channel and streams the RSSI of the chosen MAC. This screen is the meter and
the list -- proximity as a bar, a sparkline of recent samples, and a beeper
whose rate follows the signal, like a metal detector.
"""
from __future__ import annotations

from opentui import Box, Column, Row, Text, click_handler, component
from opentui.hooks import use_keyboard, use_terminal_dimensions

from ...finder import proximity
from .. import controls, motion, state
from ..actions import CHOOSE, Action, group_actions, key_of
from ..controller import (back_from_finder, start_finder_track, stop_finder_track,
                          toggle_finder_sound)
from ..theme import (ACCENT, ERROR, MAX_WORKSPACE_WIDTH, SUCCESS, TEXT_PRIMARY,
                     TEXT_SECONDARY, WARNING, signal_bar)
from ..widgets import (action_list, col, list_viewport, truncate, workspace,
                       workspace_footer, workspace_header, workspace_section)

#: Block glyphs for the sample history, weakest to strongest.
_SPARK = " ▁▂▃▄▅▆▇█"


def _sparkline(samples: list[int], width: int) -> str:
    if not samples or width <= 0:
        return ""
    out = ""
    for rssi in samples[-width:]:
        level = max(0, min(7, round((max(-95, min(-35, rssi)) + 95) * 7 / 60)))
        out += _SPARK[level]
    return out


def _selected_device():
    devices = state.finder_devices.peek()
    index = state.finder_selected.peek()
    return devices[index] if 0 <= index < len(devices) else None


def _rssi_color(rssi: int) -> str:
    if rssi >= -60:
        return SUCCESS
    if rssi >= -75:
        return WARNING
    return ERROR


def finder_actions() -> list[Action]:
    running = state.finder_running.peek()
    device = _selected_device()
    return group_actions([
        Action("Остановить поиск" if running else "Начать поиск",
               stop_finder_track if running else start_finder_track,
               primary=True, enabled=running or device is not None, category="Основное"),
        Action("Звук: выкл" if state.finder_sound.peek() else "Звук: вкл",
               toggle_finder_sound, category="Настройки"),
        Action("Назад", back_from_finder, category="Переходы"),
    ])


def _on_key(event) -> None:
    if state.phase.peek() != "finder":
        return
    event.stop_propagation()
    key = key_of(event)
    if key in controls.ESCAPE:
        back_from_finder()
        return
    if controls.handle_action_key(event, "finder", finder_actions(), regions=("list",), default="list"):
        return
    if key in ("up", "down") and not state.finder_running.peek():
        devices = state.finder_devices.peek()
        if devices:
            step = -1 if key == "up" else 1
            state.finder_selected.set(max(0, min(len(devices) - 1, state.finder_selected.peek() + step)))
        return
    if key == "s":
        toggle_finder_sound()
        return
    if key in CHOOSE:
        if state.finder_running.peek():
            stop_finder_track()
        else:
            start_finder_track()


@component
def FinderScreen() -> Box:
    terminal_width, height = use_terminal_dimensions()
    width = min(terminal_width, MAX_WORKSPACE_WIDTH)
    use_keyboard(_on_key)

    devices = state.finder_devices()
    cursor = max(0, min(state.finder_selected(), len(devices) - 1))
    running = state.finder_running()
    scanning = state.finder_scanning()
    status = state.finder_status()
    channel = state.finder_channel()
    rssi = state.finder_rssi()
    peak = state.finder_peak()
    samples = state.finder_samples()
    sound = state.finder_sound()
    actions = finder_actions()
    inner = max(8, width - 4)

    context = f"канал {channel or '?'} · " + (
        "слежение" if running else "поиск устройств…" if scanning else status or "готово")

    if running:
        prox = proximity(rssi) if rssi is not None else 0
        bar, color = signal_bar(prox, width=min(30, max(8, inner - 12)))
        meter = [
            Text(f"{rssi if rssi is not None else '--'} dBm" + (f"   пик {peak}" if peak is not None else ""),
                 fg=color if rssi is not None else TEXT_SECONDARY, bold=True, height=1,
                 flex_shrink=0, wrap_mode="none"),
            Text(f"{bar} {prox:3d}%", fg=color, height=1, flex_shrink=0, wrap_mode="none"),
            Text(truncate(_sparkline(samples, inner) or "…", inner), fg=ACCENT, height=1,
                 flex_shrink=0, wrap_mode="none"),
        ]
        body = workspace_section("Сигнал", Column(*meter), height=len(meter) + 1, flex_shrink=0)
    else:
        token = (width, len(devices))
        action_room = len(actions)
        room = max(1, height - 11 - action_room)
        first, indices = motion.window("finder", len(devices), room, cursor, token=token)
        scroll = (len(devices), room, first) if devices else None
        rows = []
        if not devices:
            rows = [Text(truncate(status or ("Сканирую…" if scanning else "Устройств не слышно"), inner),
                         fg=TEXT_SECONDARY, height=1, flex_shrink=0, wrap_mode="none")]
        for index in indices:
            device = devices[index]
            selected = index == cursor
            color = _rssi_color(device.rssi)
            def choose(*_, at=index):
                state.finder_selected.set(at)
                start_finder_track()
            rows.append(motion.paint(Row(
                col("›" if selected else "", 2, fg=ACCENT),
                col(device.mac, 18, fg=ACCENT if selected else TEXT_PRIMARY, bold=selected),
                col(f"{device.rssi} dBm", 9, fg=color),
                col(f"{device.frames}", 6),
                height=1, flex_shrink=0, on_mouse_down=click_handler(choose),
            ), "finder", cursor, index, token=token, focused=True))
        body = list_viewport("Устройства", *rows, height=min(room, max(1, len(rows))) + 2,
                             focused=True, scroll=scroll)

    return workspace(
        workspace_header("Поиск устройства", context, width=width),
        body,
        workspace_section("", Column(Text(truncate(status or "Выбери устройство и нажми Enter", inner),
                                          fg=TEXT_SECONDARY, height=1, flex_shrink=0, wrap_mode="none")),
                          height=2, flex_shrink=0),
        Box(height=1, flex_shrink=0),
        action_list("finder", actions, width=width, regions=("list",), default="list"),
        Box(flex_grow=1),
        workspace_footer(width=width,
                         hint="↑↓ устройство · Enter старт · S звук · Esc назад"),
        width=terminal_width, height=height,
    )
