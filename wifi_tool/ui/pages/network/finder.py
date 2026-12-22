"""Sound finder view inside Сеть: track a device on the network's channel by RSSI."""
from __future__ import annotations

import time

from opentui import Box, Column, Row, Text, click_handler

from ....finder import proximity
from ... import controls, motion, state
from ...actions import CHOOSE, Action, group_actions, is_ctrl, key_of
from ...controller import (FINDER_SCAN_SECONDS, back_from_finder, refresh_finder,
                           start_finder_track, stop_finder_track,
                           toggle_finder_sound)
from ...theme import (ACCENT, ERROR, SUCCESS, TEXT_PRIMARY, TEXT_SECONDARY,
                      WARNING, progress_bar, signal_bar)
from ...widgets import (action_bar, action_bar_height, col, list_viewport,
                        spinner_frame, text_line, truncate, workspace_section)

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
    scanning = state.finder_scanning.peek()
    device = _selected_device()
    return group_actions([
        Action("Стоп" if running else "Начать пеленг",
               stop_finder_track if running else start_finder_track,
               primary=True, enabled=running or device is not None, category="Основное"),
        Action("Обновить", refresh_finder,
               enabled=not running and not scanning and state.finder_channel.peek() > 0,
               category="Основное"),
        Action("Звук: выкл" if state.finder_sound.peek() else "Звук: вкл",
               toggle_finder_sound, category="Настройки"),
    ])


def handle_key(event) -> None:
    if state.phase.peek() != "finder" or is_ctrl(event):
        return
    event.stop_propagation()
    key = key_of(event)
    if key in controls.ESCAPE:
        back_from_finder()
        return
    if controls.handle_action_key(event, "finder", finder_actions(),
                                    regions=("list",), default="list", horizontal=True):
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
    if key == "r" and not state.finder_running.peek():
        refresh_finder()
        return
    if key in CHOOSE:
        if state.finder_running.peek():
            stop_finder_track()
        else:
            start_finder_track()


def render(width: int, height: int) -> tuple[str, list, str]:
    devices = state.finder_devices()
    cursor = max(0, min(state.finder_selected(), len(devices) - 1)) if devices else 0
    running = state.finder_running()
    scanning = state.finder_scanning()
    status = state.finder_status()
    channel = state.finder_channel()
    rssi = state.finder_rssi()
    peak = state.finder_peak()
    samples = state.finder_samples()
    state.finder_sound()
    actions = finder_actions()
    inner = max(8, width - 4)

    context = f"канал {channel or '?'} · " + (
        "слежение" if running else "поиск устройств…" if scanning else status or "готово")

    bar_h = action_bar_height(actions, width)
    scan_bar = None
    scan_bar_h = 0
    if scanning and not running:
        started = state.finder_scan_started.peek()
        elapsed = max(0.0, time.monotonic() - started) if started > 0 else 0.0
        pct = min(99.0, elapsed / float(FINDER_SCAN_SECONDS) * 100.0)
        spin = spinner_frame(state.tick.peek())
        if width >= 52:
            bar_w = min(38, max(12, inner - 28))
            label = f"{spin} Канал {channel}  {progress_bar(pct, width=bar_w)}"
        else:
            label = f"{spin} Канал {channel}  {int(pct)}%"
        scan_bar = Box(text_line(label, inner, color=ACCENT, bold=True),
                       padding_x=2, height=1, flex_shrink=0)
        scan_bar_h = 1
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
        main_box = workspace_section("Сигнал", Column(*meter), height=len(meter) + 1, flex_shrink=0)
    else:
        token = (width, len(devices))
        room = max(1, height - 9 - bar_h - scan_bar_h)
        first, indices = motion.window("finder", len(devices), room, cursor, token=token)
        scroll = (len(devices), room, first) if devices else None
        rows = []
        if not devices:
            rows = [Text(truncate(status or ("Сканирую…" if scanning else "Устройств не слышно"), max(8, inner - 2)),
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
        main_box = list_viewport("Устройства", *rows, height=min(room, max(1, len(rows))) + 2,
                                 focused=True, border_style="rounded", scroll=scroll)

    body = []
    if scan_bar is not None:
        body.append(scan_bar)
    body.extend([
        main_box,
        workspace_section("", Column(Text(truncate(status or "Выбери устройство и нажми Enter", inner),
                                          fg=TEXT_SECONDARY, height=1, flex_shrink=0, wrap_mode="none")),
                          height=1, flex_shrink=0),
        Box(flex_grow=1),
        action_bar("finder", actions, width=width,
                   regions=("list",), default="list"),
    ])
    hint = "↑↓ устройство · Enter старт · R обновить · S звук · Esc назад"
    return context, body, hint
