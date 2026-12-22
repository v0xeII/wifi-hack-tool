"""Live execution view inside Сеть: capture, board wait, cracking progress and log."""
from __future__ import annotations

import time

from opentui import Box, Column, Text

from ... import controls, state
from ...actions import Action, is_ctrl, key_of
from ...controller import CAPTURE_SECONDS, PHASE_LABELS, quit_app
from ...theme import (ACCENT, SUCCESS, TEXT_PRIMARY, TEXT_SECONDARY, WARNING,
                      fmt_duration, progress_bar, progress_color)
from ...widgets import (action_bar, action_bar_height, spinner_frame, truncate,
                        workspace_log, workspace_section)

_MARKS = {
    "done": ("[OK]", SUCCESS),
    "current": (">>", ACCENT),
    "pending": ("[..]", TEXT_SECONDARY),
    "skipped": ("[--]", TEXT_SECONDARY),
}


def _size(count: int) -> str:
    if count >= 1 << 20:
        return f"{count / (1 << 20):.1f} МБ"
    if count >= 1 << 10:
        return f"{count / (1 << 10):.0f} КБ"
    return f"{count} Б"


def _stage_rows(inner: int, stages: list, tick: int = 0) -> list:
    rows: list = []
    for key, status in stages:
        mark, mark_color = _MARKS.get(status, _MARKS["pending"])
        caption = PHASE_LABELS.get(key, key)
        if status == "current":
            caption = f"{spinner_frame(tick)} {caption}"
            mark = ">>"
        rows.append(Text(
            truncate(f"{mark}  {caption}", inner), fg=mark_color,
            bold=status == "current", height=1, flex_shrink=0, wrap_mode="none"))
    return rows


def _device_rows(inner: int) -> list:
    devices = state.capture_clients.peek()
    if devices is None:
        return []
    eapol = state.capture_eapol.peek()
    rows = [Text(truncate(f"Устройств видно: {devices} · EAPOL: {eapol}", inner),
                 fg=TEXT_PRIMARY if devices else WARNING, height=1,
                 flex_shrink=0, wrap_mode="none")]
    if not devices and not eapol:
        rows.append(Text(truncate("Похоже, к сети ничего не подключено", inner),
                         fg=WARNING, height=1, flex_shrink=0, wrap_mode="none"))
    return rows


def _capture_rows(inner: int, seconds_left: int, size: int, cancelling: bool,
                  tick: int = 0) -> list:
    total = state.capture_total.peek()
    if total is None:
        total = CAPTURE_SECONDS
    percent = max(0.0, min(100.0, (total - seconds_left) / total * 100.0)) if total else 0.0
    rows = [
        Text(f"{spinner_frame(tick)}  Захват", fg=ACCENT, bold=True, height=1,
             flex_shrink=0, wrap_mode="none"),
        Text(progress_bar(percent, max(8, min(26, inner - 8))),
             fg=progress_color(percent), height=1, flex_shrink=0, wrap_mode="none"),
        Text(truncate(f"Осталось {seconds_left} с · {_size(size)}", inner),
             fg=TEXT_PRIMARY, height=1, flex_shrink=0, wrap_mode="none"),
    ]
    rows.extend(_device_rows(inner))
    if cancelling:
        rows.append(Text("Остановка…", fg=WARNING, height=1, flex_shrink=0, wrap_mode="none"))
    return rows


def _stop() -> None:
    from ...commands import confirm_stop

    confirm_stop()


def run_actions() -> list[Action]:
    label = "Остановить ожидание" if state.run_source.peek() == "board" else "Остановить"
    return [Action(label, _stop, primary=True, danger=True,
                   enabled=not state.cancelled.peek(), category="Основное")]


def crack_actions(running: bool = True) -> list[Action]:
    label = "Остановить ожидание" if state.run_source.peek() == "board" else "Остановить"
    return [
        Action(label, _stop, primary=True, enabled=running, danger=True, category="Основное"),
        Action("Выход", quit_app, danger=True, category="Приложение"),
    ]


def _run_rows(width: int) -> list:
    inner = max(8, width - 4)
    source = state.run_source.peek()
    capture_left = state.capture_left.peek()
    stages = state.run_stages.peek()
    tick = state.tick.peek()
    activity = state.current_activity.peek()
    rows: list = []
    if source == "board":
        deadline = state.board_deadline.peek()
        rows.append(Text(truncate(f"{spinner_frame(tick)}  {activity or 'Подключение к плате…'}", inner),
                         fg=ACCENT, bold=True, height=1, flex_shrink=0, wrap_mode="none"))
        line = f"Прошло {fmt_duration(state.elapsed.peek())}"
        if deadline is not None:
            line += f" · осталось {fmt_duration(max(0, deadline - time.monotonic()))}"
        rows.append(Text(truncate(line, inner), fg=TEXT_PRIMARY, height=1,
                         flex_shrink=0, wrap_mode="none"))
        rows.extend(_device_rows(inner))
    elif capture_left is not None:
        rows.extend(_capture_rows(inner, capture_left, state.capture_bytes.peek(),
                                  state.cancelled.peek(), tick))
    elif stages:
        current = next((i for i, (_, s) in enumerate(stages) if s == "current"), 0)
        room = 6
        first = max(0, min(current - 1, len(stages) - room))
        rows.extend(_stage_rows(inner, stages[first:first + room], tick))
        rows.append(Text(truncate("Прошло " + fmt_duration(state.elapsed.peek()), inner),
                         fg=TEXT_SECONDARY, height=1, flex_shrink=0, wrap_mode="none"))
        percent = state.progress.peek()
        if state.progress_known.peek() or percent > 0:
            rows.append(Text(progress_bar(percent, max(8, min(40, inner - 8))),
                             fg=progress_color(percent), height=1, flex_shrink=0, wrap_mode="none"))
    else:
        rows.append(Text(truncate(PHASE_LABELS.get(activity, activity or "Запуск…"), inner),
                         fg=ACCENT, bold=True, height=1, flex_shrink=0, wrap_mode="none"))
        rows.append(Text(fmt_duration(state.elapsed.peek()), fg=TEXT_SECONDARY,
                         height=1, flex_shrink=0, wrap_mode="none"))
    stage = state.stage.peek()
    if stage:
        rows.append(Text(truncate(stage, inner), fg=TEXT_PRIMARY, height=1,
                         flex_shrink=0, wrap_mode="none"))
    metrics = " · ".join(part for part in (
        f"Скорость {state.run_speed.peek()}" if state.run_speed.peek() else "",
        f"ETA ~{state.run_eta.peek()}" if state.run_eta.peek() else "",
        state.capture_found.peek(),
    ) if part)
    if metrics:
        rows.append(Text(truncate(metrics, inner), fg=SUCCESS, height=1,
                         flex_shrink=0, wrap_mode="none"))
    elif state.status.peek():
        rows.append(Text(truncate(state.status.peek(), inner), fg=TEXT_SECONDARY,
                         height=1, flex_shrink=0, wrap_mode="none"))
    if state.cancelled.peek():
        rows.insert(0, Text("Остановка… ждём завершения", fg=WARNING, height=1,
                            flex_shrink=0, wrap_mode="none"))
    return rows


def handle_key(event) -> None:
    if state.phase.peek() != "crack" or is_ctrl(event):
        return
    event.stop_propagation()
    actions = run_actions()
    key = key_of(event)
    if key in controls.ESCAPE:
        _stop()
    elif controls.handle_action_key(event, "network_run", actions, regions=("log",),
                                    default="log", horizontal=True):
        return
    elif controls.peek_focus("network_run", ["log", *controls.all_action_ids(actions)],
                             default="log") == "log":
        controls.scroll_log(key, state.log.peek())


def render(width: int, height: int) -> tuple[list, str]:
    rows = _run_rows(width)
    actions = run_actions()
    bar_h = action_bar_height(actions, width)
    log_height = max(3, height - 3 - len(rows) - bar_h - 1)
    state.log_page.set(max(1, log_height - 2))
    focus = controls.focused("network_run", ["log", *controls.all_action_ids(actions)], default="log")
    body = [
        workspace_section("", Column(*rows), height=len(rows), flex_shrink=0),
        action_bar("network_run", actions, width=width,
                   regions=("log",), default="log"),
        workspace_log(state.log(), width, log_height, state.log_scroll(),
                      focused=focus == "log", border_style="rounded",
                      on_focus=lambda: controls.set_focus("network_run", "log")),
    ]
    return body, "↑↓ журнал · Tab кнопка · Esc остановить"
