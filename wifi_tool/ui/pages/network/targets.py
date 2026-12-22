"""Multi-AP capture target selection view rendered inside Сеть."""
from __future__ import annotations

from opentui import Box, Row, click_handler

from ... import controls, motion, navigation, state
from ...actions import Action, is_ctrl, key_of
from ...theme import ACCENT, TEXT_PRIMARY, TEXT_SECONDARY
from ...widgets import (action_bar, action_bar_height, col, list_viewport,
                        text_line, truncate)


def _choose_target() -> None:
    from ...controller import choose_capture_target

    choose_capture_target()


def _back() -> None:
    navigation.back("crack_form")


def target_actions(count: int) -> list[Action]:
    return [
        Action("Выбрать цель", _choose_target, primary=True, enabled=count > 0, category="Основное"),
        Action("Назад", _back, category="Переходы"),
    ]


def handle_key(event) -> None:
    if state.phase.peek() != "capture_targets" or is_ctrl(event):
        return
    event.stop_propagation()
    targets = state.capture_targets.peek()
    actions = target_actions(len(targets))
    key = key_of(event)
    if key in controls.ESCAPE:
        _back()
        return
    if controls.handle_action_key(event, "capture_targets", actions,
                                    regions=("list",), default="list", horizontal=True):
        return
    if controls.peek_focus("capture_targets", ["list", *controls.all_action_ids(actions)], default="list") == "list":
        selected = state.capture_selected.peek()
        if key in ("up", "down", "pageup", "pagedown"):
            page = controls.list_page("capture_targets")
            delta = {"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key]
            state.capture_selected.set(max(0, min(len(targets) - 1, selected + delta * getattr(event, "repeat_count", 1))))
        elif key in ("home", "end"):
            state.capture_selected.set(0 if key == "home" else max(0, len(targets) - 1))
        elif key in ("enter", "return"):
            _choose_target()


def render(width: int, height: int) -> tuple[list, str]:
    targets = state.capture_targets()
    selected = state.capture_selected()
    actions = target_actions(len(targets))
    focus = controls.focused("capture_targets", ["list", *controls.all_action_ids(actions)], default="list")
    list_active = focus == "list"
    bar_h = action_bar_height(actions, width)
    room = max(1, height - 7 - bar_h)
    controls.list_page("capture_targets", room)
    token = (width, height, id(targets))
    start, indices = motion.window("targets", len(targets), room, selected, token=token)
    name_w = max(8, width - 26)
    rows = []
    for index in indices:
        net = targets[index]
        chosen = index == selected

        def choose(*_, at=index):
            controls.set_focus("capture_targets", "list")
            state.capture_selected.set(at)
            _choose_target()

        rows.append(motion.paint(Row(
            col("›" if chosen and list_active else "•" if chosen else "", 2, fg=ACCENT),
            col(truncate(net.label, max(4, name_w - 1)), name_w,
                fg=ACCENT if chosen and list_active else TEXT_PRIMARY, bold=chosen),
            col(net.bssid, 18, fg=TEXT_SECONDARY),
            height=1, flex_shrink=0, on_mouse_down=click_handler(choose),
        ), "targets", selected, index, token=token, focused=list_active, zebra=True))
    if not rows:
        rows = [text_line("Сетей в файле нет", max(8, width - 6))]
    body = [
        list_viewport("Сети в файле", *rows, height=min(room, max(1, len(rows))) + 2,
                      focused=list_active, border_style="rounded",
                      scroll=(len(targets), room, start) if targets else None,
                      on_focus=lambda: controls.set_focus("capture_targets", "list")),
        Box(flex_grow=1),
        action_bar("capture_targets", actions, width=width,
                   regions=("list",), default="list"),
    ]
    return body, "↑↓ сеть · Tab · Enter выбрать · Esc назад"
