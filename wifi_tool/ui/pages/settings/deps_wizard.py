"""Dependencies wizard tab inside Настройки: cached checks, auto-install, Npcap."""
from __future__ import annotations

from opentui import Box, Column, Text

from ... import controls, motion, state
from ...actions import Action, is_ctrl, key_of
from ...controller import (download_tools, install_npcap_wizard,
                           refresh_readiness_here)
from ...theme import ACCENT, SUCCESS, TEXT_SECONDARY, WARNING
from ...widgets import (action_bar, action_bar_height, list_viewport,
                        text_line, truncate, workspace_log, workspace_section)


def _cached_rows() -> list[tuple[bool, str, str, str, bool]]:
    """Read precomputed dependency rows ONLY (zero filesystem/import I/O)."""
    cached = state.deps_rows.peek()
    if cached:
        return cached
    readiness = state.readiness.peek()
    npcap = state.npcap_info.peek()
    rows: list[tuple[bool, str, str, str, bool]] = []
    if readiness is not None:
        rows.append((bool(readiness.admin), "Права админа",
                     "да" if readiness.admin else "нет",
                     "перезапустить от администратора", False))
        rows.append((readiness.adapter is not None, "Wi-Fi адаптер",
                     getattr(readiness.adapter, "description", "") if readiness.adapter else "не найден",
                     "подключите адаптер", False))
    else:
        rows.append((False, "Компоненты", "проверяется…", "«Проверить снова»", True))
    if isinstance(npcap, dict):
        if npcap.get("installed") and npcap.get("dot11"):
            rows.append((True, "Npcap (raw 802.11)",
                         f"{npcap.get('version') or 'установлен'} · dot11 OK", "", False))
        elif npcap.get("installed"):
            rows.append((False, "Npcap (raw 802.11)", "без raw 802.11",
                         "нажать «Починить Npcap»", False))
        else:
            rows.append((False, "Npcap (raw 802.11)", "не установлен",
                         "нажать «Починить Npcap»", True))
    return rows


def _deps_actions(on_params, on_back) -> list[Action]:
    installing = state.install_state.peek() == "working"
    npcap = state.npcap_info.peek()
    npcap_needed = (True if not isinstance(npcap, dict)
                    else (not npcap.get("installed") or not npcap.get("dot11")))
    return [
        Action("Установить недостающее", download_tools, primary=True,
               enabled=not installing, identifier="install"),
        Action("Починить Npcap", install_npcap_wizard,
               enabled=not installing and npcap_needed, identifier="npcap"),
        Action("Проверить снова", refresh_readiness_here,
               enabled=not installing, identifier="recheck"),
    ]


def handle_key(event, on_params, on_back, *, on_cycle_tab=None) -> None:
    if is_ctrl(event):
        return
    event.stop_propagation()
    key = key_of(event)
    if key in controls.ESCAPE:
        on_back()
        return
    if state.install_state.peek() == "working":
        if key in ("left", "right") and on_cycle_tab is not None:
            on_cycle_tab(-1 if key == "left" else 1)
            return
        controls.scroll_log(key, state.log.peek())
        return
    actions = _deps_actions(on_params, on_back)
    choices = ["list", *controls.all_action_ids(actions)]
    current = controls.peek_focus("settings_deps", choices, default="list")
    if current == "list":
        if key in ("left", "right") and on_cycle_tab is not None:
            on_cycle_tab(-1 if key == "left" else 1)
            return
        rows = _cached_rows()
        cursor = state.deps_selected.peek()
        if key == "up" and cursor <= 0:
            state.settings_focus.set("tabs")
            return
        if key == "down" and cursor >= len(rows) - 1:
            first_btn = controls.action_ids(actions)
            if first_btn:
                controls.set_focus("settings_deps", first_btn[0])
            return
        if controls.handle_action_key(event, "settings_deps", actions,
                                      regions=("list",), default="list", horizontal=True):
            return
        if key in ("up", "down", "pageup", "pagedown"):
            page = controls.list_page("settings_deps")
            delta = {"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key]
            state.deps_selected.set(max(0, min(len(rows) - 1, cursor + delta)))
        elif key in ("home", "end"):
            state.deps_selected.set(0 if key == "home" else max(0, len(rows) - 1))
        elif key in ("enter", "return"):
            first_btn = controls.action_ids(actions)
            if first_btn:
                controls.set_focus("settings_deps", first_btn[0])
        return
    controls.handle_action_key(event, "settings_deps", actions,
                               regions=("list",), default="list", horizontal=True)


def render(width: int, height: int, on_params, on_back) -> tuple[list, str]:
    inner = max(8, width - 4)
    installing = state.install_state.peek() == "working"
    if installing:
        log_height = max(3, height - 9)
        state.log_page.set(max(1, log_height - 2))
        body = [
            workspace_section("", Column(
                Text("Установка компонентов…", fg=ACCENT, bold=True, height=1, wrap_mode="none"),
                Text(truncate(state.install_progress.peek() or "Проверка загрузки…", inner),
                     fg=TEXT_SECONDARY, height=1, wrap_mode="none"),
            ), height=2, flex_shrink=0),
            workspace_log(state.log(), width, log_height, state.log_scroll(),
                          focused=True, border_style="rounded"),
            Box(flex_grow=1),
        ]
        return body, "↑↓ журнал · ←→ вкладка · Esc назад"

    items = _cached_rows()
    ok_required = sum(1 for ok, _, _, _, opt in items if ok and not opt)
    total_required = sum(1 for _, _, _, _, opt in items if not opt)
    summary_color = SUCCESS if ok_required == total_required and total_required > 0 else WARNING
    summary = text_line(
        f"Обязательные компоненты: {ok_required}/{total_required}"
        + (f" · {state.form_error.peek()}" if state.form_error.peek() else ""),
        inner, color=summary_color, bold=True,
    )

    actions = _deps_actions(on_params, on_back)
    body_focused = state.settings_focus.peek() != "tabs"
    focus = controls.focused("settings_deps", ["list", *controls.all_action_ids(actions)], default="list")
    list_active = body_focused and focus == "list"
    bar_h = action_bar_height(actions, width)
    list_room = max(1, height - 6 - 1 - 2 - bar_h)
    controls.list_page("settings_deps", list_room)
    cursor = max(0, min(state.deps_selected.peek(), len(items) - 1))
    token = (width, len(items))
    start, indices = motion.window("deps", len(items), list_room, cursor, token=token)
    row_widgets = []
    for index in indices:
        ok, label, value, fix, optional = items[index]
        mark = "OK" if ok else "·" if optional else "!"
        color = SUCCESS if ok else TEXT_SECONDARY if optional else WARNING
        detail = value if ok else (f"{value} → {fix}" if fix else value)
        chosen = index == cursor and list_active
        text = f"{'› ' if chosen else '  '}[{mark}] {label}: {detail}"
        row_widgets.append(text_line(text, max(8, inner - 2), color=ACCENT if chosen else color, bold=chosen))

    viewport_h = min(list_room, max(1, len(row_widgets))) + 2
    body = [
        workspace_section("", summary, height=1, flex_shrink=0),
        list_viewport("Зависимости", *row_widgets, height=viewport_h,
                      focused=list_active, border_style="rounded",
                      scroll=(len(items), list_room, start),
                      on_focus=lambda: (state.settings_focus.set("body"),
                                        controls.set_focus("settings_deps", "list"))),
        Box(flex_grow=1),
        action_bar("settings_deps", actions, width=width,
                   regions=("list",), default="list",
                   active=body_focused and focus != "list",
                   on_activate=lambda _: state.settings_focus.set("body")),
    ]
    hint = ("↑↓ компонент · ←→ вкладка · ↓/Tab кнопки · Esc назад"
            if list_active else "←→ кнопка · Enter · ↑ к списку · Esc назад")
    return body, hint
