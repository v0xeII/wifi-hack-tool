"""Настройки: single screen with 4 tabs switched cleanly by arrow keys."""
from __future__ import annotations

from opentui import Box, component
from opentui.hooks import use_keyboard, use_paste, use_terminal_dimensions

from ... import board_setup, controller, forms, state
from ...actions import is_ctrl, key_of
from ...theme import MAX_WORKSPACE_WIDTH
from ...widgets import workspace, workspace_footer, workspace_header
from ..common import file_picker_view, section_tabs
from . import deps_wizard, help_tab, params_tab, stick_wizard

SETTINGS_TABS = [
    ("params", "Параметры", "Парам."),
    ("deps", "Зависимости", "Завис."),
    ("stick", "Стик", "Стик"),
    ("help", "Справка", "Спр."),
]
_TAB_IDS = [tab_id for tab_id, _, _ in SETTINGS_TABS]


def _select_tab(tab_id: str, *, keep_focus: bool = False) -> None:
    if state.phase.peek() == "method_help" and tab_id != "help":
        forms.close_help()
    state.settings_tab.set(tab_id)
    if not keep_focus:
        state.settings_focus.set("tabs")
    if tab_id == "stick":
        controller.refresh_stick_ports()
        controller.probe_board()
    elif tab_id == "deps":
        controller.refresh_readiness_here()


def _cycle_tab(delta: int) -> None:
    current = _active_tab()
    idx = _TAB_IDS.index(current) if current in _TAB_IDS else 0
    _select_tab(_TAB_IDS[(idx + delta) % len(_TAB_IDS)], keep_focus=True)


def _on_params() -> None:
    _select_tab("params")


def _on_back() -> None:
    state.settings_tab.set("params")
    state.settings_focus.set("tabs")
    forms.go_back()


def _active_tab() -> str:
    if state.phase.peek() == "method_help":
        return "help"
    tab = state.settings_tab.peek()
    return tab if tab in _TAB_IDS else "params"


def _on_key(event) -> None:
    phase = state.phase.peek()
    if is_ctrl(event):
        return
    if phase == "file_picker":
        forms.picker_key(event)
        return
    key = key_of(event)
    tab = _active_tab()
    focus = state.settings_focus.peek()

    if focus == "tabs":
        if key == "left":
            event.stop_propagation()
            _cycle_tab(-1)
            return
        if key == "right":
            event.stop_propagation()
            _cycle_tab(1)
            return
        if key in ("down", "enter", "return", "tab"):
            event.stop_propagation()
            state.settings_focus.set("body")
            return
        if key in ("escape", "esc"):
            event.stop_propagation()
            _on_back()
            return
        return

    if tab == "help":
        help_tab.handle_key(event, _on_params, on_cycle_tab=_cycle_tab, on_back=_on_back)
    elif tab == "deps":
        deps_wizard.handle_key(event, _on_params, _on_back, on_cycle_tab=_cycle_tab)
    elif tab == "stick":
        stick_wizard.handle_key(event, _on_params, _on_back, on_cycle_tab=_cycle_tab)
    else:
        params_tab.handle_key(event, on_cycle_tab=_cycle_tab)


def _subscribe_tab(phase: str, tab: str) -> None:
    """Subscribe only to signals read by the active Настройки view."""
    state.settings_focus()
    if phase == "file_picker":
        for sig in (state.file_entries, state.file_selected,
                    state.file_directory, state.file_error):
            sig()
        return
    if tab == "help":
        for sig in (state.help_scroll, state.help_lines):
            sig()
    elif tab == "deps":
        for sig in (state.readiness, state.npcap_info, state.deps_rows,
                    state.deps_selected, state.install_state,
                    state.install_progress, state.log, state.log_scroll,
                    state.form_error, state.control_focus):
            sig()
    elif tab == "stick":
        for sig in (state.board, state.board_caps, state.stick_ports,
                    state.stick_selected, state.firmware_path,
                    state.nrf24_present, state.install_state,
                    state.install_progress, state.log, state.log_scroll,
                    state.form_error, state.control_focus):
            sig()
    else:
        for sig in (state.form_values, state.form_focus, state.form_cursor,
                    state.form_select_all, state.form_error, state.form_network,
                    state.readiness, state.board, state.board_caps,
                    state.install_state):
            sig()


@component
def SettingsPage() -> Box:
    terminal_width, height = use_terminal_dimensions()
    width = min(terminal_width, MAX_WORKSPACE_WIDTH)
    phase = state.phase()
    state.settings_tab()
    tab = _active_tab()
    _subscribe_tab(phase, tab)
    use_keyboard(_on_key)
    use_paste(forms.on_paste)

    if phase == "file_picker":
        title = "Настройки · файл"
        context = state.file_directory.peek()
        body, hint = file_picker_view(width, height)
        return workspace(
            workspace_header(title, context, width=width),
            *body,
            workspace_footer(width=width, hint=hint),
            width=terminal_width, height=height,
        )

    network = state.form_network.peek()
    tabs_focused = state.settings_focus.peek() == "tabs"
    if tab == "help":
        title = "Настройки · справка"
        context = f"{state.help_scroll.peek() + 1}/{max(1, state.help_lines.peek())}"
        body, hint = help_tab.render(width, height)
    elif tab == "deps":
        title = "Настройки · зависимости"
        context = "Проверка компонентов, Npcap и словарей"
        body, hint = deps_wizard.render(width, height, _on_params, _on_back)
    elif tab == "stick":
        title = "Настройки · стик"
        context = "M5StickC Plus 2 · " + board_setup.short_status()
        body, hint = stick_wizard.render(width, height, _on_params, _on_back)
    else:
        title = "Настройки"
        context = (network.label if network else "Общие") + " · стик " + board_setup.short_status()
        body, hint = params_tab.render(width, height)

    if tabs_focused:
        hint = "←→ вкладка · ↓/Enter войти · Esc назад"

    tab_bar = section_tabs(SETTINGS_TABS, tab, _select_tab, width, focused=tabs_focused)
    return workspace(
        workspace_header(title, context, width=width),
        tab_bar,
        *body,
        workspace_footer(width=width, hint=hint),
        width=terminal_width, height=height,
    )
