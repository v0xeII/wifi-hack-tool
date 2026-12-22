"""M5StickC Plus 2 wizard tab inside Настройки: status, COM ports, flashing."""
from __future__ import annotations

from opentui import Box, Column, Row, Text, click_handler

from .... import bruce, flasher, settings
from ... import board_captures, board_setup, controls, dialogs, motion, state
from ...actions import Action, is_ctrl, key_of
from ...controller import (flash_board_firmware, open_spectrum,
                           refresh_stick_ports)
from ...theme import (ACCENT, OUTLINE, SUCCESS, TEXT_PRIMARY, TEXT_SECONDARY,
                      WARNING)
from ...widgets import (action_bar, action_bar_height, col, list_viewport,
                        text_line, truncate, workspace_log, workspace_section)


def _port_entries() -> list[tuple[str, str]]:
    """Return ``[(port_value, label)]`` with auto-detection always first."""
    entries: list[tuple[str, str]] = [("", "Автоопределение по USB")]
    for info in state.stick_ports.peek():
        who = getattr(info, "label", "") or getattr(info, "description", "") or "COM-порт"
        entries.append((info.port, f"{info.port} · {who}"))
    return entries


def _target_port() -> str:
    chosen = settings.board_port()
    if chosen:
        return chosen
    value = state.board.peek()
    if isinstance(value, str) and value.split():
        return value.split()[0]
    ports = state.stick_ports.peek()
    for info in ports:
        if getattr(info, "known", False):
            return info.port
    return ports[0].port if ports else ""


def _board_plugged_cached() -> bool:
    if isinstance(state.board.peek(), str) and state.board.peek():
        return True
    return any(getattr(info, "known", False) for info in state.stick_ports.peek())


def _confirm_flash() -> None:
    port = _target_port()
    fw = flasher.find_firmware()
    if not port:
        state.form_error.set("Не выбран COM-порт. Подключите стик и выберите порт выше.")
        return
    if fw is None:
        state.form_error.set(
            "Файл firmware.bin не найден (assets/firmware или firmware/.pio/build/m5stack-cplus2/)."
        )
        return
    dialogs.open_select(
        f"Прошить M5StickC Plus 2 на {port}?",
        [
            Action(f"Образ: {fw.name} ({fw.stat().st_size // 1024} КБ)", lambda: None, enabled=False),
            Action("Записывается только раздел app (0x10000); NVS и захваты не трогаются.", lambda: None, enabled=False),
            Action("Отмена", lambda: None),
            Action("Прошить (только app 0x10000)", lambda p=port: flash_board_firmware(p), danger=True),
        ],
        searchable=False,
    )


def _stick_actions(on_params, on_back) -> list[Action]:
    plugged = _board_plugged_cached()
    caps = state.board_caps.peek()
    needs_flash = caps is not None and caps.needs_flash
    fw_found = state.firmware_path.peek() is not None
    installing = state.install_state.peek() == "working"
    actions = [
        Action(
            "Прошить Bruce WiFi Toolkit",
            _confirm_flash,
            primary=needs_flash,
            enabled=not installing and fw_found and bool(_target_port()),
            identifier="flash",
        ),
        Action("Проверить связь", board_setup.check_connection,
               primary=not needs_flash, enabled=not installing, identifier="probe"),
        Action("Обновить порты", refresh_stick_ports,
               enabled=not installing, identifier="refresh_ports"),
        Action("Дампы стика", board_captures.browse,
               enabled=plugged and not installing and not (caps and caps.is_stock_bruce),
               identifier="captures"),
    ]
    if state.nrf24_present.peek():
        actions.append(Action("Спектр nRF24", open_spectrum,
                              enabled=plugged and not installing and not (caps and caps.is_stock_bruce),
                              identifier="spectrum"))
    return actions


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
    actions = _stick_actions(on_params, on_back)
    choices = ["ports", *controls.all_action_ids(actions)]
    current = controls.peek_focus("settings_stick", choices, default="ports")
    if current == "ports":
        if key in ("left", "right") and on_cycle_tab is not None:
            on_cycle_tab(-1 if key == "left" else 1)
            return
        entries = _port_entries()
        cursor = max(0, min(state.stick_selected.peek(), len(entries) - 1))
        if key == "up" and cursor <= 0:
            state.settings_focus.set("tabs")
            return
        if key == "down" and cursor >= len(entries) - 1:
            first_btn = controls.action_ids(actions)
            if first_btn:
                controls.set_focus("settings_stick", first_btn[0])
            return
        if controls.handle_action_key(event, "settings_stick", actions,
                                      regions=("ports",), default="ports", horizontal=True):
            return
        if key in ("up", "down", "pageup", "pagedown"):
            delta = {"up": -1, "down": 1, "pageup": -5, "pagedown": 5}[key]
            state.stick_selected.set(max(0, min(len(entries) - 1, cursor + delta)))
        elif key in ("home", "end"):
            state.stick_selected.set(0 if key == "home" else max(0, len(entries) - 1))
        elif key in ("enter", "return"):
            port_value, _ = entries[cursor]
            board_setup.choose_port(port_value)
        return
    controls.handle_action_key(event, "settings_stick", actions,
                               regions=("ports",), default="ports", horizontal=True)


def render(width: int, height: int, on_params, on_back) -> tuple[list, str]:
    inner = max(8, width - 6)
    if state.install_state.peek() == "working":
        log_height = max(3, height - 9)
        state.log_page.set(max(1, log_height - 2))
        body = [
            workspace_section("", Column(
                Text("Прошивка M5StickC Plus 2…", fg=ACCENT, bold=True, height=1, wrap_mode="none"),
                Text(truncate(state.install_progress.peek() or "Запуск esptool…", max(8, width - 4)),
                     fg=TEXT_SECONDARY, height=1, wrap_mode="none"),
            ), height=2, flex_shrink=0),
            workspace_log(state.log(), width, log_height, state.log_scroll(),
                          focused=True, border_style="rounded"),
            Box(flex_grow=1),
        ]
        return body, "↑↓ журнал · ←→ вкладка · Esc назад"

    connected = isinstance(state.board.peek(), str) and bool(state.board.peek())
    caps = state.board_caps.peek()
    chosen = settings.board_port()
    fw = state.firmware_path.peek()
    status_color = WARNING if (not connected or (caps and caps.needs_flash)) else SUCCESS
    mark = "OK" if connected and not (caps and caps.needs_flash) else "!"
    status_lines = [
        text_line(f"[{mark}] {board_setup.status_text()}", inner, color=status_color, bold=True),
        text_line(
            f"Порт: {chosen or 'авто (по USB)'} · pyserial: {'да' if bruce.available() else 'нет'}"
            + (f" · образ: {fw.name}" if fw else " · образ: не найден"),
            inner, color=TEXT_PRIMARY,
        ),
    ]
    if caps is not None and height >= 20:
        if caps.is_stock_bruce:
            status_lines.append(text_line(
                "Обнаружен обычный Bruce без API — нажмите «Прошить Bruce WiFi Toolkit».",
                inner, color=WARNING,
            ))
        elif caps.status == "ready":
            caps_str = ", ".join(caps.caps)
            status_lines.append(text_line(
                f"API v{caps.api_version} ({caps.bruce_version or 'Bruce'}) · {caps_str}",
                inner, color=TEXT_SECONDARY,
            ))
        elif caps.status == "outdated_toolkit":
            status_lines.append(text_line(
                "Устаревшая WiFi Toolkit (нет wtscan) — обновите прошивку ниже.",
                inner, color=WARNING,
            ))
    elif not connected and height >= 20:
        status_lines.append(text_line(
            "Подключите M5StickC Plus 2 по USB и выберите COM-порт ниже.",
            inner, color=TEXT_SECONDARY,
        ))
    if state.form_error.peek() and height >= 22:
        status_lines.append(text_line("! " + state.form_error.peek(), inner, color=WARNING))

    status_card = Box(
        Column(*status_lines),
        border=True, border_style="rounded", border_color=OUTLINE,
        title=" Стик M5StickC ", padding_x=1,
        height=len(status_lines) + 2, flex_shrink=0, overflow="hidden",
    )

    entries = _port_entries()
    actions = _stick_actions(on_params, on_back)
    body_focused = state.settings_focus.peek() != "tabs"
    focus = controls.focused("settings_stick", ["ports", *controls.all_action_ids(actions)], default="ports")
    ports_active = body_focused and focus == "ports"
    bar_h = action_bar_height(actions, width)
    used = len(status_lines) + 2
    port_room = max(1, height - 5 - used - bar_h - 2)
    cursor = max(0, min(state.stick_selected.peek(), len(entries) - 1))
    token = (width, len(entries), chosen)
    start, indices = motion.window("stick_ports", len(entries), port_room, cursor, token=token)

    rows = []
    for index in indices:
        port_val, label = entries[index]
        is_current = (port_val == "" and not chosen) or (
            bool(port_val) and bool(chosen) and port_val.casefold() == chosen.casefold()
        )
        prefix = "✓ " if is_current else "  "
        is_sel = index == cursor

        def choose(*_, at=index, pv=port_val):
            state.settings_focus.set("body")
            controls.set_focus("settings_stick", "ports")
            state.stick_selected.set(at)
            board_setup.choose_port(pv)

        rows.append(motion.paint(Row(
            col("›" if is_sel and ports_active else "•" if is_sel else "", 2, fg=ACCENT),
            col(truncate(prefix + label, max(6, inner - 2)), max(6, inner - 2),
                fg=ACCENT if is_sel and ports_active else SUCCESS if is_current else TEXT_PRIMARY,
                bold=is_sel or is_current),
            height=1, flex_shrink=0, on_mouse_down=click_handler(choose),
        ), "stick_ports", cursor if ports_active else None, index,
           token=token, focused=ports_active, zebra=True))

    ports_box = list_viewport(
        "COM-порты", *rows, height=min(port_room, max(1, len(rows))) + 2,
        focused=ports_active, border_style="rounded",
        scroll=(len(entries), port_room, start),
        on_focus=lambda: (state.settings_focus.set("body"),
                          controls.set_focus("settings_stick", "ports")),
    )
    body = [
        status_card,
        ports_box,
        Box(flex_grow=1),
        action_bar("settings_stick", actions, width=width,
                   regions=("ports",), default="ports",
                   active=body_focused and focus != "ports",
                   on_activate=lambda _: state.settings_focus.set("body")),
    ]
    hint = ("↑↓ порт · ←→ вкладка · Enter выбрать · ↓/Tab кнопки · Esc назад"
            if ports_active else "←→ кнопка · Enter · ↑ к портам · Esc назад")
    return body, hint
