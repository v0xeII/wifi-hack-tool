"""Network overview view inside Сеть: compact target card, pentest panel, utility bar."""
from __future__ import annotations

from dataclasses import replace

from opentui import Box, Column

from ....models import Network
from ... import board_captures, controls, navigation, plain, state
from ...actions import Action, is_ctrl, key_of
from ...board_setup import short_status as stick_short
from ...theme import (OUTLINE, SUCCESS, TEXT_PRIMARY, TEXT_SECONDARY, WARNING,
                      auth_color, crack_hint)
from ...widgets import (action_bar, action_bar_height, action_panel, text_line,
                        wrap)

START_LABEL = "Автоатака (захват + подбор)"


def _auto_enabled(network: Network | None) -> bool:
    return bool(network and (network.crackable or (network.ssid and not network.is_open)))


def _auto_label(network: Network | None) -> str:
    if network is None:
        return "Выбрать сеть"
    if network.is_open:
        return "Пароль не требуется"
    if not network.crackable:
        return "Проверить ключ Windows"
    return START_LABEL


def _board_present() -> bool:
    if isinstance(state.board.peek(), str) and state.board.peek():
        return True
    return any(getattr(info, "known", False) for info in state.stick_ports.peek())


def _blocker(network: Network, ready) -> str:
    if not network.crackable:
        return crack_hint(network.auth)
    if ready is None:
        return ""
    if ready.capture_problem:
        return "Захват в эфире недоступен: " + plain.capture_fact(ready).todo
    if not ready.admin:
        return "Нужны права администратора — захват в эфире недоступен."
    if ready.backend is None or ready.iface is None:
        return ("Захват в эфире недоступен: не найден Wi-Fi или программа записи. "
                "Настройки → Зависимости.")
    return ""


def _file_is_the_way_forward(network: Network | None) -> bool:
    if network is None or not network.crackable:
        return False
    if state.audit_has_key.peek() is not False:
        return False
    ready = state.readiness.peek()
    return not _auto_enabled(network) or bool(_blocker(network, ready))


def _run_auto() -> None:
    from ... import controller

    network = state.audit_network.peek()
    if network is not None:
        controller.begin_auto_for(network)


def _capture_only() -> None:
    from ... import controller

    network = state.audit_network.peek()
    if network is not None:
        controller.begin_capture_for(network)


def _pick_capture_file() -> None:
    from ... import controller

    controller.pick_capture_file()


def _open_parameters(*_) -> None:
    from ...controller import open_settings

    open_settings("params", state.audit_network.peek())


def _toggle_details() -> None:
    state.network_details_open.set(not state.network_details_open.peek())


def pentest_actions(blocked: str = "") -> list[Action]:
    """Only real pentest actions applicable to the selected target network."""
    from ... import controller

    network = state.audit_network.peek()
    if network is None:
        return []
    caps = state.board_caps.peek()
    stock_bruce = caps is not None and caps.is_stock_bruce
    can_deauth = (
        _board_present()
        and not stock_bruce
        and 1 <= network.channel <= 13
        and (caps is None or caps.supports("deauthap"))
    )

    if network.is_open:
        items: list[Action] = []
        if network.channel > 0:
            items.append(Action(
                "Пеленг цели (RSSI)",
                controller.open_finder,
                primary=True,
                identifier="finder",
                description=f"Поиск точки/клиентов на канале {network.channel}",
                category="Основное",
            ))
        if can_deauth:
            items.append(Action(
                "Deauth клиентов (10 с)",
                lambda net=network: controller.start_board_deauth(net, 10),
                danger=True,
                identifier="deauth",
                description=f"Сброс клиентов на канале {network.channel}",
                category="Основное",
            ))
        return items

    if network.is_wep:
        has_key = state.audit_has_key.peek()
        wep_actions: list[Action] = []
        if has_key:
            wep_actions.append(Action(
                "Проверить ключ Windows",
                _run_auto,
                primary=True,
                identifier="primary",
                description="Извлечь сохранённый WEP-ключ из Windows",
                category="Основное",
            ))
        wep_stick_ready = (
            _board_present()
            and not stock_bruce
            and 1 <= network.channel <= 13
            and (caps is None or caps.supports("wep"))
        )
        if wep_stick_ready:
            wep_actions.append(Action(
                "Захват + подбор WEP (стик)",
                controller.start_wep_board_attack,
                primary=not wep_actions,
                identifier="wep_board",
                description="Перехват WEP-пакетов стиком → PTW / словарь",
                category="Основное",
            ))
        elif stock_bruce:
            wep_actions.append(Action(
                "Прошить стик (Bruce API)",
                lambda: controller.open_settings("stick"),
                identifier="flash_stick",
                description="Установить WiFi Toolkit с поддержкой wtwep",
                category="Источники",
            ))
        wep_actions.append(Action(
            "Подбор WEP по файлу",
            _pick_capture_file,
            primary=not wep_actions,
            identifier="wep_file",
            description="Открыть .pcap / .pcapng → PTW / словарь",
            category="Источники",
        ))
        if can_deauth:
            wep_actions.append(Action(
                "Deauth клиентов (10 с)",
                lambda net=network: controller.start_board_deauth(net, 10),
                danger=True,
                identifier="deauth",
                description=f"Сброс клиентов на канале {network.channel}",
                category="Основное",
            ))
        if network.channel > 0:
            wep_actions.append(Action(
                "Пеленг цели (RSSI)",
                controller.open_finder,
                identifier="finder",
                description=f"Найти точку/клиентов на канале {network.channel}",
                category="Источники",
            ))
        return wep_actions

    blocked = blocked or _blocker(network, state.readiness.peek())
    has_board = _board_present() and network.crackable and not stock_bruce
    has_key = state.audit_has_key.peek()

    if has_key:
        primary = Action(
            "Проверить ключ Windows",
            _run_auto,
            primary=True,
            description="Извлечь сохранённый ключ и проверить",
        )
    elif has_board and (has_key is False or blocked):
        primary = Action(
            "Захват + подбор (стик)",
            controller.start_board_capture,
            primary=True,
            description="Handshake через стик → hashcat",
        )
    elif _file_is_the_way_forward(network) or (not network.crackable and has_key is False):
        primary = Action(
            "Подбор по файлу",
            _pick_capture_file,
            primary=True,
            description="Открыть .pcapng / .cap → hashcat",
        )
    else:
        primary = Action(
            _auto_label(network),
            _run_auto,
            primary=True,
            enabled=_auto_enabled(network),
            description="Ключ Windows, захват и hashcat",
        )

    actions: list[Action] = [replace(primary, identifier="primary", category="Основное")]
    if has_board and can_deauth:
        actions.append(Action(
            "Deauth клиентов (10 с)",
            lambda net=network: controller.start_board_deauth(net, 10),
            danger=True,
            identifier="deauth",
            description=f"Сброс клиентов на канале {network.channel} для handshake",
            category="Основное",
        ))
    if stock_bruce:
        actions.append(Action(
            "Прошить стик (Bruce API)",
            lambda: controller.open_settings("stick"),
            identifier="flash_stick",
            description="Установить WiFi Toolkit на стик",
            category="Источники",
        ))
    if has_board and primary.run is not controller.start_board_capture:
        actions.append(Action(
            "Захват + подбор (стик)",
            controller.start_board_capture,
            identifier="board_attack",
            description="Handshake через стик → hashcat",
            category="Источники",
        ))
    if network.crackable and not blocked:
        actions.append(Action(
            "Захват адаптером",
            _capture_only,
            identifier="pc_capture",
            description="Записать handshake без подбора",
            category="Источники",
        ))
    if primary.run is not _pick_capture_file:
        actions.append(Action(
            "Подбор по файлу",
            _pick_capture_file,
            identifier="file_crack",
            description="Загрузить готовый .pcapng / .cap",
            category="Источники",
        ))
    if _board_present() and not stock_bruce:
        actions.append(Action(
            "Дампы на стике",
            board_captures.browse,
            identifier="board_dumps",
            description="Сохранённые захваты со стика",
            category="Источники",
        ))
    if network.channel > 0:
        actions.append(Action(
            "Пеленг цели (RSSI)",
            controller.open_finder,
            identifier="finder",
            description=f"Найти точку/клиентов на канале {network.channel}",
            category="Источники",
        ))
    return actions


def utility_actions() -> list[Action]:
    """Secondary utility buttons displayed in the bottom pill bar."""
    network = state.audit_network.peek()
    items: list[Action] = []
    if network is not None and not network.is_open:
        items.append(Action("S Параметры", _open_parameters, identifier="params",
                            category="Настройки"))
    if network is not None:
        details_label = "I Скрыть" if state.network_details_open.peek() else "I Подробности"
        items.append(Action(details_label, _toggle_details, identifier="details",
                            category="Сведения"))
    items.append(Action("Esc К сетям", navigation.back, identifier="back",
                        category="Переходы"))
    return items


def audit_actions(blocked: str = "") -> list[Action]:
    """Combined list used by commands.available() and tests."""
    return [*pentest_actions(blocked), *utility_actions()]


def network_actions() -> list[Action]:
    """Alias used by NetworkPage and tests."""
    return audit_actions()


def _verdict(net: Network) -> tuple[str, str]:
    ready = state.readiness.peek()
    has_key = state.audit_has_key.peek()
    if net.is_open:
        return "Открытая сеть · пароля нет", TEXT_SECONDARY
    if has_key:
        return "Ключ сохранён в Windows", SUCCESS
    if net.is_wep:
        caps = state.board_caps.peek()
        if _board_present() and not (caps is not None and caps.is_stock_bruce):
            return f"WEP · стик готов ({stick_short()})", SUCCESS
        return "WEP · нужен .pcap/.pcapng файл", WARNING
    if _board_present() and net.crackable:
        caps = state.board_caps.peek()
        if caps is not None and caps.is_stock_bruce:
            return "Стик с обычным Bruce · нужна прошивка", WARNING
        return f"Стик готов · {stick_short()}", SUCCESS
    if _blocker(net, ready):
        return "Нужен дамп захвата", WARNING
    if ready is None:
        return "Проверка компонентов…", TEXT_SECONDARY
    return "Адаптер готов", SUCCESS


def _info_rows(net: Network | None, inner: int, room: int) -> list:
    if net is None:
        return [text_line("Сеть не выбрана", inner)]
    status, color = _verdict(net)
    marker = "OK" if color == SUCCESS else "!" if color == WARNING else "…"
    rows = [text_line(f"[{marker}] {status}", inner, color=color, bold=True)]
    if inner >= 52:
        line = (
            f"{net.auth or '—'} · {net.protection or '—'} · "
            f"канал {net.channel or '—'} · сигнал {net.signal}% · "
            f"{net.bssid or 'BSSID —'}"
        )
        rows.append(text_line(line, inner, color=auth_color(net.auth)))
    else:
        rows.append(text_line(
            f"{net.auth or '—'} · кан. {net.channel or '—'} · {net.signal}%",
            inner, color=auth_color(net.auth),
        ))
        rows.append(text_line(net.bssid or "BSSID неизвестен", inner))
    has_key = state.audit_has_key.peek()
    key_text = "есть" if has_key else "нет" if has_key is False else "проверяется…"
    key = (net.bssid or "").replace(":", "").lower()
    live = state.live_clients.peek().get(key)
    parts = [f"Ключ Windows: {key_text}"]
    if live is not None:
        parts.append(f"Активных клиентов: {live}")
    rows.append(text_line(" · ".join(parts), inner))
    return rows[:max(1, room)]


def _detail_rows(net: Network | None, inner: int, room: int) -> list:
    if net is None or room <= 0:
        return []
    ready = state.readiness.peek()
    lines = [
        f"BSSID: {net.bssid or 'не получен'}",
        f"Защита: {net.auth or '—'} · {net.protection or '—'}",
        f"Канал: {net.channel or '—'} · Сигнал: {net.signal}% · Радио: {net.radio or '—'}",
    ]
    blocked = _blocker(net, ready)
    if blocked:
        lines.append("Причина: " + blocked)
    if ready is not None:
        lines.extend(plain.technical_lines(ready))
    wrapped = [piece for text in lines for piece in wrap(text, inner)]
    return [text_line(line, inner, color=TEXT_SECONDARY) for line in wrapped[:room]]


def _move_focus(all_ids: list[str], current: str, delta: int, enabled_ids: set[str]) -> None:
    if not all_ids:
        return
    idx = all_ids.index(current) if current in all_ids else 0
    for step in range(1, len(all_ids) + 1):
        candidate = all_ids[(idx + step * delta) % len(all_ids)]
        if candidate in enabled_ids:
            controls.set_focus("network", candidate)
            return


def handle_key(event) -> None:
    if state.phase.peek() != "audit" or is_ctrl(event):
        return
    event.stop_propagation()
    network = state.audit_network.peek()
    pentest = pentest_actions()
    utils = utility_actions()
    key = key_of(event)

    if key in controls.ESCAPE:
        if state.network_details_open.peek():
            state.network_details_open.set(False)
        else:
            navigation.back()
        return
    if key == "i" and network is not None:
        _toggle_details()
        return
    if key == "s" and network is not None and not network.is_open:
        _open_parameters()
        return
    if len(key) == 1 and "1" <= key <= "9":
        idx = int(key) - 1
        if idx < len(pentest) and pentest[idx].enabled:
            controls.activate("network", pentest[idx])
        return

    pentest_ids = [controls.action_id(a) for a in pentest]
    util_ids = [controls.action_id(a) for a in utils]
    all_actions = [*pentest, *utils]
    all_ids = [*pentest_ids, *util_ids]
    enabled_ids = {controls.action_id(a) for a in all_actions if a.enabled}
    default = next((cid for cid in all_ids if cid in enabled_ids), all_ids[0] if all_ids else "")
    current = controls.peek_focus("network", all_ids, default=default)
    in_utils = current in util_ids

    if key == "left":
        if in_utils:
            _move_focus(util_ids, current, -1, enabled_ids)
        else:
            navigation.back()
        return
    if key == "right":
        if in_utils:
            _move_focus(util_ids, current, 1, enabled_ids)
        return
    if controls.is_tab(event):
        _move_focus(all_ids, current, controls.tab_delta(event), enabled_ids)
        return
    if key == "up":
        if in_utils and pentest_ids:
            last_enabled = next((cid for cid in reversed(pentest_ids) if cid in enabled_ids), "")
            if last_enabled:
                controls.set_focus("network", last_enabled)
        elif not in_utils:
            _move_focus(all_ids, current, -1, enabled_ids)
        return
    if key == "down":
        if not in_utils:
            _move_focus(all_ids, current, 1, enabled_ids)
        return
    if key in ("enter", "return"):
        selected = next((a for a in all_actions if controls.action_id(a) == current), None)
        if selected is not None and selected.enabled:
            selected.run()


def render(net: Network | None, width: int, height: int) -> tuple[list, str]:
    inner = max(8, width - 6)
    pentest = pentest_actions()
    utils = utility_actions()
    pentest_ids = [controls.action_id(a) for a in pentest]
    util_ids = [controls.action_id(a) for a in utils]
    all_ids = [*pentest_ids, *util_ids]
    default = all_ids[0] if all_ids else ""
    current = controls.focused("network", all_ids, default=default)
    in_utils = current in util_ids

    show_details = state.network_details_open.peek()
    util_h = action_bar_height(utils, width)
    min_panel_h = 3 if pentest else 0
    info_room = max(2, min(4, height - 4 - util_h - min_panel_h - 2))
    info = _info_rows(net, inner, info_room)
    info_card = Box(
        Column(*info),
        border=True, border_style="rounded", border_color=OUTLINE,
        title=" Цель ", padding_x=1,
        height=len(info) + 2, flex_shrink=0, overflow="hidden",
    )
    body: list = [info_card]
    used = len(info) + 2

    if show_details:
        detail_room = max(1, min(7, height - 4 - used - util_h - min_panel_h - 2))
        details = _detail_rows(net, inner, detail_room)
        if details:
            detail_card = Box(
                Column(*details),
                border=True, border_style="rounded", border_color=OUTLINE,
                title=" Подробности ", padding_x=1,
                height=len(details) + 2, flex_shrink=0, overflow="hidden",
            )
            body.append(detail_card)
            used += len(details) + 2

    if pentest:
        # header(3) + used + panel(room+2) + util_h + footer(1) <= height
        panel_room = max(1, min(len(pentest), height - 3 - used - util_h - 1 - 2))
        body.append(action_panel(
            "network", "Пентест", pentest,
            width=width, room=panel_room,
            regions=tuple(util_ids), default=default, numbered=True,
        ))
    body.append(Box(flex_grow=1))
    body.append(action_bar(
        "network", utils, width=width,
        regions=tuple(pentest_ids), default=default,
        active=in_utils,
    ))

    num_hint = f" · 1–{min(9, len(pentest))} запуск" if pentest else ""
    back_hint = "Esc скрыть" if show_details else "←/Esc назад"
    hint = f"↑↓ действие{num_hint} · Enter · S параметры · I подробности · {back_hint}"
    return body, hint
