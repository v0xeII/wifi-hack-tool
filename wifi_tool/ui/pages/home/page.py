"""Главная: full-height network list, live search, popup menu, right nRF24 panel."""
from __future__ import annotations

from opentui import Box, Row, click_handler, component
from opentui.hooks import use_keyboard, use_paste, use_terminal_dimensions

from .... import profiles
from ... import board_captures, commands, controller, controls, dialogs, motion, state
from ...actions import Action, is_ctrl, key_of
from ...board_setup import short_status as stick_status
from ...controller import (deauth_busiest_channel, open_audit, open_page,
                           open_settings, quit_app, refresh_spectrum,
                           request_rescan, saved_boot)
from ...theme import (ACCENT, ERROR, MAX_WORKSPACE_WIDTH, SUCCESS, TEXT_PRIMARY,
                      TEXT_SECONDARY, WARNING, auth_color, progress_bar,
                      signal_bar)
from ...widgets import (col, edit_preview, list_viewport, spinner_frame,
                        text_line, truncate, workspace, workspace_footer,
                        workspace_header)
from . import filters, loot_view, saved_view, spectrum_widget


def filtered_networks() -> list[tuple[int, object]]:
    terms = state.scan_query.peek().casefold().split()
    nets = state.networks.peek()
    if not terms:
        matched = list(enumerate(nets))
    else:
        matched = [(i, net) for i, net in enumerate(nets)
                   if all(term in f"{net.label} {net.bssid} {net.auth} {net.protection} {net.channel}".casefold()
                          for term in terms)]
    return filters.apply(
        matched,
        sort_mode=state.sort_mode.peek(),
        filter_mode=state.filter_mode.peek(),
        live_clients=state.live_clients.peek(),
    )


def ensure_selection() -> None:
    items = filtered_networks()
    if state.selected.peek() not in [i for i, _ in items]:
        anchor = state.scan_anchor.peek()
        state.selected.set(next(
            (i for i, net in items if state.network_identity(net) == anchor),
            items[0][0] if items else -1,
        ))


def set_query(query: str) -> None:
    current = state.selected_network()
    if current:
        state.scan_anchor.set(state.network_identity(current))
    cleaned = query.replace("\r", "").replace("\n", "")[:160]
    state.scan_query.set(cleaned)
    state.scan_query_cursor.set(len(cleaned))
    state.network_scroll_offset.set(0)
    ensure_selection()


def focus_search() -> None:
    controls.set_focus("home", "search")
    state.scan_query_cursor.set(len(state.scan_query.peek()))


def _security(net) -> str:
    auth = net.auth.lower()
    if net.is_open:
        return "Открытая"
    if "enterprise" in auth:
        return "Enterprise"
    return "WPA3" if "wpa3" in auth else "WPA2" if "wpa2" in auth else "WEP" if net.is_wep else "WPA"


def _clients(net) -> tuple[str, str]:
    key = (net.bssid or "").replace(":", "").lower()
    live = state.live_clients.peek().get(key)
    if live is None:
        return "—", TEXT_SECONDARY
    if live > 0:
        return str(live), SUCCESS
    return "0", TEXT_SECONDARY


def home_actions() -> list[Action]:
    """Actions shown in the Главная popup menu (no bottom button clutter)."""
    board_ready = (
        not controller._board_busy
        and (bool(state.board.peek())
             or any(getattr(info, "known", False) for info in state.stick_ports.peek()))
    )
    items = [
        Action("Настройки", lambda: open_page("settings"), primary=True,
               identifier="settings", category="Основное"),
        Action("Обновить сети", request_rescan, enabled=not state.scanning.peek(),
               identifier="refresh", category="Основное"),
        Action("Найденные ключи", loot_view.open_loot,
               identifier="loot", category="Основное"),
    ]
    if board_ready:
        items.append(Action("Захваты с платы", board_captures.browse, enabled=True,
                            identifier="board_captures", category="Источники"))
    if (state.last_result.peek() or state.result.peek()) is not None:
        items.append(Action("Последний результат", commands.show_last_result,
                            identifier="last_result", category="Переходы"))
    if profiles.HISTORY_ENABLED:
        items.append(Action("Ключи Windows", saved_boot,
                            identifier="saved", category="Основное"))
    items.append(Action("Выход", quit_app, danger=True,
                        identifier="quit", category="Основное"))
    return items


def open_home_menu() -> None:
    """Open the compact popup menu for Settings / Refresh / Exit."""
    dialogs.open_select("Меню", home_actions(), searchable=False)


def scan_actions() -> list[Action]:
    """Command registry actions for the main screen (used by commands.available)."""
    return [
        Action("Отчёт", open_audit, primary=True,
               enabled=state.selected_network() is not None, category="Основное"),
        Action("Поиск сетей", focus_search, category="Список и поиск"),
        Action("Сбросить поиск", lambda: set_query(""),
               enabled=bool(state.scan_query.peek()), category="Список и поиск"),
        *home_actions(),
    ]


def _move_pos(delta: int) -> None:
    items = filtered_networks()
    if not items:
        state.selected.set(-1)
        return
    current = state.selected.peek()
    pos = next((j for j, (i, _) in enumerate(items) if i == current), 0)
    target = max(0, min(len(items) - 1, pos + delta))
    state.selected.set(items[target][0])
    state.scan_notice.set("")


def _on_scroll(event) -> None:
    event.stop_propagation()
    direction = getattr(event, "scroll_direction", "")
    if direction not in ("up", "down") or not filtered_networks():
        return
    controls.set_focus("home", "list")
    delta = max(1, abs(getattr(event, "scroll_delta", 1))) * 3
    _move_pos(delta if direction == "down" else -delta)


def _on_paste(event) -> None:
    if state.phase.peek() != "scan":
        return
    if controls.peek_focus("home", ["list", "search"], default="list") != "search":
        return
    query, cursor = state.scan_query.peek(), state.scan_query_cursor.peek()
    value = getattr(event, "text", "")
    value = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    value = value.replace("\r", "").replace("\n", "")
    set_query(query[:cursor] + value + query[cursor:])
    state.scan_query_cursor.set(min(160, cursor + len(value)))
    event.stop_propagation()


def _on_key(event) -> None:
    phase = state.phase.peek()
    if is_ctrl(event):
        return
    if phase == "spectrum":
        spectrum_widget.handle_key(event)
        return
    if phase == "saved":
        saved_view.handle_key(event)
        return
    if phase == "loot":
        loot_view.handle_key(event)
        return
    if phase != "scan":
        return
    event.stop_propagation()
    key = key_of(event)
    focus = controls.peek_focus("home", ["list", "search"], default="list")

    if focus == "search":
        if key in controls.ESCAPE or controls.is_tab(event) or key in ("enter", "return"):
            controls.set_focus("home", "list")
            return
        if key in ("up", "down", "pageup", "pagedown"):
            controls.set_focus("home", "list")
            page = controls.list_page("home")
            delta = {"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key]
            _move_pos(delta * getattr(event, "repeat_count", 1))
            return
        query, cursor = state.scan_query.peek(), state.scan_query_cursor.peek()
        if key in ("left", "right", "home", "end"):
            state.scan_query_cursor.set({
                "left": max(0, cursor - 1),
                "right": min(len(query), cursor + 1),
                "home": 0,
                "end": len(query),
            }[key])
        elif key in ("backspace", "delete"):
            if key == "backspace" and cursor:
                set_query(query[:cursor - 1] + query[cursor:])
                state.scan_query_cursor.set(cursor - 1)
            elif key == "delete":
                set_query(query[:cursor] + query[cursor + 1:])
                state.scan_query_cursor.set(cursor)
        elif not any(getattr(event, flag, False) for flag in ("ctrl", "alt", "meta")):
            raw = getattr(event, "sequence", "") or key
            raw = " " if raw == "space" else raw
            if len(raw) == 1 and raw.isprintable():
                set_query(query[:cursor] + raw + query[cursor:])
                state.scan_query_cursor.set(min(160, cursor + 1))
        return

    if key in controls.ESCAPE or controls.is_tab(event) or key == "m":
        open_home_menu()
    elif key == "/":
        focus_search()
    elif key == "s":
        open_page("settings")
    elif key == "r":
        request_rescan()
    elif key == "o":
        state.sort_mode.set(filters.cycle_sort(state.sort_mode.peek()))
        ensure_selection()
    elif key == "f":
        state.filter_mode.set(filters.cycle_filter(state.filter_mode.peek()))
        ensure_selection()
    elif key == "l":
        loot_view.open_loot()
    elif key == "n" and spectrum_widget.is_present():
        refresh_spectrum()
    elif key == "d" and spectrum_widget.is_present():
        deauth_busiest_channel()
    elif key in ("up", "down", "pageup", "pagedown"):
        page = controls.list_page("home")
        delta = {"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key]
        _move_pos(delta * getattr(event, "repeat_count", 1))
    elif key in ("home", "end"):
        items = filtered_networks()
        if items:
            state.selected.set(items[0][0] if key == "home" else items[-1][0])
    elif key in ("enter", "return", "right"):
        open_audit()


def _widths(width: int) -> dict[str, int]:
    available = max(20, width - 4)
    # auth >= 10 ensures "Открытая" always has a visual gap before "Устр."
    widths = {"mark": 2, "signal": 11, "chan": 0, "bssid": 0, "enc": 0, "auth": 10, "clients": 5}
    if available >= 68:
        widths["chan"] = 5
    if available >= 82:
        widths["bssid"] = 18
    if available >= 98:
        widths["enc"] = 8
    widths["ssid"] = max(8, available - sum(v for k, v in widths.items() if k != "ssid") - 1)
    return widths


@component
def HomePage() -> Box:
    terminal_width, height = use_terminal_dimensions()
    width = min(terminal_width, MAX_WORKSPACE_WIDTH)
    phase = state.phase()
    use_keyboard(_on_key)
    use_paste(_on_paste)

    if phase == "spectrum":
        for sig in (state.spectrum_levels, state.spectrum_busiest,
                    state.spectrum_scanning, state.spectrum_deauthing,
                    state.spectrum_status, state.control_focus):
            sig()
        title, context, body, hint = spectrum_widget.render_expanded(width, height)
        return workspace(
            workspace_header(title, context, width=width),
            *body,
            workspace_footer(width=width, hint=hint),
            width=terminal_width, height=height,
        )
    if phase == "saved":
        for sig in (state.saved, state.saved_loading, state.saved_error,
                    state.saved_selected, state.revealed_secret, state.control_focus):
            sig()
        title, context, body, hint = saved_view.render(width, height)
        return workspace(
            workspace_header(title, context, width=width),
            *body,
            workspace_footer(width=width, hint=hint),
            width=terminal_width, height=height,
        )
    if phase == "loot":
        for sig in (state.loot_entries, state.loot_selected, state.loot_notice,
                    state.loot_captures_count, state.revealed_secret, state.control_focus):
            sig()
        title, context, body, hint = loot_view.render(width, height)
        return workspace(
            workspace_header(title, context, width=width),
            *body,
            workspace_footer(width=width, hint=hint),
            width=terminal_width, height=height,
        )

    # Scoped subscriptions strictly for the Главная network list view.
    nets = state.networks()
    selected = state.selected()
    query = state.scan_query()
    state.scan_query_cursor()
    sort_mode = state.sort_mode()
    filter_mode = state.filter_mode()
    live_clients_scanning = state.live_clients_scanning()
    state.live_clients()
    scanning, error, notice = state.scanning(), state.scan_error(), state.scan_notice()
    busy_refresh = bool(scanning or live_clients_scanning)
    tick = state.tick() if busy_refresh else 0
    spin = spinner_frame(tick)
    state.board()
    caps = state.board_caps()
    state.adapter()
    state.install_state()
    state.install_progress()
    state.nrf24_present()
    state.spectrum_levels()
    state.spectrum_busiest()
    state.spectrum_scanning()
    state.spectrum_deauthing()

    items = filtered_networks()
    focus = controls.focused("home", ["list", "search"], default="list")
    list_active = focus == "list"
    inner = max(8, width - 4)

    show_nrf = spectrum_widget.is_present()
    nrf_on_right = show_nrf and width >= 76
    nrf_below = show_nrf and not nrf_on_right
    show_bruce_banner = caps is not None and (
        caps.is_stock_bruce
        or (caps.status == "outdated_toolkit" and state.form_values.peek().get("scan_source") == "stick")
    )
    banner_h = 1 if show_bruce_banner else 0
    show_search = height >= 14
    search_h = 1 if show_search else 0
    refresh_h = 1 if busy_refresh else 0
    notice_h = 1 if notice else 0
    nrf_below_h = 1 if nrf_below else 0
    # Full screen space goes to the network list — no bottom button rows!
    list_height = max(3, height - 3 - search_h - refresh_h - notice_h - banner_h - nrf_below_h - 1)
    room = max(1, list_height - 3)
    controls.list_page("home", room)

    list_width = (width - spectrum_widget.SIDE_PANEL_WIDTH) if nrf_on_right else width
    list_inner = max(8, list_width - 4)
    selected_pos = next((j for j, (i, _) in enumerate(items) if i == selected), 0)
    token = (list_width, height, id(nets), query, sort_mode, filter_mode)
    start, indices = motion.window("home", len(items), room, selected_pos, token=token)

    widths = _widths(list_width)
    head = [col("", widths["mark"]), col("Сеть", widths["ssid"]), col("Сигнал", widths["signal"])]
    if widths["chan"]:
        head.append(col("Кан.", widths["chan"]))
    if widths["bssid"]:
        head.append(col("BSSID", widths["bssid"]))
    if widths["enc"]:
        head.append(col("Шифр", widths["enc"]))
    head.extend([col("Защита", widths["auth"]), col("Устр.", widths["clients"])])
    rows = [Row(*head, height=1, flex_shrink=0)]

    for pos in indices:
        index, net = items[pos]
        chosen = index == selected
        meter, meter_color = signal_bar(net.signal)
        count, count_color = _clients(net)

        def choose(*_, at=index):
            controls.set_focus("home", "list")
            state.selected.set(at)
            open_audit()

        cells = [
            col("›" if chosen and list_active else "•" if chosen else "", widths["mark"], fg=ACCENT),
            col(truncate(net.label, max(4, widths["ssid"] - 1)), widths["ssid"],
                fg=ACCENT if chosen and list_active else TEXT_PRIMARY, bold=chosen),
            col(f"{meter} {net.signal}%", widths["signal"], fg=meter_color),
        ]
        if widths["chan"]:
            cells.append(col(str(net.channel or "—"), widths["chan"], fg=TEXT_SECONDARY))
        if widths["bssid"]:
            cells.append(col(net.bssid, widths["bssid"], fg=TEXT_SECONDARY))
        if widths["enc"]:
            cells.append(col(net.protection or "—", widths["enc"], fg=TEXT_SECONDARY))
        cells.extend([
            col(truncate(_security(net), widths["auth"] - 1), widths["auth"], fg=auth_color(net.auth)),
            col(count, widths["clients"], fg=count_color),
        ])
        rows.append(motion.paint(
            Row(*cells, height=1, flex_shrink=0, on_mouse_down=click_handler(choose)),
            "home", selected_pos, pos, token=token, focused=list_active, zebra=True))

    if not items:
        if error:
            rows = [text_line("Не удалось найти сети", list_inner, color=ERROR, bold=True)]
            rows += [text_line(line, list_inner, color=WARNING) for line in error.splitlines()[:2]]
        elif scanning:
            rows = [text_line("Сканирую эфир…", list_inner, color=ACCENT),
                    text_line("Список появится сам", list_inner)]
        elif query:
            rows = [text_line("Нет совпадений", list_inner, color=WARNING),
                    text_line("Измените запрос или очистите поиск", list_inner)]
        else:
            rows = [text_line("Сети не найдены", list_inner, color=WARNING),
                    text_line("R — повторить поиск · Esc — меню", list_inner)]

    badge = filters.active_badge(sort_mode, filter_mode)
    list_title = (
        f"Сети ({len(items)})"
        + (f" из {len(nets)}" if query or filter_mode != "all" else "")
        + badge
    )
    listing = list_viewport(
        list_title, *rows, height=list_height, focused=list_active,
        scroll=(len(items), room, start) if items else None,
        border_style="rounded",
        on_focus=lambda: controls.set_focus("home", "list"),
        on_scroll=_on_scroll,
    )

    body: list = []
    if show_search:
        menu_label = "[Меню]"
        menu_w = len(menu_label)
        search_w = max(8, inner - 10 - menu_w - 1)
        search_val = (edit_preview(query, state.scan_query_cursor.peek(), search_w)
                      if focus == "search" else (query or "SSID, BSSID, защита…"))
        body.append(Row(
            col("/ Поиск", 10, fg=ACCENT if focus == "search" else TEXT_SECONDARY),
            col(search_val, search_w,
                fg=TEXT_PRIMARY if query or focus == "search" else TEXT_SECONDARY),
            col(" ", 1),
            col(menu_label, menu_w, fg=ACCENT,
                on_mouse_down=click_handler(lambda *_: open_home_menu())),
            height=1, flex_shrink=0, padding_x=2, on_mouse_down=click_handler(focus_search),
        ))

    if busy_refresh:
        if scanning:
            if width >= 52:
                bar_w = min(34, max(10, inner - 26))
                seg_w = max(4, bar_w // 4)
                travel = max(1, bar_w - seg_w + 1)
                pos = tick % (travel * 2 - 2) if travel > 1 else 0
                if pos >= travel:
                    pos = (travel * 2 - 2) - pos
                pulse = ("░" * pos) + ("█" * seg_w) + ("░" * max(0, bar_w - pos - seg_w))
                refresh_text = f"{spin} Обновление сетей  {pulse}"
            else:
                refresh_text = f"{spin} Обновление сетей…"
        elif isinstance(live_clients_scanning, str) and "/" in live_clients_scanning:
            cur_s, _, total_s = live_clients_scanning.partition("/")
            try:
                cur_n, total_n = int(cur_s), max(1, int(total_s))
                pct = cur_n / total_n * 100.0
                if width >= 52:
                    bar_w = min(38, max(12, inner - 28))
                    bar = progress_bar(pct, width=bar_w)
                    refresh_text = f"{spin} Устройства {cur_n}/{total_n}  {bar}"
                else:
                    refresh_text = f"{spin} Устройства {cur_n}/{total_n}  {int(pct)}%"
            except ValueError:
                refresh_text = f"{spin} Определение устройств…"
        else:
            refresh_text = f"{spin} Определение устройств…"
        body.append(Box(text_line(refresh_text, inner, color=ACCENT, bold=True),
                        padding_x=2, height=1, flex_shrink=0))

    if nrf_on_right:
        body.append(Row(
            Box(listing, width=list_width, height=list_height, flex_shrink=0),
            spectrum_widget.render_side_panel(list_height),
            height=list_height, flex_shrink=0,
        ))
    else:
        body.append(listing)

    if nrf_below:
        body.append(spectrum_widget.render_compact(width))
    if notice:
        body.append(Box(text_line(notice, inner, color=WARNING),
                        padding_x=2, height=1, flex_shrink=0))
    if show_bruce_banner:
        banner_text = (
            "[!] Подключён обычный Bruce — нажмите для прошивки (Настройки → Стик)"
            if caps.is_stock_bruce else
            "[!] Прошивка стика устарела (нет wtscan) — обновите (Настройки → Стик)"
        )
        body.append(Box(
            text_line(banner_text, inner, color=WARNING, bold=True),
            padding_x=2, height=1, flex_shrink=0,
            on_mouse_down=click_handler(lambda *_: open_settings("stick")),
        ))
    body.append(Box(flex_grow=1))

    adapter = state.adapter.peek()
    parts = [f"стик {stick_status()}"]
    parts.append("Сканирую…" if scanning else f"{len(nets)} сетей" if nets else "Сеть не найдена")
    if adapter and width >= 70:
        parts.append(getattr(adapter, "description", ""))
    if state.install_state.peek() == "working":
        progress = state.install_progress.peek()
        parts.append("Установка" + (f" ({progress})" if progress else "…"))
    context = " · ".join(p for p in parts if p)

    if focus == "search":
        hint = "Введите текст · Enter/Esc список · ↑↓ сеть"
    else:
        hint = "↑↓ сеть · Enter открыть · / поиск · O сорт · F фильтр · L ключи · Esc меню"
        if show_nrf:
            hint += " · N скан nRF24 · D deauth"

    return workspace(
        workspace_header("Главная", context, width=width),
        *body,
        workspace_footer(width=width, hint=hint),
        width=terminal_width, height=height,
    )
