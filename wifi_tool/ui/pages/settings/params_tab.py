"""Parameters tab inside Настройки: every configurable option inline, zero popups."""
from __future__ import annotations

from opentui import Box, Column, Row, Text, click_handler

from opentui.structs import display_width

from ... import controls, forms, help_content, motion, state
from ...actions import Action, group_actions, key_of
from ...theme import (ACCENT, FOCUS_SURFACE, OUTLINE, SUCCESS, SURFACE,
                      TEXT_PRIMARY, TEXT_SECONDARY, WARNING)
from ...widgets import (col, edit_preview, list_viewport, text_line, truncate,
                        truncate_middle, wrap)


def _display(key: str, values: dict) -> str:
    if key == "scan_source":
        return {
            "auto": "Авто (ПК + стик)",
            "stick": "Стик M5StickC",
            "pc": "Адаптер ПК",
        }.get(str(values.get(key, "auto")), "Авто (ПК + стик)")
    if key == "source":
        return "Файл захвата" if values.get(key) == "file" else "Захват сети"
    if key == "mode":
        return forms.MODE_LABELS.get(values.get(key), "RockYou WPA")
    if key == "rules":
        return "Включены" if values.get(key) else "Выключены"
    if key == "deauth":
        return "Включён" if values.get(key) else "Выключен"
    if key == "finder_sound":
        return "Включён" if values.get(key) else "Выключен"
    if key == "reveal_secret":
        return "Открыто" if values.get(key) else "Скрыто"
    if key == "start":
        return "Начать подбор"
    if key == "reset":
        return "Сбросить настройки"
    if key == "back":
        return "Назад"
    return str(values.get(key, ""))


def _compact_problem(problem: str) -> str:
    return problem.split("\n")[0]


def _submit() -> None:
    problem = forms.start_problem()
    if problem:
        state.form_error.set(problem)
    else:
        forms.submit()


def form_actions(blocked: str = "", installing: bool = False) -> list[Action]:
    """Commands for the settings parameters view (used by commands.available)."""
    from ... import controller

    downloading = installing or state.install_state.peek() == "working"
    rows = forms.fields()
    current_kind = rows[min(state.form_focus.peek(), len(rows) - 1)][2]
    return group_actions([
        Action("Начать подбор", _submit, primary=not blocked,
               enabled=not blocked and not downloading,
               description="Идёт установка компонентов." if downloading else blocked,
               category="Основное"),
        Action("Файл", forms.open_picker_current, enabled=not downloading, category="Источники"),
        Action("Очистить поле", forms.clear_current_field,
               enabled=not downloading and current_kind in ("text", "file"),
               category="Настройки"),
        Action("Сбросить настройки", forms.reset_settings, enabled=not downloading,
               category="Настройки"),
        Action("Проверить компоненты", lambda: controller.open_settings("deps"),
               enabled=not downloading, category="Компоненты"),
        Action("Установить компоненты", controller.download_tools,
               enabled=not downloading, category="Компоненты"),
        Action("Справка", forms.open_help, enabled=not downloading, category="Сведения"),
        Action("Назад", forms.go_back, enabled=not downloading, category="Переходы"),
    ])


def _field_row(index: int, key: str, label: str, kind: str, values: dict,
               selected: int, width: int, *, start_enabled: bool = True,
               body_focused: bool = True):
    active = body_focused and index == selected
    inner = max(8, width - 4)

    def paint(row):
        return motion.paint(row, "form", selected if body_focused else None, index,
                            token=(width, tuple(field[0] for field in forms.fields())))

    if kind == "button":
        btn_label = _display(key, values)
        enabled = start_enabled if key == "start" else True

        def click_btn(*_):
            state.settings_focus.set("body")
            forms.focus(index)
            if key == "start" and enabled:
                _submit()
            elif key == "reset":
                forms.reset_settings()
            elif key == "back":
                forms.go_back()

        color = TEXT_SECONDARY if not enabled else ACCENT if active else TEXT_PRIMARY
        return paint(Row(
            col("›" if active else "", 2, fg=ACCENT),
            col(truncate(btn_label, max(8, inner - 2)), max(8, inner - 2),
                fg=color, bold=active),
            height=1, flex_shrink=0,
            on_mouse_down=click_handler(click_btn),
        ))

    label_w = 16 if inner >= 44 else 12
    trail_w = 2 if kind == "file" else 0
    available = max(6, inner - 2 - label_w - trail_w)
    value = _display(key, values)
    if active and kind in ("text", "file"):
        cursor = min(state.form_cursor(), len(value))
        value = edit_preview(value, cursor, available)
    elif kind == "file":
        value = truncate_middle(value, available)
    elif kind == "choice":
        value = f"◀ {value} ▶" if available >= len(value) + 4 else value
    if not value:
        value = {
            "capture": "Выбрать файл",
            "wordlist": "Выбрать словарь",
            "rules_path": "Авто",
            "bssid": "Авто",
        }.get(key, "—")

    def click(*_):
        state.settings_focus.set("body")
        forms.focus(index)
        if kind == "choice":
            forms.toggle(key, 1)
        elif kind == "file":
            forms.open_picker_for(key)

    raw_display = _display(key, values)
    if active and kind == "choice":
        val_color = ACCENT
    elif kind == "choice" and raw_display in ("Включён", "Включены", "Открыто"):
        val_color = SUCCESS
    elif kind == "choice" and raw_display in ("Выключен", "Выключены", "Скрыто"):
        val_color = TEXT_SECONDARY
    else:
        val_color = TEXT_PRIMARY

    cells = [
        col("›" if active else "", 2, fg=ACCENT),
        col(truncate(label, label_w - 1), label_w,
            fg=TEXT_PRIMARY if active else TEXT_SECONDARY),
        col(truncate(value, available), available,
            fg=val_color,
            bold=active,
            background_color=FOCUS_SURFACE if active and state.form_select_all.peek()
            and kind in ("text", "file") else None),
    ]
    if trail_w:
        cells.append(col("›", trail_w, fg=ACCENT))
    return paint(Row(*cells, height=1, flex_shrink=0, on_mouse_down=click_handler(click)))


def _section_divider(title: str, inner: int) -> Box:
    prefix = "── "
    label = f"{title} "
    used = display_width(prefix) + display_width(label)
    tail_len = max(2, inner - used)
    return Row(
        col(prefix, display_width(prefix), fg=OUTLINE),
        col(label, display_width(label), fg=ACCENT, bold=True),
        col("─" * tail_len, tail_len, fg=OUTLINE),
        height=1, flex_shrink=0,
    )


def _build_rows(inner: int, row_width: int, room: int, values: dict, selected: int,
                *, errors: dict[str, str], start_enabled: bool,
                body_focused: bool) -> tuple[list, int, int]:
    fields = forms.fields()
    body: list = []
    positions: dict[int, int] = {}
    groups = {
        "scan_source": "Данные и захват",
        "mode": "Подбор пароля",
        "finder_sound": "Интерфейс",
    }
    for i, (key, label, kind) in enumerate(fields):
        if kind == "button":
            continue
        heading = groups.get(key)
        if heading:
            body.append(_section_divider(heading, inner))
        positions[i] = len(body)
        body.append(_field_row(i, key, label, kind, values, selected, row_width,
                               start_enabled=start_enabled, body_focused=body_focused))
        if key in errors:
            for line in wrap("! " + _compact_problem(errors[key]), inner)[:2]:
                body.append(text_line(line, inner, color=WARNING))
    if room < 1:
        return [], 0, len(body)
    at = positions.get(selected, max(0, len(body) - 1))
    first = max(0, min(at - max(1, room // 2), max(0, len(body) - room)))
    visible = body[first:first + room]
    return visible, first, len(body)


def _button_bar(rows: list, selected: int, width: int, *,
                start_enabled: bool, body_focused: bool) -> Box:
    """Styled bottom action bar synchronized with ``state.form_focus``."""
    btn_indices = [(i, key) for i, (key, _, kind) in enumerate(rows) if kind == "button"]
    if not btn_indices:
        return Box(height=0, flex_shrink=0)
    inner = max(8, width - 4)
    cells = []
    for pos, (index, key) in enumerate(btn_indices):
        if pos:
            cells.append(col(" ", 1))
        label = _display(key, {})
        enabled = start_enabled if key == "start" else True
        active = body_focused and index == selected
        prefix = "› " if active else "× " if not enabled else ""
        text = f" {prefix}{label} "
        btn_w = min(inner, display_width(label) + 4)
        text = truncate(text, btn_w)
        if active:
            bg = FOCUS_SURFACE
            fg = ACCENT if enabled else TEXT_SECONDARY
            bold = True
        elif not enabled:
            bg = None
            fg = TEXT_SECONDARY
            bold = False
        elif key == "start":
            bg = SURFACE
            fg = ACCENT
            bold = True
        else:
            bg = SURFACE
            fg = TEXT_PRIMARY
            bold = False

        def click_btn(*_, idx=index, k=key, en=enabled):
            state.settings_focus.set("body")
            forms.focus(idx)
            if k == "start" and en:
                _submit()
            elif k == "reset":
                forms.reset_settings()
            elif k == "back":
                forms.go_back()

        cells.append(Box(
            Text(text, fg=fg, bold=bold, height=1, flex_shrink=0, wrap_mode="none"),
            fixed_width=btn_w, height=1, flex_shrink=0,
            background_color=bg,
            on_mouse_down=click_handler(click_btn),
        ))
    return Box(Row(*cells, height=1, flex_shrink=0),
               padding_x=2, height=1, flex_shrink=0, overflow="hidden")


def handle_key(event, *, on_cycle_tab=None) -> None:
    if state.phase.peek() != "crack_form":
        return
    event.stop_propagation()
    key = key_of(event)
    if state.install_state.peek() == "working":
        if key in controls.ESCAPE:
            forms.go_back()
        return
    rows = forms.fields()
    index = min(state.form_focus.peek(), len(rows) - 1)
    field, _, kind = rows[index]
    if key in controls.ESCAPE:
        forms.go_back()
    elif key == "up" and index == 0:
        state.settings_focus.set("tabs")
    elif key in ("left", "right") and kind == "choice":
        forms.toggle(field, -1 if key == "left" else 1)
    elif key in ("left", "right") and kind == "button":
        btn_indices = [i for i, (_, _, k) in enumerate(rows) if k == "button"]
        if index in btn_indices and len(btn_indices) > 1:
            pos = btn_indices.index(index)
            delta = -1 if key == "left" else 1
            forms.focus(btn_indices[(pos + delta) % len(btn_indices)])
        elif on_cycle_tab is not None:
            on_cycle_tab(-1 if key == "left" else 1)
    elif key in ("enter", "return"):
        if kind == "choice":
            forms.toggle(field, 1)
        elif kind == "file":
            forms.open_picker_for(field)
        elif kind == "button":
            if field == "reset":
                forms.reset_settings()
            elif field == "back":
                forms.go_back()
            else:
                _submit()
        else:
            forms.focus((index + 1) % len(rows))
    else:
        forms.on_key(event)


def render(width: int, height: int) -> tuple[list, str]:
    values = state.form_values.peek()
    selected = min(state.form_focus.peek(), len(forms.fields()) - 1)
    readiness = state.readiness.peek()
    error = state.form_error.peek()
    # Compute field errors ONCE per frame instead of re-validating multiple times.
    errors = forms.field_errors()
    problem = next(iter(errors.values()), "")
    installing = state.install_state.peek() == "working"
    start_enabled = not problem and not installing
    body_focused = state.settings_focus.peek() != "tabs"
    inner = max(8, width - 4)

    # Reserve: header(3) + tabs(1) + border(2) + status(1) + buttons(1) + footer(1) = 9
    all_fields = forms.fields()
    room = max(1, height - 9)
    wide = width >= 120
    form_width = width - 40 if wide else width
    card_inner = max(8, form_width - 4)
    rows, first, total = _build_rows(card_inner, form_width, room, values, selected,
                                     errors=errors, start_enabled=start_enabled,
                                     body_focused=body_focused)
    viewport_h = min(room, max(1, len(rows))) + 2
    scroll_info = (total, room, first) if total > room else None
    params_card = Box(
        list_viewport(
            "Параметры", *rows, height=viewport_h,
            focused=body_focused, border_style="rounded",
            scroll=scroll_info,
            on_focus=lambda: state.settings_focus.set("body"),
        ),
        width=form_width, height=viewport_h, flex_shrink=0,
    )

    if wide:
        field_key = all_fields[selected][0]
        info = help_content.contextual_info(field_key, values)
        detail = [text_line(info.title, 34, color=TEXT_PRIMARY, bold=True)]
        detail += [text_line(line, 34) for line in wrap(info.description, 34)]
        detail += [
            text_line("", 34),
            text_line("Плюс: " + info.advantage, 34, color=SUCCESS),
        ]
        detail += [text_line(line, 34, color=WARNING) for line in wrap("Минус: " + info.limitation, 34)[:3]]
        detail_box = Box(
            Column(*detail[:max(1, room)]),
            border=True, border_style="rounded", border_color=OUTLINE,
            title=" Подсказка ", padding_x=1,
            width=38, height=min(viewport_h, max(3, len(detail) + 2)),
            flex_shrink=0, overflow="hidden",
        )
        main_area = Row(params_card, detail_box, flex_shrink=0)
    else:
        main_area = params_card

    if error:
        status_text = _compact_problem(error)
        status_color = WARNING
    elif problem:
        status_text = f"Проверьте параметры ({len(errors)})"
        status_color = WARNING
    else:
        status_text = "Готово к запуску" if readiness else "Компоненты проверятся при запуске"
        status_color = SUCCESS if readiness else TEXT_SECONDARY
    status_line = Box(text_line(status_text, inner, color=status_color),
                      padding_x=2, height=1, flex_shrink=0)

    body = [
        main_area,
        Box(flex_grow=1),
        status_line,
        _button_bar(all_fields, selected, width,
                    start_enabled=start_enabled, body_focused=body_focused),
    ]
    kind = all_fields[selected][2]
    if kind == "choice":
        hint = "↑↓ поле · ←→/Enter изменить · Esc назад"
    elif kind == "file":
        hint = "↑↓ поле · Enter файл · Esc назад"
    elif kind == "button":
        hint = "←→ кнопка · Enter · ↑ к полям · Esc назад"
    else:
        hint = "↑↓ поле · ←→ курсор · Esc назад"
    return body, hint
