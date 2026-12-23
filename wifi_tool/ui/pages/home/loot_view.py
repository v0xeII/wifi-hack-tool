"""Cracked keys & local captures loot view rendered inside Главная (phase='loot')."""
from __future__ import annotations

from pathlib import Path

from opentui import Box, Column, Row, Text, click_handler

from .... import capture_store, options, settings
from ....models import Network
from ... import actions as nav
from ... import controls, motion, navigation, state
from ...actions import Action, group_actions, key_of
from ...controller import open_audit
from ...theme import ACCENT, SUCCESS, TEXT_PRIMARY, TEXT_SECONDARY, WARNING
from ...widgets import (action_bar, action_bar_height, col, list_viewport,
                        text_line, truncate, workspace_section, wrap)


def _loot_module():
    try:
        from .... import loot
        return loot
    except Exception:
        return None


def _exporter_module():
    try:
        from .... import exporter
        return exporter
    except Exception:
        return None


def _count_local_captures() -> int:
    try:
        directory = options.ensure_captures_dir()
        if not directory.is_dir():
            return 0
        return sum(
            1 for item in directory.iterdir()
            if item.is_file() and item.suffix.lower() in capture_store.CAPTURE_SUFFIXES
        )
    except OSError:
        return 0


def refresh_loot() -> None:
    """Reload cracked entries and local capture count off the render path."""
    mod = _loot_module()
    entries = []
    notice = ""
    if mod is not None:
        try:
            entries = list(mod.load_entries(include_potfile=True))
        except Exception as exc:
            notice = f"Ошибка чтения ключей: {exc}"
    else:
        notice = "Модуль хранения ключей недоступен"
    state.loot_entries.set(entries)
    state.loot_captures_count.set(_count_local_captures())
    state.loot_selected.set(min(state.loot_selected.peek(), max(0, len(entries) - 1)))
    state.loot_notice.set(notice)


def open_loot() -> None:
    refresh_loot()
    navigation.push("loot")


def back_from_loot() -> None:
    state.loot_notice.set("")
    navigation.back()


def _selected_entry():
    entries = state.loot_entries.peek()
    index = state.loot_selected.peek()
    return entries[index] if 0 <= index < len(entries) else None


def _entry_token(entry) -> tuple[str, str, str, str]:
    return ("loot", getattr(entry, "bssid", ""), getattr(entry, "ssid", ""),
            getattr(entry, "password", ""))


def _is_revealed(entry) -> bool:
    if entry is None or not getattr(entry, "password", ""):
        return False
    token = state.revealed_secret.peek()
    if token == _entry_token(entry):
        return True
    if token == ("loot_hidden", *(_entry_token(entry)[1:])):
        return False
    return bool(settings.reveal_secret())


def _toggle_secret() -> None:
    entry = _selected_entry()
    if entry is None or not getattr(entry, "password", ""):
        return
    if _is_revealed(entry):
        state.revealed_secret.set(("loot_hidden", *(_entry_token(entry)[1:])))
    else:
        state.revealed_secret.set(_entry_token(entry))


def _copy_selected() -> None:
    entry = _selected_entry()
    if entry is None or not getattr(entry, "password", ""):
        return
    exp = _exporter_module()
    if exp is None:
        state.loot_notice.set("Модуль экспорта недоступен")
        return
    try:
        ok, message = exp.copy_to_clipboard(entry.password)
    except Exception as exc:
        ok, message = False, str(exc)
    state.loot_notice.set("Пароль скопирован в буфер" if ok else f"Буфер: {message}")


def _export_all(out_path: Path | None = None) -> None:
    entries = state.loot_entries.peek()
    if not entries:
        state.loot_notice.set("Нет ключей для экспорта")
        return
    exp = _exporter_module()
    if exp is None:
        state.loot_notice.set("Модуль экспорта недоступен")
        return
    target = out_path or Path("loot-report.md")
    try:
        saved = exp.export_loot(entries, target, fmt="md", redact=False)
        state.loot_notice.set(f"Экспортировано: {saved}")
    except Exception as exc:
        state.loot_notice.set(f"Ошибка экспорта: {exc}")


def _open_selected() -> None:
    entry = _selected_entry()
    if entry is None:
        return
    ssid = getattr(entry, "ssid", "") or ""
    bssid = getattr(entry, "bssid", "") or ""
    open_audit(Network(ssid=ssid, bssid=bssid, auth="WPA2-Personal"))


def loot_actions() -> list[Action]:
    entries = state.loot_entries.peek()
    entry = _selected_entry()
    has_pw = bool(entry and getattr(entry, "password", ""))
    revealed = _is_revealed(entry)
    return group_actions([
        Action("Копировать пароль", _copy_selected, primary=True,
               enabled=has_pw, identifier="copy", category="Основное"),
        Action("Скрыть пароль" if revealed else "Показать пароль", _toggle_secret,
               enabled=has_pw, identifier="secret", category="Основное"),
        Action("Экспорт (MD)", _export_all,
               enabled=bool(entries), identifier="export", category="Сведения"),
        Action("Обновить", refresh_loot,
               identifier="refresh", category="Список и поиск"),
    ])


def handle_key(event) -> None:
    if state.phase.peek() != "loot" or nav.is_ctrl(event):
        return
    event.stop_propagation()
    key = key_of(event)
    actions = loot_actions()
    if key in controls.ESCAPE:
        back_from_loot()
        return
    if key == "c":
        _copy_selected()
        return
    if key == "e":
        _export_all()
        return
    if key == "p":
        _toggle_secret()
        return
    if key == "r":
        refresh_loot()
        return
    if controls.handle_action_key(event, "loot", actions,
                                  regions=("list",), default="list", horizontal=True):
        return
    if controls.peek_focus("loot", ["list", *controls.all_action_ids(actions)], default="list") != "list":
        return
    entries = state.loot_entries.peek()
    selected = state.loot_selected.peek()
    if key in ("up", "down", "pageup", "pagedown"):
        page = controls.list_page("loot")
        delta = {"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key]
        state.loot_selected.set(max(0, min(len(entries) - 1, selected + delta * getattr(event, "repeat_count", 1))))
    elif key in ("home", "end"):
        state.loot_selected.set(0 if key == "home" else max(0, len(entries) - 1))
    elif key in nav.CHOOSE:
        _open_selected()


def render(width: int, height: int) -> tuple[str, str, list, str]:
    entries = state.loot_entries()
    captures_count = state.loot_captures_count()
    notice = state.loot_notice()
    state.revealed_secret()
    cursor = max(0, min(state.loot_selected(), len(entries) - 1)) if entries else 0
    inner = max(8, width - 4)
    actions = loot_actions()
    bar_h = action_bar_height(actions, width)
    focus = controls.focused("loot", ["list", *controls.all_action_ids(actions)], default="list")
    list_active = focus == "list"
    context = f"{len(entries)} ключей · локальных захватов: {captures_count}"
    detail_rows: list = []
    scroll = None

    if not entries:
        rows = [text_line("Найденных ключей пока нет", max(8, inner - 2), color=TEXT_SECONDARY)]
        if captures_count:
            rows.append(text_line(
                f"Локальных файлов захвата в captures/: {captures_count}",
                max(8, inner - 2), color=TEXT_SECONDARY,
            ))
    else:
        bssid_w = 18 if width >= 78 else 0
        method_w = 12 if width >= 62 else 0
        pass_w = 16 if width >= 54 else 10
        ssid_w = max(8, inner - 4 - bssid_w - method_w - pass_w)
        headings = width >= 56
        notice_h = 1 if notice else 0
        room = max(1, height - (9 if headings else 8) - bar_h - notice_h)
        controls.list_page("loot", room)
        token = (width, height, id(entries))
        first, indices = motion.window("loot", len(entries), room, cursor, token=token)
        scroll = (len(entries), room, first)
        rows = []
        if headings:
            cells = [col("", 2), col("Сеть", ssid_w)]
            if bssid_w:
                cells.append(col("BSSID", bssid_w))
            if method_w:
                cells.append(col("Метод", method_w))
            cells.append(col("Пароль", pass_w))
            rows.append(Row(*cells, height=1, flex_shrink=0))
        for index in indices:
            entry = entries[index]
            selected = index == cursor
            shown_pw = entry.password if _is_revealed(entry) else ("••••••••" if entry.password else "—")

            def choose(*_, at=index):
                controls.set_focus("loot", "list")
                state.loot_selected.set(at)
                _open_selected()

            cells = [
                col("›" if selected and list_active else "•" if selected else "", 2,
                    fg=ACCENT if list_active else TEXT_SECONDARY),
                col(truncate(entry.ssid or "(скрытая)", max(4, ssid_w - 1)), ssid_w,
                    fg=ACCENT if selected and list_active else TEXT_PRIMARY, bold=selected),
            ]
            if bssid_w:
                cells.append(col(entry.bssid or "—", bssid_w, fg=TEXT_SECONDARY))
            if method_w:
                cells.append(col(truncate(entry.method or entry.source or "—", max(4, method_w - 1)),
                                 method_w, fg=TEXT_SECONDARY))
            cells.append(col(truncate(shown_pw, max(4, pass_w - 1)), pass_w,
                             fg=SUCCESS if entry.password else TEXT_SECONDARY))
            rows.append(motion.paint(
                Row(*cells, height=1, flex_shrink=0, on_mouse_down=click_handler(choose)),
                "loot", cursor, index, token=token, focused=list_active, zebra=True))
        current = entries[cursor]
        pw_text = current.password if _is_revealed(current) else "[скрыто] · P показать · C копировать"
        meta = " · ".join(p for p in (
            f"Пароль: {pw_text}",
            current.method or current.source,
            "подтверждён" if current.verified else "",
        ) if p)
        detail_rows = [
            Text(truncate(line, inner), fg=SUCCESS if current.password else TEXT_SECONDARY,
                 height=1, flex_shrink=0, wrap_mode="none")
            for line in wrap(meta, inner)[:1]
        ]

    if notice:
        color = WARNING if notice.startswith(("Ошибка", "Буфер:", "Нет ", "Модуль")) else SUCCESS
        detail_rows.append(text_line(notice, inner, color=color))

    body = [
        list_viewport("Найденные ключи", *rows, height=len(rows) + 2, focused=list_active,
                      border_style="rounded", scroll=scroll,
                      on_focus=lambda: controls.set_focus("loot", "list")),
        workspace_section("", Column(*detail_rows), height=len(detail_rows), flex_shrink=0)
        if detail_rows else Box(height=0),
        Box(flex_grow=1),
        action_bar("loot", actions, width=width, regions=("list",), default="list"),
    ]
    hint = "↑↓ ключ · C копировать · P пароль · E экспорт · R обновить · Esc назад"
    return "Главная · найденные ключи", context, body, hint
