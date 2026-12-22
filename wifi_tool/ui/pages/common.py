"""Shared pieces of the three screens.

Every screen in the application is one of :data:`wifi_tool.ui.navigation.PAGES`:
``home`` (Главная), ``network`` (Сеть), ``settings`` (Настройки). These helpers
keep all three screens visually identical in style — same colors, spacing,
rounded borders, tab bars, and file picker.
"""
from __future__ import annotations

from pathlib import Path

from opentui import Box, Row, Text, click_handler
from opentui.structs import display_width

from .. import controls, forms, motion, state
from ..theme import (ACCENT, FOCUS_SURFACE, OUTLINE, TEXT_PRIMARY,
                     TEXT_SECONDARY, WARNING)
from ..widgets import col, list_viewport, text_line, truncate, truncate_middle


def section_tabs(tabs: list[tuple[str, str, str]], active_id: str, on_select,
                 width: int, *, focused: bool = False) -> Box:
    """Single-row inline tab bar rendered inside a screen (exact theme palette).

    Each item is ``(tab_id, full_label, short_label)``. Adapts to narrow widths
    so the bar never wraps onto a second row.
    """
    inner = max(8, width - 4)
    use_short = inner < sum(display_width(full) + 4 for _, full, _ in tabs)
    cells = []
    used = 0
    for index, (tab_id, full_label, short_label) in enumerate(tabs):
        label = short_label if use_short else full_label
        active = tab_id == active_id
        if active and focused:
            text = f"‹ {label} ›"
            fg = ACCENT
        else:
            text = f" {label} "
            fg = TEXT_PRIMARY if active else TEXT_SECONDARY
        cell_w = display_width(text)
        remaining = inner - used
        if remaining <= 2:
            break
        if cell_w > remaining:
            text = truncate(text, remaining)
            cell_w = display_width(text)
        cells.append(Box(
            Text(text, fg=fg, bold=active, flex_shrink=0, wrap_mode="none"),
            fixed_width=cell_w,
            height=1,
            flex_shrink=0,
            background_color=FOCUS_SURFACE if active else None,
            on_mouse_down=click_handler(lambda *_, tid=tab_id: on_select(tid)),
        ))
        used += cell_w
        if index < len(tabs) - 1 and inner - used >= 2:
            cells.append(col("│", 1, fg=OUTLINE))
            used += 1
    return Row(*cells, height=1, flex_shrink=0, padding_x=2, overflow="hidden")


def file_picker_view(width: int, height: int) -> tuple[list, str]:
    """Shared inline file picker drawn inside whichever screen opened it."""
    entries = state.file_entries()
    selected = state.file_selected()
    directory_text = state.file_directory()
    error = state.file_error()
    directory = Path(directory_text) if directory_text else Path(".")
    inner = max(8, width - 4)
    room = max(1, height - 7 - (1 if error else 0))
    controls.list_page("file_picker", room)
    token = (width, height, str(directory), id(entries))
    start, indices = motion.window("files", len(entries), room, selected, token=token)
    type_width = 9 if width >= 60 else 0
    name_width = max(8, inner - 4 - type_width)
    rows = []
    for index in indices:
        path = entries[index]
        chosen = index == selected
        name = ".." if index == 0 and path == directory.parent else path.name
        is_dir = path.is_dir()

        def choose(*_, at=index):
            state.file_selected.set(at)
            forms.choose_file()

        cells = [
            col("›" if chosen else "", 2, fg=ACCENT),
            col(truncate_middle((name + "/") if is_dir else name, max(4, name_width - 1)),
                name_width, fg=ACCENT if chosen else TEXT_PRIMARY, bold=chosen),
        ]
        if type_width:
            cells.append(col("папка" if is_dir else (path.suffix or "—"), type_width,
                             fg=TEXT_SECONDARY))
        rows.append(motion.paint(
            Row(*cells, height=1, flex_shrink=0, on_mouse_down=click_handler(choose)),
            "files", selected, index, token=token, focused=True, zebra=True))
    if not rows:
        rows = [text_line("Подходящих файлов нет", max(8, inner - 2))]
    viewport_height = min(room, max(1, len(rows))) + 2
    body: list = [
        list_viewport("Файлы", *rows, height=viewport_height, focused=True,
                      border_style="rounded",
                      scroll=(len(entries), room, start) if entries else None),
    ]
    if error:
        body.append(Box(text_line(error, inner, color=WARNING),
                        padding_x=2, height=1, flex_shrink=0))
    body.append(Box(flex_grow=1))
    return body, "↑↓ файл · Enter выбрать · ← вверх · Esc отмена"
