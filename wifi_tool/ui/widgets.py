"""Small reusable presentational components.

Layout notes learned from opentui 0.1.2 and encoded here so screens stay
readable:

* ``Text`` content is **rstripped**, so ``"label".ljust(n)`` does not pad.
  Aligned columns must use fixed-width boxes (``col()``) instead.
* Spacing and separators use fixed-width boxes rather than text padding.
"""
from __future__ import annotations

from opentui import Box, Column, Row, Text, click_handler
from opentui.structs import display_width

from .theme import (ACCENT, ERROR, FOCUS_SURFACE, MAX_WORKSPACE_WIDTH, OUTLINE,
                    SURFACE, TEXT_PRIMARY, TEXT_SECONDARY)
from . import motion


def col(text, width: int, *, fg: str = TEXT_SECONDARY, bold: bool = False, **kwargs) -> Box:
    """A fixed-width text column -- the building block of aligned rows.

    ``flex_shrink=0`` is mandatory on the inner Text: without it a long value is
    allowed to shrink to zero inside a Row, and the leftover glyphs get painted
    over the neighbouring column instead of being clipped.
    """
    return Box(
        Text(str(text), fg=fg, bold=bold, flex_shrink=0, wrap_mode="none"),
        fixed_width=width,
        flex_shrink=0,
        **kwargs,
    )


def truncate(text: str, width: int) -> str:
    """Cut ``text`` to ``width`` display columns, marking the cut with ``…``.

    A banner line that is allowed to wrap costs an extra terminal row, which on a
    short screen is the difference between the key-hint bar being visible and
    being pushed off the bottom. Headline text is truncated instead.
    """
    width = max(0, width)
    if not width:
        return ""
    if display_width(text) <= width:
        return text
    out = ""
    for ch in text:
        if display_width(out + ch) > width - 1:
            break
        out += ch
    return out.rstrip() + "…"


def truncate_middle(text: str, width: int) -> str:
    """Keep both ends of a filename so long shared prefixes remain distinct."""
    width = max(0, width)
    if not width:
        return ""
    if display_width(text) <= width:
        return text
    head_room = (width - 1) // 2
    tail_room = width - 1 - head_room
    head = ""
    for character in text:
        if display_width(head + character) > head_room:
            break
        head += character
    tail = ""
    for character in reversed(text):
        if display_width(character + tail) > tail_room:
            break
        tail = character + tail
    return head + "…" + tail


def wrap(text: str, width: int) -> list[str]:
    """Wrap by terminal cells, including long filenames and CJK names."""
    width = max(1, width)
    lines: list[str] = []
    for paragraph in text.splitlines():
        if not paragraph.strip():
            lines.append("")
            continue
        current = ""
        for word in paragraph.split(" "):
            candidate = f"{current} {word}".strip() if current else word
            if display_width(candidate) <= width:
                current = candidate
                continue
            if current:
                lines.append(current)
            while display_width(word) > width:
                cut = 0
                cells = 0
                for character in word:
                    size = display_width(character)
                    if cells + size > width:
                        break
                    cells += size
                    cut += 1
                # A double-cell glyph cannot fit a one-cell viewport.
                if not cut:
                    word = word[1:]
                    lines.append("…")
                else:
                    lines.append(word[:cut])
                    word = word[cut:]
            current = word
        if current:
            lines.append(current)
    return lines


def spinner_frame(tick: int) -> str:
    frames = ("|", "/", "-", "\\")
    return frames[tick % len(frames)]


# Every screen shares the same compact workspace chrome.
WORKSPACE_HEADER_HEIGHT = 3


def workspace_header(title: str, context: str = "", *, width: int) -> Box:
    from .. import build_stamp

    stamp = f"v{build_stamp()}" if width >= 70 else "WiFi Tool"
    inner = max(8, width - 4)
    return Box(
        Column(
            Row(col(truncate(title, max(4, inner - len(stamp) - 1)),
                    max(4, inner - len(stamp)), fg=TEXT_PRIMARY, bold=True),
                col(stamp, len(stamp), fg=ACCENT)),
            Text(truncate(context, inner), fg=TEXT_SECONDARY, height=1,
                 flex_shrink=0, wrap_mode="none"),
            Text("─" * inner, fg=OUTLINE, height=1, flex_shrink=0, wrap_mode="none"),
        ),
        height=WORKSPACE_HEADER_HEIGHT, padding_x=2, padding_top=0,
        flex_shrink=0, overflow="hidden",
    )


def workspace_section(title: str, *children, **kwargs) -> Box:
    rows = ([Text(title, fg=TEXT_SECONDARY, bold=True, height=1,
                  flex_shrink=0, wrap_mode="none")] if title else [])
    return Box(Column(*rows, *children), padding_x=2,
               overflow="hidden", **kwargs)


def workspace(*children, width: int, height: int) -> Box:
    """Bound secondary workspace width without changing terminal coordinates."""
    return Box(Column(*children, width=min(width, MAX_WORKSPACE_WIDTH), height=height),
               width=width, height=height, align_items="center")


def _scroll_indicator(total: int, room: int, start: int, height: int):
    if total <= room or height < 1:
        return []
    thumb = max(1, round(height * room / total))
    at = round((height - thumb) * max(0, min(start, total - room)) / max(1, total - room))
    return [Box(Column(*[Text("│", fg=ACCENT if at <= i < at + thumb else OUTLINE,
                              bold=at <= i < at + thumb, height=1, flex_shrink=0,
                              wrap_mode="none") for i in range(height)]),
                position="absolute", right=0, top=1, width=1, height=height)]


def list_viewport(title: str, *children, height: int, focused: bool, on_focus=None, on_scroll=None,
                  scroll: tuple[int, int, int] | None = None,
                  border_style: str = "single") -> Box:
    indicator = _scroll_indicator(*scroll, height - 2) if scroll else []
    return Box(Column(*children), *indicator, border=True, border_style=border_style,
               border_color=ACCENT if focused else OUTLINE, title=f" {title} ",
               padding_x=1, height=height, flex_shrink=0, overflow="hidden",
               on_mouse_down=click_handler(on_focus) if on_focus else None,
               on_mouse_scroll=on_scroll)


def _pack_bar_rows(actions, width: int) -> list[list[tuple[int, object, str, int]]]:
    """Pack pill buttons into stable rows so focus changes never reflow lines."""
    inner = max(8, width - 4)
    rows: list[list[tuple[int, object, str, int]]] = []
    current: list[tuple[int, object, str, int]] = []
    used = 0
    for index, action in enumerate(actions):
        label = truncate(action.label, max(4, inner - 4))
        btn_w = min(inner, display_width(label) + 4)
        gap = 1 if current else 0
        if current and used + gap + btn_w > inner:
            rows.append(current)
            current = []
            used = 0
            gap = 0
        current.append((index, action, label, btn_w))
        used += gap + btn_w
    if current:
        rows.append(current)
    return rows


def action_bar_height(actions, width: int) -> int:
    """Return the exact row count needed by :func:`action_bar`."""
    return len(_pack_bar_rows(actions, width)) if actions else 0


def action_bar(screen: str, actions, *, width: int,
               regions: tuple[str, ...] = (), default: str = "",
               active: bool | None = None, on_activate=None) -> Box:
    """Horizontal bar of styled pill buttons (uses theme palette tokens only)."""
    from . import controls

    if not actions:
        return Box(height=0, flex_shrink=0)
    choices = [*regions, *(controls.action_id(action) for action in actions)]
    current = controls.focused(screen, choices, default=default)
    bar_active = (current not in regions) if active is None else active
    packed = _pack_bar_rows(actions, width)
    row_boxes = []
    for row_items in packed:
        cells = []
        for pos, (index, action, label, btn_w) in enumerate(row_items):
            if pos:
                cells.append(col(" ", 1))
            focused = bar_active and controls.action_id(action) == current
            prefix = "› " if focused else "× " if not action.enabled else ""
            text = truncate(f" {prefix}{label} ", btn_w)
            if focused:
                bg = FOCUS_SURFACE
                fg = ERROR if action.danger else ACCENT
                bold = True
            elif not action.enabled:
                bg = None
                fg = TEXT_SECONDARY
                bold = False
            elif action.primary:
                bg = SURFACE
                fg = ERROR if action.danger else ACCENT
                bold = True
            else:
                bg = SURFACE
                fg = ERROR if action.danger else TEXT_PRIMARY
                bold = False

            def _click(*_, item=action):
                if on_activate is not None:
                    on_activate(item)
                controls.activate(screen, item)

            cells.append(Box(
                Text(text, fg=fg, bold=bold, height=1, flex_shrink=0, wrap_mode="none"),
                fixed_width=btn_w,
                height=1,
                flex_shrink=0,
                background_color=bg,
                on_mouse_down=click_handler(_click) if action.enabled else None,
            ))
        row_boxes.append(Row(*cells, height=1, flex_shrink=0))
    return Box(Column(*row_boxes), padding_x=2, height=len(row_boxes),
               flex_shrink=0, overflow="hidden")


def action_panel(screen: str, title: str, actions, *, width: int,
                 room: int | None = None, regions: tuple[str, ...] = (),
                 default: str = "", numbered: bool = True) -> Box:
    """Rounded bordered panel of primary actions with optional [1]..[9] hotkeys."""
    from . import controls

    if not actions:
        return Box(height=0, flex_shrink=0)
    choices = [*regions, *(controls.action_id(action) for action in actions)]
    current = controls.focused(screen, choices, default=default)
    selected = next((i for i, action in enumerate(actions)
                     if controls.action_id(action) == current), 0)
    room = max(1, min(len(actions), room or len(actions)))
    token = (width, tuple(controls.action_id(action) for action in actions))
    start, indices = motion.window("panel:" + screen, len(actions), room, selected, token=token)
    panel_active = current not in regions
    inner = max(8, width - 4)
    num_w = 4 if numbered else 0
    show_desc = inner >= 62 and any(getattr(a, "description", "") for a in actions)
    if show_desc:
        label_w = min(28, max(18, inner // 2))
        desc_w = max(0, inner - 2 - num_w - label_w)
    else:
        label_w = max(6, inner - 2 - num_w)
        desc_w = 0
    rows = []
    for index in indices:
        action = actions[index]
        focused = panel_active and index == selected
        if not action.enabled:
            fg = TEXT_SECONDARY
            num_fg = TEXT_SECONDARY
        elif action.danger:
            fg = ERROR
            num_fg = ERROR
        elif focused:
            fg = ACCENT
            num_fg = ACCENT
        else:
            fg = TEXT_PRIMARY
            num_fg = ACCENT
        mark = "›" if focused else "×" if not action.enabled else ""
        cells = [col(mark, 2, fg=fg)]
        if numbered:
            tag = f"[{index + 1}]" if index < 9 else "   "
            cells.append(col(tag, num_w, fg=num_fg, bold=focused))
        label_text = truncate(action.label, max(4, label_w - 1))
        cells.append(col(label_text, label_w, fg=fg,
                         bold=focused or (action.primary and action.enabled)))
        if desc_w > 0:
            desc_text = truncate(getattr(action, "description", ""), desc_w)
            cells.append(col(desc_text, desc_w, fg=TEXT_SECONDARY))
        rows.append(motion.paint(
            Row(*cells, height=1, flex_shrink=0,
                on_mouse_down=click_handler(lambda *_, item=action: controls.activate(screen, item))),
            "panel:" + screen, selected if panel_active else None,
            index, token=token, focused=panel_active,
        ))
    return Box(
        Column(*rows),
        *_scroll_indicator(len(actions), room, start, room),
        border=True, border_style="rounded",
        border_color=ACCENT if panel_active else OUTLINE,
        title=f" {title} ", padding_x=1,
        height=room + 2, flex_shrink=0, overflow="hidden",
    )


def workspace_footer(*, width: int, hint: str = "Esc/← назад") -> Box:
    inner = max(8, width - 4)
    return Box(
        Text(truncate(hint, inner), fg=TEXT_SECONDARY, height=1, wrap_mode="none"),
        padding_x=2, height=1, flex_shrink=0,
    )


def workspace_log(lines: list[str], width: int, height: int, offset: int,
                  *, focused: bool = False, on_focus=None,
                  border_style: str = "single") -> Box:
    room = max(1, height - 2)
    end = len(lines) - min(max(0, offset), max(0, len(lines) - room))
    start = max(0, end - room)
    start, indices = motion.window("log", len(lines), room, None, target=start,
                                    token=(width, height, hash(tuple(lines))))
    end = min(len(lines), start + room)
    title = "Журнал"
    if lines:
        title += f"  {start + 1}–{end}/{len(lines)}"
    title += " · пауза, End ↓" if offset else " · слежение"
    visible = [Text(truncate(line, max(8, width - 4)),
                    fg=TEXT_PRIMARY if focused else TEXT_SECONDARY,
                    height=1, flex_shrink=0, wrap_mode="none")
               for line in (lines[index] for index in indices)]
    if not visible:
        visible = [Text("Пока пусто", fg=TEXT_SECONDARY, height=1, wrap_mode="none")]
    return Box(Column(*visible), *_scroll_indicator(len(lines), room, start, height - 2),
               border=True, border_style=border_style,
               border_color=ACCENT if focused else OUTLINE,
               title=f" {truncate(title, width - 8)} ", padding_x=1,
               height=height, flex_shrink=0, overflow="hidden",
               on_mouse_down=click_handler(on_focus) if on_focus else None)


def text_line(text: str, width: int, *, color: str = TEXT_SECONDARY, bold: bool = False) -> Text:
    return Text(truncate(text, width), fg=color, bold=bold, height=1,
                flex_shrink=0, wrap_mode="none")


def edit_preview(value: str, cursor: int, width: int) -> str:
    """Scroll an editable value by cells so the insertion cursor stays visible."""
    cursor = max(0, min(cursor, len(value)))
    start = cursor
    while start and display_width(value[start - 1:cursor]) <= max(0, width - 3):
        start -= 1
    # Consolas lacks U+258F; an ASCII cursor works in the Windows console too.
    return truncate(("…" if start else "") + value[start:cursor] + "|" + value[cursor:], width)


def secret_lines(lines: list[str], secret: str, revealed: bool) -> list[str]:
    """Result logs can repeat the recovered value; hide those occurrences too."""
    if not secret or revealed:
        return lines
    return [line.replace(secret, "[скрыто]") for line in lines]
