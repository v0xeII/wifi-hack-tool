"""Help document tab inside Настройки."""
from __future__ import annotations

from opentui import Text

from ... import forms, help_content, motion, state
from ...actions import Action, is_ctrl, key_of
from ...theme import ACCENT, SUCCESS, TEXT_PRIMARY, WARNING
from ...widgets import list_viewport, wrap


def help_actions() -> list[Action]:
    return [
        Action("Страница +", lambda: forms.scroll_help(forms.help_page_step()), category="Основное"),
        Action("Страница −", lambda: forms.scroll_help(-forms.help_page_step()), category="Основное"),
        Action("Закрыть", forms.close_help, category="Переходы"),
    ]


def handle_key(event, on_params, *, on_cycle_tab=None, on_back=None) -> None:
    if is_ctrl(event):
        return
    event.stop_propagation()
    key = key_of(event)
    if key in ("escape", "esc"):
        if state.phase.peek() == "method_help":
            forms.close_help()
        elif on_back is not None:
            on_back()
        else:
            on_params()
        return
    if key in ("left", "right") and on_cycle_tab is not None:
        on_cycle_tab(-1 if key == "left" else 1)
        return
    page = max(1, state.help_page.peek())
    maximum = max(0, state.help_lines.peek() - page)
    current = state.help_scroll.peek()
    if key == "up" and current <= 0:
        state.settings_focus.set("tabs")
        return
    if key in ("up", "down", "pageup", "pagedown"):
        delta = {"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key]
        state.help_scroll.set(max(0, min(maximum, current + delta * getattr(event, "repeat_count", 1))))
    elif key == "home":
        state.help_scroll.set(0)
    elif key == "end":
        state.help_scroll.set(maximum)


def render(width: int, height: int) -> tuple[list, str]:
    colors = {"title": ACCENT, "text": TEXT_PRIMARY, "plus": SUCCESS, "minus": WARNING}
    inner = max(8, width - 4)
    lines = [(line, kind) for text, kind in help_content.document()
             for line in ([text] if not text else [text])]
    wrapped = [(line, kind) for text, kind in lines
               for line in (wrap(text, max(8, inner - 2)) if text else [""])]
    viewport = max(3, height - 5)
    room = max(1, viewport - 2)
    state.help_lines.set(len(wrapped))
    state.help_page.set(room)
    start = min(state.help_scroll.peek(), max(0, len(wrapped) - room))
    start, indices = motion.window("help", len(wrapped), room, None, target=start,
                                   token=(width, height, len(wrapped)))
    visible = [Text(line, fg=colors[kind], bold=kind == "title", height=1,
                    flex_shrink=0, wrap_mode="none")
               for line, kind in (wrapped[i] for i in indices)]
    return [list_viewport("Справка", *visible, height=viewport,
                          focused=state.settings_focus.peek() != "tabs",
                          border_style="rounded",
                          scroll=(len(wrapped), room, start))], "↑↓ прокрутка · ←→ вкладка · Esc назад"
