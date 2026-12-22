"""Root component: exactly three screens.

Главная is the network list, Сеть is one network with everything done to it,
Настройки is everything configured. Every other view -- a picker, the help, a
running capture, a result -- is drawn inside one of these by its page, and a
dialog is a page under the same header rather than a floating window.

Why the boot task is started by ``main.py`` and not here: OpenTUI blocks while
rendering, so the pipeline lives on its own event loop (see
``wifi_tool.ui.controller``). Mount callbacks are also not flushed by the
headless test harness, and the root must work in every context.
"""
from __future__ import annotations

from copy import copy

from opentui import Box, component
from opentui import hooks
from opentui.hooks import use_keyboard, use_paste, use_renderer, use_terminal_dimensions

from . import commands, controller, dialogs, motion, navigation, state
from .dialogs import DialogLayer
from .pages import HomePage, NetworkPage, SettingsPage
from .theme import CANVAS


def _dispatch_key(event) -> None:
    if getattr(event, "event_type", "press") == "release":
        event.stop_propagation()
        return
    count = getattr(event, "repeat_count", 1)
    # Lists can commit a burst as one cursor movement. Menus and forms retain
    # their per-key wrapping, disabled-item and field-navigation behavior.
    phase = state.phase.peek()
    default = "document" if phase == "method_help" else "list"
    aggregate = not dialogs.active() and phase in {
        "scan", "saved", "file_picker", "capture_targets", "method_help",
        "finder", "spectrum",
    } and state.control_focus.peek().get(phase, default) == default
    if count == 1 or aggregate:
        _route_key(event)
    else:
        for _ in range(count):
            repeated = copy(event)
            repeated.repeat_count = 1
            repeated._propagation_stopped = False
            _route_key(repeated)
        event.stop_propagation()


def _route_key(event) -> None:
    # OpenTUI 0.1.2 snapshots hooks when binding native terminal input. Screens
    # mounted later are absent from that snapshot. Keep one root hook bound
    # throughout the session and forward to the current screen's live hooks.
    if dialogs.handle_key(event) or commands.handle_global(event):
        return
    for handler in hooks.get_keyboard_handlers():
        if getattr(handler, "_original_handler", handler) is _dispatch_key:
            continue
        if event.propagation_stopped:
            break
        handler(event)


def _dispatch_paste(event) -> None:
    if dialogs.handle_paste(event):
        return
    for handler in hooks.get_paste_handlers():
        if handler is _dispatch_paste:
            continue
        if event.propagation_stopped:
            break
        handler(event)
    # Both native input and the headless harness may still hold screen hooks
    # in their outer dispatch snapshot; consume a paste exactly once.
    event.stop_propagation()


@component
def App():
    """Draw one of the three screens."""
    use_keyboard(_dispatch_key)
    use_paste(_dispatch_paste)
    renderer = use_renderer()
    width, height = use_terminal_dimensions()
    # Body, not on_mount: this must happen during tree construction so quit_app
    # always has a renderer to stop.
    controller.bind(renderer)
    motion.bind(renderer)
    state.phase()
    state.picker_origin()
    motion.context((state.phase.peek(), width, height))

    page = navigation.current_page()
    if page == "settings":
        content = SettingsPage()
    elif page == "network":
        content = NetworkPage()
    else:
        content = HomePage()
    children = [content]
    if dialogs.stack():
        children.append(DialogLayer(position="absolute", top=0, left=0,
                                    width=width, height=height, z_index=3000))
    return Box(*children, width=width, height=height, overflow="hidden",
               background_color=CANVAS)
