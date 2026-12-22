"""Сеть: everything about one network and every operation done to it."""
from __future__ import annotations

from opentui import Box, component
from opentui.hooks import use_keyboard, use_terminal_dimensions

from ... import forms, state
from ...actions import is_ctrl
from ...theme import MAX_WORKSPACE_WIDTH
from ...widgets import workspace, workspace_footer, workspace_header
from ..common import file_picker_view
from . import finder, overview, result, running, targets


def _on_key(event) -> None:
    if is_ctrl(event):
        return
    phase = state.phase.peek()
    if phase == "file_picker":
        forms.picker_key(event)
    elif phase == "capture_targets":
        targets.handle_key(event)
    elif phase == "crack":
        running.handle_key(event)
    elif phase == "result":
        result.handle_key(event)
    elif phase == "finder":
        finder.handle_key(event)
    else:
        overview.handle_key(event)


def _subscribe_phase(phase: str) -> None:
    """Subscribe only to signals used by the active Сеть subview."""
    state.control_focus()
    if phase == "file_picker":
        for sig in (state.file_entries, state.file_selected,
                    state.file_directory, state.file_error):
            sig()
    elif phase == "capture_targets":
        for sig in (state.capture_targets, state.capture_selected):
            sig()
    elif phase == "crack":
        for sig in (
            state.progress, state.progress_known, state.run_speed, state.run_eta,
            state.status, state.current_activity, state.stage, state.run_stages,
            state.capture_left, state.capture_total, state.capture_bytes,
            state.capture_found, state.capture_clients, state.capture_eapol,
            state.tick, state.elapsed, state.run_source, state.board_deadline,
            state.cancelled, state.log, state.log_scroll,
        ):
            sig()
    elif phase == "result":
        for sig in (
            state.revealed_secret, state.install_state, state.log,
            state.log_scroll, state.network_details_open, state.readiness,
        ):
            sig()
    elif phase == "finder":
        for sig in (
            state.finder_devices, state.finder_selected, state.finder_channel,
            state.finder_rssi, state.finder_peak, state.finder_samples,
            state.finder_running, state.finder_scanning, state.finder_scan_started,
            state.finder_status, state.finder_sound,
        ):
            sig()
        if state.finder_scanning.peek():
            state.tick()
    else:
        for sig in (
            state.readiness, state.board, state.board_caps, state.stick_ports,
            state.audit_has_key, state.live_clients,
            state.network_details_open,
        ):
            sig()


@component
def NetworkPage() -> Box:
    terminal_width, height = use_terminal_dimensions()
    width = min(terminal_width, MAX_WORKSPACE_WIDTH)
    phase = state.phase()
    current_result = state.result()
    net = (state.audit_network() or state.cracking_network()
           or (current_result.network if current_result is not None else None))
    _subscribe_phase(phase)
    use_keyboard(_on_key)

    context = net.label if net else ""
    if phase == "file_picker":
        title = "Сеть · файл захвата"
        context = state.file_directory.peek()
        body, hint = file_picker_view(width, height)
    elif phase == "capture_targets":
        title = "Сеть · из файла"
        context = state.capture_source.peek() or context
        body, hint = targets.render(width, height)
    elif phase == "crack":
        title = "Сеть · выполнение"
        body, hint = running.render(width, height)
    elif phase == "result":
        title = "Сеть · результат"
        body, hint = result.render(width, height)
    elif phase == "finder":
        title = "Сеть · пеленг цели"
        context, body, hint = finder.render(width, height)
    else:
        title = "Сеть"
        body, hint = overview.render(net, width, height)

    return workspace(
        workspace_header(title, context, width=width),
        *body,
        workspace_footer(width=width, hint=hint),
        width=terminal_width, height=height,
    )
