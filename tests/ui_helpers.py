"""Shared UI test helpers for the three-screen test suite."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from opentui.input.event_loop import TestInputHandler
from opentui.renderer._session import bind_event_loop

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "wpa2_psk_12345678.pcapng"


def native_input(setup):
    """Bind once just like the production terminal, rather than MockInput."""
    handler = TestInputHandler()
    handler.start()
    bind_event_loop(
        setup.renderer,
        SimpleNamespace(input_handler=handler, on_frame=lambda cb: None),
    )
    return handler
