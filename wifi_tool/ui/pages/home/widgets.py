"""Extensible widget registry for the Главная screen.

Future modules register a :class:`HomeWidget` here to appear cleanly in the
compact strip beneath the network list without touching the main screen layout.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from opentui import Box


@dataclass(frozen=True)
class HomeWidget:
    """One pluggable widget on Главная."""

    id: str
    title: str
    is_visible: Callable[[], bool]
    render_compact: Callable[[int], Box]
    open_expanded: Callable[[], None] | None = None


_REGISTRY: list[HomeWidget] = []


def register_widget(widget: HomeWidget) -> None:
    """Register (or replace by id) a widget for Главная."""
    global _REGISTRY
    _REGISTRY = [existing for existing in _REGISTRY if existing.id != widget.id]
    _REGISTRY.append(widget)


def registered_widgets() -> list[HomeWidget]:
    return list(_REGISTRY)


def visible_widgets() -> list[HomeWidget]:
    return [widget for widget in _REGISTRY if widget.is_visible()]


def render_compact_strip(width: int) -> list[Box]:
    """Render all currently visible compact widgets as 1-row boxes."""
    return [widget.render_compact(width) for widget in visible_widgets()]
