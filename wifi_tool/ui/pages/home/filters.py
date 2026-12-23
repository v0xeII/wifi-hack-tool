"""Target sorting and quick-filtering helpers for the Главная network list."""
from __future__ import annotations

SORT_MODES: tuple[str, ...] = ("signal", "clients", "channel", "crackable", "ssid")
SORT_LABELS: dict[str, str] = {
    "signal": "сигнал",
    "clients": "клиенты",
    "channel": "канал",
    "crackable": "взлом",
    "ssid": "имя",
}

FILTER_MODES: tuple[str, ...] = ("all", "2.4ghz", "crackable", "clients")
FILTER_LABELS: dict[str, str] = {
    "all": "все",
    "2.4ghz": "2.4 ГГц",
    "crackable": "WPA/WEP",
    "clients": "с клиентами",
}


def normalize_sort(mode: str | None) -> str:
    return mode if mode in SORT_MODES else "signal"


def normalize_filter(mode: str | None) -> str:
    return mode if mode in FILTER_MODES else "all"


def cycle_sort(current: str | None) -> str:
    mode = normalize_sort(current)
    return SORT_MODES[(SORT_MODES.index(mode) + 1) % len(SORT_MODES)]


def cycle_filter(current: str | None) -> str:
    mode = normalize_filter(current)
    return FILTER_MODES[(FILTER_MODES.index(mode) + 1) % len(FILTER_MODES)]


def sort_label(mode: str | None) -> str:
    return SORT_LABELS[normalize_sort(mode)]


def filter_label(mode: str | None) -> str:
    return FILTER_LABELS[normalize_filter(mode)]


def client_count(net, live_clients: dict[str, int] | None) -> int:
    if not live_clients:
        return -1
    key = (getattr(net, "bssid", "") or "").replace(":", "").lower()
    value = live_clients.get(key)
    return int(value) if value is not None else -1


def matches_filter(net, filter_mode: str | None,
                   live_clients: dict[str, int] | None = None) -> bool:
    mode = normalize_filter(filter_mode)
    if mode == "all":
        return True
    if mode == "2.4ghz":
        channel = getattr(net, "channel", 0) or 0
        return 1 <= channel <= 13
    if mode == "crackable":
        return bool(getattr(net, "crackable", False) or getattr(net, "is_wep", False))
    if mode == "clients":
        return client_count(net, live_clients) > 0
    return True


def apply(items: list[tuple[int, object]], *, sort_mode: str = "signal",
          filter_mode: str = "all",
          live_clients: dict[str, int] | None = None) -> list[tuple[int, object]]:
    """Filter and sort ``[(index, Network), ...]`` according to active modes."""
    clients = live_clients or {}
    filtered = [pair for pair in items if matches_filter(pair[1], filter_mode, clients)]
    mode = normalize_sort(sort_mode)
    if mode == "signal":
        return sorted(filtered, key=lambda pair: -(getattr(pair[1], "signal", 0) or 0))
    if mode == "clients":
        return sorted(
            filtered,
            key=lambda pair: (-client_count(pair[1], clients),
                              -(getattr(pair[1], "signal", 0) or 0)),
        )
    if mode == "channel":
        return sorted(
            filtered,
            key=lambda pair: (getattr(pair[1], "channel", 0) or 999,
                              -(getattr(pair[1], "signal", 0) or 0)),
        )
    if mode == "crackable":
        return sorted(
            filtered,
            key=lambda pair: (
                0 if getattr(pair[1], "crackable", False)
                else 1 if getattr(pair[1], "is_wep", False)
                else 2,
                -(getattr(pair[1], "signal", 0) or 0),
            ),
        )
    if mode == "ssid":
        return sorted(
            filtered,
            key=lambda pair: ((getattr(pair[1], "label", "") or "").casefold(),
                              -(getattr(pair[1], "signal", 0) or 0)),
        )
    return filtered


def active_badge(sort_mode: str | None, filter_mode: str | None) -> str:
    """Compact title suffix when non-default filter/sort is active, else ''."""
    s_mode = normalize_sort(sort_mode)
    f_mode = normalize_filter(filter_mode)
    parts: list[str] = []
    if f_mode != "all":
        parts.append(filter_label(f_mode))
    if s_mode != "signal":
        parts.append(f"↓{sort_label(s_mode)}")
    return (" · " + " · ".join(parts)) if parts else ""
