"""Persistent user settings that survive a move to another computer.

One JSON file next to the first-run choice (``%LOCALAPPDATA%\\WifiTool`` by
default, ``WIFI_TOOL_STATE_DIR`` for tests). It holds preferences that are about
*this installation* and default audit parameters.

Rules, the same as :mod:`wifi_tool.first_run`:

* **Never raise.** Every caller is a UI path, and a settings file is not worth
  taking a screen down.
* **A missing or broken file means defaults.** A half-written file after a
  killed process is just "nothing chosen yet".
* **``""`` means auto.** An empty board port is not a zero: it is the
  instruction to detect the board by USB id, which is what works on a machine
  the stick has never been plugged into before.
"""
from __future__ import annotations

import json
import threading
from typing import Any

from . import first_run

FILE_NAME = "settings.json"

VALID_MODES = ("rockyou", "quick", "custom", "mask")
VALID_SCAN_SOURCES = ("auto", "stick", "pc")

DEFAULTS: dict[str, Any] = {
    "board_port": "",
    "scan_source": "auto",
    "mode": "rockyou",
    "wordlist": "",
    "mask": "MyHome?d?d",
    "use_rules": False,
    "rules_path": "",
    "runtime": 3600,
    "capture_seconds": 300,
    "board_listen_seconds": 300,
    "deauth": False,
    "finder_sound": True,
    "reveal_secret": False,
}

_lock = threading.RLock()
#: Read once and shared: several UI paths read settings on every menu/frame
#: build, and re-reading the file from the render thread is pointless I/O.
#: Invalidated by :func:`save` and :func:`forget`.
_cache: dict | None = None


def settings_file():
    """Where the settings live. Same per-user directory as the first-run choice."""
    return first_run.state_dir() / FILE_NAME


def load() -> dict:
    """The stored settings, or ``{}``. Never raises."""
    global _cache
    with _lock:
        if _cache is not None:
            return dict(_cache)
        try:
            raw = settings_file().read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, ValueError):
            data = {}
        _cache = data if isinstance(data, dict) else {}
        return dict(_cache)


def save(data: dict) -> bool:
    """Write the settings. Returns False instead of raising on a read-only disk."""
    global _cache
    with _lock:
        try:
            path = settings_file()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                            encoding="utf-8")
            _cache = dict(data)
        except (OSError, ValueError):
            return False
        return True


def get(key: str, default: Any = None) -> Any:
    return load().get(key, default)


def set(key: str, value: Any) -> None:
    """Store one key. A write failure is not worth interrupting anything."""
    data = load()
    data[key] = value
    save(data)


def update(values: dict[str, Any]) -> None:
    """Store multiple keys in one write."""
    data = load()
    data.update(values)
    save(data)


def forget() -> None:
    """Drop every stored setting, so the next launch starts from defaults."""
    global _cache
    with _lock:
        try:
            settings_file().unlink(missing_ok=True)
        except OSError:
            pass
        _cache = {}


def reset_defaults() -> None:
    """Reset all persisted settings back to defaults."""
    forget()


def _safe_int(key: str, *, minimum: int) -> int:
    default = int(DEFAULTS[key])
    raw = get(key, default)
    if isinstance(raw, bool):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def _safe_bool(key: str) -> bool:
    raw = get(key, DEFAULTS[key])
    return bool(raw) if isinstance(raw, (bool, int)) else bool(DEFAULTS[key])


def all_values() -> dict[str, Any]:
    """Return every setting normalized against DEFAULTS."""
    return {
        "board_port": board_port(),
        "scan_source": scan_source(),
        "mode": mode(),
        "wordlist": wordlist(),
        "mask": mask(),
        "use_rules": use_rules(),
        "rules_path": rules_path(),
        "runtime": runtime(),
        "capture_seconds": capture_seconds(),
        "board_listen_seconds": board_listen_seconds(),
        "deauth": deauth(),
        "finder_sound": finder_sound(),
        "reveal_secret": reveal_secret(),
    }


#: The serial port chosen for the stick, or "" for automatic detection.
def board_port() -> str:
    return str(get("board_port", DEFAULTS["board_port"]) or "")


def set_board_port(port: str) -> None:
    set("board_port", (port or "").strip())


def scan_source() -> str:
    value = str(get("scan_source", DEFAULTS["scan_source"]) or DEFAULTS["scan_source"])
    return value if value in VALID_SCAN_SOURCES else str(DEFAULTS["scan_source"])


def set_scan_source(value: str) -> None:
    if value in VALID_SCAN_SOURCES:
        set("scan_source", value)


def mode() -> str:
    value = str(get("mode", DEFAULTS["mode"]) or DEFAULTS["mode"])
    return value if value in VALID_MODES else str(DEFAULTS["mode"])


def set_mode(value: str) -> None:
    if value in VALID_MODES:
        set("mode", value)


def wordlist() -> str:
    return str(get("wordlist", DEFAULTS["wordlist"]) or "")


def set_wordlist(value: str) -> None:
    set("wordlist", (value or "").strip())


def mask() -> str:
    return str(get("mask", DEFAULTS["mask"]) or "")


def set_mask(value: str) -> None:
    set("mask", (value or "").strip())


def use_rules() -> bool:
    return _safe_bool("use_rules")


def set_use_rules(value: bool) -> None:
    set("use_rules", bool(value))


def rules_path() -> str:
    return str(get("rules_path", DEFAULTS["rules_path"]) or "")


def set_rules_path(value: str) -> None:
    set("rules_path", (value or "").strip())


def runtime() -> int:
    return _safe_int("runtime", minimum=1)


def set_runtime(value: int) -> None:
    if int(value) > 0:
        set("runtime", int(value))


def capture_seconds() -> int:
    return _safe_int("capture_seconds", minimum=10)


def set_capture_seconds(value: int) -> None:
    if int(value) >= 10:
        set("capture_seconds", int(value))


def board_listen_seconds() -> int:
    return _safe_int("board_listen_seconds", minimum=10)


def set_board_listen_seconds(value: int) -> None:
    if int(value) >= 10:
        set("board_listen_seconds", int(value))


def deauth() -> bool:
    return _safe_bool("deauth")


def set_deauth(value: bool) -> None:
    set("deauth", bool(value))


def finder_sound() -> bool:
    return _safe_bool("finder_sound")


def set_finder_sound(value: bool) -> None:
    set("finder_sound", bool(value))


def reveal_secret() -> bool:
    return _safe_bool("reveal_secret")


def set_reveal_secret(value: bool) -> None:
    set("reveal_secret", bool(value))
