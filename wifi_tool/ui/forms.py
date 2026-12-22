"""TUI audit form, field editing, and file selection."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from .. import app_dir, settings
from ..options import (CrackOptions, WORDLIST_NAMES, find_quick_wordlist,
                       find_wordlist)
from . import controls, navigation, state
from .actions import CHOOSE
from .help_content import MethodInfo

ROOT = app_dir()

#: The choice that turns waiting into an event. Separate from the rest of the
#: form's options because it is the one that changes what happens to a network
#: that is not this machine.
DEAUTH = MethodInfo(
    "Как дождаться рукопожатия",
    "Пассивно — ждать, пока клиент сам переподключится. С deauth — в эфир "
    "уходит кадр отключения, клиент переподключается сразу, и рукопожатие "
    "попадает в захват за секунды.",
    "Deauth превращает пятиминутное ожидание в десятки секунд.",
    "Все устройства этой сети отвалятся на несколько секунд. Против сети "
    "с 802.11w (Protected Management Frames) не поможет: там клиенты по "
    "замыслу игнорируют такие кадры.",
)
ASSETS_DIR = ROOT / "assets"
#: Shown in the field when nothing is discovered yet, so the label still says
#: what the mode means. Resolution always goes through
#: :func:`~wifi_tool.options.find_wordlist`, never through this name.
ROCKYOU = ASSETS_DIR / "rockyou-wpa.txt"
QUICK = ASSETS_DIR / "probable-wpa.txt"
MODES = ("rockyou", "quick", "custom", "mask")
MODE_LABELS = {"rockyou": "RockYou WPA", "quick": "Быстрый словарь",
               "custom": "Свой словарь", "mask": "Маска"}
FILE_FIELDS = {"capture", "wordlist", "rules_path"}


def _draft_key(network) -> str:
    return (network.bssid or network.ssid) if network else "offline"


def save_draft() -> None:
    drafts = dict(state.form_drafts.peek())
    drafts[_draft_key(state.form_network.peek())] = (
        dict(state.form_values.peek()), state.form_focus.peek(), state.form_cursor.peek(),
        state.form_advanced.peek()
    )
    state.form_drafts.set(drafts)


def open_choice(field: str) -> None:
    """Cycle a choice field inline — no popup dialog."""
    if field == "advanced":
        state.form_advanced.set(not state.form_advanced.peek())
        return
    toggle(field, 1)


def open_form(network=None, *, options: CrackOptions | None = None, capture: str = "") -> None:
    navigation.push("crack_form")
    restore = options is None and not capture
    persisted = settings.all_values()
    if options is None:
        source = "live" if network and not capture else "file"
        mode = persisted["mode"]
        wordlist_str = persisted["wordlist"]
        mask_str = persisted["mask"]
        runtime_str = str(persisted["runtime"])
        use_rules = bool(persisted["use_rules"])
        rules_str = persisted["rules_path"]
        bssid_str = network.bssid if network else ""
        deauth_val = bool(persisted["deauth"])
    else:
        source = "live" if network and not capture else "file"
        mode = "mask" if options.mask else ("custom" if options.wordlist else "rockyou")
        if options.wordlist is not None:
            if options.wordlist == find_wordlist(ASSETS_DIR):
                mode = "rockyou"
            elif options.wordlist == find_quick_wordlist(ASSETS_DIR):
                mode = "quick"
        wordlist_str = str(options.wordlist or "")
        mask_str = options.mask or persisted["mask"] or "MyHome?d?d"
        runtime_str = str(options.runtime)
        use_rules = bool(options.use_rules)
        rules_str = str(options.rules or "")
        bssid_str = options.bssid or (network.bssid if network else "")
        deauth_val = bool(options.deauth)
    state.form_values.set({
        "scan_source": persisted["scan_source"],
        "source": source,
        "capture": capture,
        "capture_seconds": str(persisted["capture_seconds"]),
        "board_listen_seconds": str(persisted["board_listen_seconds"]),
        "deauth": deauth_val,
        "bssid": bssid_str,
        "mode": mode,
        "wordlist": wordlist_str,
        "mask": mask_str,
        "rules": use_rules,
        "rules_path": rules_str,
        "runtime": runtime_str,
        "finder_sound": bool(persisted["finder_sound"]),
        "reveal_secret": bool(persisted["reveal_secret"]),
    })
    state.form_network.set(network)
    state.form_advanced.set(True)
    state.form_focus.set(1 if source == "file" else 0)
    state.form_cursor.set(len(capture))
    state.form_select_all.set(False)
    # Availability is derived from live readiness, never cached as an error.
    state.form_error.set("")
    draft = state.form_drafts.peek().get(_draft_key(network)) if restore else None
    if draft:
        merged = dict(state.form_values.peek())
        merged.update(draft[0])
        state.form_advanced.set(True)
        state.form_values.set(merged)
        state.form_focus.set(min(draft[1], len(fields()) - 1))
        state.form_cursor.set(draft[2])
        state.form_error.set("")


def fields() -> list[tuple[str, str, str]]:
    """Every configurable parameter, directly visible and grouped without popups."""
    values = state.form_values.peek()
    rows = [("scan_source", "Сканирование", "choice"), ("source", "Источник", "choice")]
    if values.get("source") == "file":
        rows.append(("capture", "Захват", "file"))
    rows.append(("capture_seconds", "Захват, сек", "text"))
    rows.append(("board_listen_seconds", "Плата, сек", "text"))
    rows.append(("deauth", "Deauth", "choice"))
    if values.get("source") == "file":
        rows.append(("bssid", "BSSID", "text"))
    rows.append(("mode", "Метод", "choice"))
    if values.get("mode") == "custom":
        rows.append(("wordlist", "Словарь", "file"))
    elif values.get("mode") == "mask":
        rows.append(("mask", "Маска", "text"))
    if values.get("mode") != "mask":
        rows.append(("rules", "Мутации", "choice"))
        if values.get("rules"):
            rows.append(("rules_path", "Правила", "file"))
    rows.append(("runtime", "Лимит, сек", "text"))
    rows.append(("finder_sound", "Звук поиска", "choice"))
    rows.append(("reveal_secret", "Пароль сразу", "choice"))
    rows.append(("start", "Запуск", "button"))
    rows.append(("reset", "Сброс", "button"))
    return rows


def focus(index: int) -> None:
    rows = fields()
    index = max(0, min(len(rows) - 1, index))
    state.form_focus.set(index)
    value = state.form_values.peek().get(rows[index][0], "")
    state.form_cursor.set(len(value) if isinstance(value, str) else 0)
    state.form_select_all.set(False)


def _persist_field(key: str, value) -> None:
    """Persist user preferences into settings.json immediately when valid."""
    if key == "scan_source":
        settings.set_scan_source(str(value))
    elif key == "mode":
        settings.set_mode(str(value))
    elif key == "wordlist":
        settings.set_wordlist(str(value))
    elif key == "mask":
        settings.set_mask(str(value))
    elif key == "rules":
        settings.set_use_rules(bool(value))
    elif key == "rules_path":
        settings.set_rules_path(str(value))
    elif key == "deauth":
        settings.set_deauth(bool(value))
    elif key == "finder_sound":
        settings.set_finder_sound(bool(value))
        state.finder_sound.set(bool(value))
    elif key == "reveal_secret":
        settings.set_reveal_secret(bool(value))
    elif key == "runtime":
        try:
            num = int(str(value).strip())
            if num > 0:
                settings.set_runtime(num)
        except ValueError:
            pass
    elif key == "capture_seconds":
        try:
            num = int(str(value).strip())
            if num >= 10:
                settings.set_capture_seconds(num)
        except ValueError:
            pass
    elif key == "board_listen_seconds":
        try:
            num = int(str(value).strip())
            if num >= 10:
                settings.set_board_listen_seconds(num)
        except ValueError:
            pass


def set_value(key: str, value) -> None:
    if key in ("rules", "rules_path", "bssid") and value:
        state.form_advanced.set(True)
    values = dict(state.form_values.peek())
    values[key] = value
    state.form_values.set(values)
    state.form_error.set("")
    _persist_field(key, value)
    if key in ("mode", "wordlist", "mask", "rules", "rules_path", "runtime", "deauth"):
        try:
            from . import controller
            controller.configure_cracking(_options(values))
        except (ValueError, OSError):
            pass


def reset_settings() -> None:
    """Reset all persisted settings and reload the current form."""
    from . import controller

    settings.reset_defaults()
    controller.configure_cracking(CrackOptions())
    state.form_drafts.set({})
    network = state.form_network.peek()
    capture = state.form_values.peek().get("capture", "")
    persisted = settings.all_values()
    source = "live" if network and not capture else "file"
    state.form_values.set({
        "scan_source": persisted["scan_source"],
        "source": source,
        "capture": capture,
        "capture_seconds": str(persisted["capture_seconds"]),
        "board_listen_seconds": str(persisted["board_listen_seconds"]),
        "deauth": bool(persisted["deauth"]),
        "bssid": network.bssid if network else "",
        "mode": persisted["mode"],
        "wordlist": persisted["wordlist"],
        "mask": persisted["mask"],
        "rules": bool(persisted["use_rules"]),
        "rules_path": persisted["rules_path"],
        "runtime": str(persisted["runtime"]),
        "finder_sound": bool(persisted["finder_sound"]),
        "reveal_secret": bool(persisted["reveal_secret"]),
    })
    state.finder_sound.set(bool(persisted["finder_sound"]))
    state.form_error.set("")
    state.form_focus.set(0)
    state.form_cursor.set(0)
    state.form_select_all.set(False)
    state.push_log("Настройки сброшены к значениям по умолчанию")


def clear_current_field() -> None:
    rows = fields()
    field, _, kind = rows[min(state.form_focus.peek(), len(rows) - 1)]
    if kind in ("text", "file"):
        set_value(field, "")
        state.form_cursor.set(0)
        state.form_select_all.set(False)


def toggle(key: str, direction: int = 1) -> None:
    values = state.form_values.peek()
    if key == "advanced":
        state.form_advanced.set(not state.form_advanced.peek())
    elif key == "scan_source":
        order = ("auto", "stick", "pc")
        current = values.get(key, "auto")
        idx = order.index(current) if current in order else 0
        set_value(key, order[(idx + direction) % len(order)])
    elif key == "source":
        if state.form_network.peek() is not None:
            set_value(key, "live" if values.get(key) == "file" else "file")
    elif key == "mode":
        current = values.get(key, "rockyou")
        idx = MODES.index(current) if current in MODES else 0
        set_value(key, MODES[(idx + direction) % len(MODES)])
    elif key in ("rules", "deauth", "finder_sound", "reveal_secret"):
        set_value(key, not bool(values.get(key)))
    state.form_focus.set(min(state.form_focus.peek(), len(fields()) - 1))


def go_back() -> None:
    """Leave the form for the screen that opened it, keeping edits in memory."""
    navigation.back()


def insert_text(text: str) -> None:
    rows = fields()
    key, _, kind = rows[min(state.form_focus.peek(), len(rows) - 1)]
    if kind not in ("text", "file"):
        return
    # Single-line fields retain casing, Unicode and spaces in pasted paths.
    text = text.replace("\r", "").replace("\n", "")
    if not text:
        return
    old = str(state.form_values.peek().get(key, ""))
    cursor = min(state.form_cursor.peek(), len(old))
    if state.form_select_all.peek():
        old, cursor = "", 0
    set_value(key, (old[:cursor] + text + old[cursor:])[:4096])
    state.form_cursor.set(min(cursor + len(text), 4096))
    state.form_select_all.set(False)


def on_paste(event) -> None:
    if (state.phase.peek() != "crack_form" or event.propagation_stopped
            or state.install_state.peek() == "working"):
        return
    text = getattr(event, "text", "")
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    insert_text(text)
    event.stop_propagation()


def on_key(event) -> None:
    if state.phase.peek() != "crack_form":
        return
    if hasattr(event, "stop_propagation"):
        event.stop_propagation()
    # The symbolic name is shared by native input and the test harness.
    key = (getattr(event, "name", "") or getattr(event, "key", "") or getattr(event, "code", "")).lower()
    rows = fields()
    index = min(state.form_focus.peek(), len(rows) - 1)
    field, _, kind = rows[index]
    if getattr(event, "ctrl", False):
        if kind in ("text", "file"):
            if key == "a":
                state.form_select_all.set(True)
            elif key == "u":
                set_value(field, "")
                state.form_cursor.set(0)
                state.form_select_all.set(False)
        return
    if key in controls.ESCAPE:
        go_back()
    elif controls.is_tab(event):
        focus((index + controls.tab_delta(event)) % len(rows))
    elif key in ("up", "down"):
        focus(index + (1 if key == "down" else -1))
    elif key in ("enter", "return"):
        if kind == "choice":
            open_choice(field)
        elif kind == "file":
            open_picker_for(field)
        elif kind == "button":
            if field == "reset":
                reset_settings()
            elif field == "back":
                go_back()
            else:
                submit()
        else:
            focus(index + 1)
    elif key in ("left", "right") and kind == "choice":
        toggle(field, -1 if key == "left" else 1)
    elif kind == "choice" and key == "space":
        open_choice(field)
    elif kind in ("text", "file"):
        value = str(state.form_values.peek().get(field, ""))
        cursor = min(state.form_cursor.peek(), len(value))
        if key in ("home", "end", "left", "right"):
            cursor = {"home": 0, "end": len(value), "left": max(0, cursor - 1),
                      "right": min(len(value), cursor + 1)}[key]
            state.form_cursor.set(cursor)
            state.form_select_all.set(False)
        elif key in ("backspace", "delete"):
            if state.form_select_all.peek():
                set_value(field, "")
                state.form_cursor.set(0)
            elif key == "backspace" and cursor:
                set_value(field, value[:cursor - 1] + value[cursor:])
                state.form_cursor.set(cursor - 1)
            elif key == "delete":
                set_value(field, value[:cursor] + value[cursor + 1:])
            state.form_select_all.set(False)
        else:
            raw = getattr(event, "sequence", "")
            if len(raw) != 1 or not raw.isprintable():
                raw = getattr(event, "key", "") or getattr(event, "name", "")
                if len(raw) == 1 and getattr(event, "shift", False):
                    raw = raw.upper()
            if raw == "space":
                raw = " "
            if len(raw) == 1 and raw.isprintable():
                insert_text(raw)


def _path(text: str) -> Path | None:
    text = text.strip().strip('"')
    return Path(text).expanduser().resolve() if text else None


def _options(values: dict) -> CrackOptions:
    mode = values.get("mode", "rockyou")
    wordlist = {
        "rockyou": find_wordlist(ASSETS_DIR),
        "quick": find_quick_wordlist(ASSETS_DIR),
    }.get(mode)
    if mode in ("rockyou", "quick") and wordlist is None:
        # The label promises a bundled list; say which files are accepted rather
        # than failing later with a bare path in the message.
        raise ValueError(
            f"Готовый словарь не найден в assets/. Положи туда файл из списка: "
            f"{', '.join(WORDLIST_NAMES)}"
        )
    if mode == "custom":
        wordlist = _path(values.get("wordlist", ""))
        if wordlist is None:
            raise ValueError("Выбери словарь кнопкой «Файл» или укажи его путь")
    try:
        runtime = int(values.get("runtime", ""))
    except (ValueError, TypeError) as exc:
        raise ValueError("Лимит времени: введи целое число секунд") from exc
    if "capture_seconds" in values:
        try:
            cap_sec = int(values.get("capture_seconds", ""))
        except (ValueError, TypeError) as exc:
            raise ValueError("Таймаут захвата: введи целое число секунд (≥ 10)") from exc
        if cap_sec < 10:
            raise ValueError("Таймаут захвата должен быть не меньше 10 секунд")
    if "board_listen_seconds" in values:
        try:
            board_sec = int(values.get("board_listen_seconds", ""))
        except (ValueError, TypeError) as exc:
            raise ValueError("Ожидание платы: введи целое число секунд (≥ 10)") from exc
        if board_sec < 10:
            raise ValueError("Ожидание платы должно быть не меньше 10 секунд")
    options = CrackOptions(wordlist=wordlist, mask=values.get("mask") if mode == "mask" else None,
                           runtime=runtime,
                           use_rules=bool(values.get("rules")) and mode != "mask",
                           rules=_path(values.get("rules_path", "")) if values.get("rules") and mode != "mask" else None,
                           bssid=values.get("bssid", "").strip() or None,
                           deauth=bool(values.get("deauth")))
    options.validate()
    return options


def _check_deauth(values: dict, ready=None) -> None:
    """Refuse a kick that this machine cannot perform, rather than run without it.

    The option would otherwise sit there looking available and quietly do
    nothing, and a capture that waits passively while the user believes the
    network was kicked is the same five minutes as before plus the belief that
    something was tried.
    """
    if not values.get("deauth") or ready is None or ready.iface is None:
        return
    from .. import deauth as deauth_mod

    blocked = deauth_mod.probe(ready.iface)
    if blocked:
        raise ValueError(
            f"Отвалить клиентов не получится: {blocked}. "
            "Захват останется пассивным — сними галку, чтобы не ждать зря."
        )


def _source(values: dict, ready=None):
    """The validated target, plus the readiness checks that still apply."""
    from . import controller

    target = _check_target(values)
    if values.get("source") == "file":
        if ready is not None and not ready.hashcat:
            raise ValueError("Не установлена программа подбора. "
                             "Откройте Настройки → Зависимости.")
        return target
    network = target
    if ready is None:
        raise ValueError("Компьютер ещё проверяется. Подождите пару секунд.")
    if ready.capture_problem:
        # The raw driver sentence is technical and long; the screen shows this
        # instead, and the exact original stays in «Зависимости».
        from . import plain

        raise ValueError(f"{plain.capture_fact(ready).todo} "
                         "Точная причина — Настройки → Зависимости.")
    if ready.backend and ready.backend.needs_channel and not network.channel:
        raise ValueError("Не удалось определить канал сети. "
                         "Обновите список и выберите сеть заново.")
    if not ready.admin or not ready.backend or not ready.iface or not ready.hashcat:
        raise ValueError(controller._capture_blocker(ready))
    _check_deauth(values, ready)
    return network


def start_problem() -> str:
    """Persistent launch status using cached readiness, with no subprocesses."""
    try:
        values = state.form_values.peek()
        _options(values)
        _source(values, state.readiness.peek())
    except (ValueError, OSError) as exc:
        return str(exc)
    return ""


def problem_field(problem: str) -> str:
    """Which field a message belongs under, by what it talks about.

    Matched on the plain wording *and* on the old technical wording, because the
    messages come from three sources -- this module, the pipeline and the
    controller -- and a component rename must not silently move an error onto
    the wrong field.
    """
    text = problem.casefold()
    if "программа подбора" in text or "hashcat" in text or "компоненты" in text:
        return "source"
    if "ожидание платы" in text or "плата" in text:
        return "board_listen_seconds"
    if "таймаут захвата" in text:
        return "capture_seconds"
    if "лимит" in text:
        return "runtime"
    if "маск" in text:
        return "mask"
    if "bssid" in text or "адрес сети" in text:
        return "bssid" if state.form_values.peek().get("source") == "file" else "source"
    if "правил" in text:
        return "rules_path"
    if "словар" in text:
        return "wordlist" if state.form_values.peek().get("mode") == "custom" else "mode"
    if state.form_values.peek().get("source") == "file":
        return "capture"
    return "source"


def field_errors() -> dict[str, str]:
    """Use existing validators; place their messages at the relevant controls."""
    values = state.form_values.peek()
    errors = {}
    for check in (lambda: _options(values), lambda: _source(values, state.readiness.peek())):
        try:
            check()
        except (ValueError, OSError) as exc:
            problem = str(exc)
            errors[problem_field(problem)] = problem
    if state.form_error.peek():
        problem = state.form_error.peek()
        errors[problem_field(problem)] = problem
    return errors


def submit() -> None:
    """Validate the form and start the run.

    Everything that can be judged from the form itself is checked here, so a
    missing BSSID or an unreadable capture is reported on the spot. The readiness
    probe is not: ``check_readiness`` shells out to netsh twice and tshark twice
    with ten-second timeouts, and running it on the render thread -- which is
    where the form's own key handler lives -- froze the TUI for as long as the
    slowest probe took, with no feedback. It runs on the controller's loop
    instead, and the run continues when the answer is in.
    """
    from . import controller

    values = state.form_values.peek()
    try:
        options = _options(values)
        # Raises for a missing/unreadable capture file and for a target that
        # cannot be attacked at all, before any subprocess is involved.
        _check_target(values)
    except (ValueError, OSError) as exc:
        state.form_error.set(str(exc))
        return
    ready = controller._readiness()
    if values.get("source") != "file" and ready is None:
        controller.start_when_ready(options)
        return
    _launch(options, values, ready)


def _check_target(values: dict):
    """Validate the target without touching readiness."""
    if values.get("source") == "file":
        capture = _path(values.get("capture", ""))
        if capture is None:
            raise ValueError(
                "Файл не выбран. Нажмите Enter в строке «Захват» и укажите файл: "
                ".pcapng, .pcap или .22000. Откуда его взять — Настройки → Справка."
            )
        if not capture.is_file():
            raise ValueError(f"Файл захвата не найден: {capture}")
        return capture
    network = state.form_network.peek()
    if network is None:
        raise ValueError("Сначала выбери свою сеть в списке или используй готовый файл")
    if not network.crackable:
        raise ValueError("Для выбранной схемы защиты этот подбор недоступен")
    if not network.bssid:
        raise ValueError(
            "Не удалось определить адрес сети. Откройте Главная, нажмите "
            "R для обновления и выберите сеть заново."
        )
    return network


def _launch(options: CrackOptions, values: dict, ready) -> None:
    """Apply the validated options and start, with ``ready`` already probed."""
    from . import controller

    try:
        target = _source(values, ready)
    except (ValueError, OSError) as exc:
        state.form_error.set(str(exc))
        return
    controller.configure_cracking(options)
    if values.get("source") == "file":
        controller.open_capture(target, choose_target=True)
    else:
        controller.start_attack(target)


def open_help() -> None:
    state.help_scroll.set(0)
    state.settings_tab.set("help")
    navigation.push("method_help")


def close_help() -> None:
    """Leave the help, keeping every field exactly as it was typed."""
    state.settings_tab.set("params")
    navigation.back("crack_form")


def scroll_help(step: int) -> None:
    maximum = max(0, state.help_lines.peek() - state.help_page.peek())
    state.help_scroll.set(max(0, min(maximum, state.help_scroll.peek() + step)))


def help_page_step() -> int:
    return max(1, state.help_page.peek())


def help_key(event) -> None:
    """The help screen's keys, split so the action bar reuses the same parts."""
    if state.phase.peek() != "method_help":
        return
    event.stop_propagation()
    key = (getattr(event, "name", "") or getattr(event, "code", "")).lower()
    if key in controls.ESCAPE:
        close_help()
        return
    page = help_page_step()
    if key in ("up", "down", "pageup", "pagedown"):
        scroll_help({"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key] * getattr(event, "repeat_count", 1))
    elif key == "home":
        scroll_help(-state.help_scroll.peek())
    elif key == "end":
        scroll_help(state.help_lines.peek())


def open_picker_current() -> None:
    """The «Файл» action: pick a file for whatever the cursor is on.

    Named apart from :func:`open_picker_for` so the menu action reads as a
    deliberate operation for the currently selected field.
    """
    rows = fields()
    index = min(state.form_focus.peek(), len(rows) - 1)
    open_picker_for(rows[index][0])


def open_picker_for(field: str) -> None:
    """Open the file picker for the selected or currently relevant field.

    The cursor starts on «Источник» and the form opens in live-capture mode,
    where the capture field is hidden. The file action reveals that field when
    the current mode needs it.
    """
    if field in FILE_FIELDS:
        open_picker(field)
        return
    values = state.form_values.peek()
    keys = [row[0] for row in fields()]
    # Pick the file field that belongs to the mode currently on screen, so the
    # file action does not open a picker for something the form will not submit.
    if values.get("mode") == "custom" and "wordlist" in keys:
        focus(keys.index("wordlist"))
        open_picker("wordlist")
        return
    if values.get("rules") and "rules_path" in keys:
        focus(keys.index("rules_path"))
        open_picker("rules_path")
        return
    if "capture" in keys:
        focus(keys.index("capture"))
        open_picker("capture")
        return
    if values.get("source") == "live":
        # No capture field is showing, so reveal it rather than refusing. The
        # mode switch is visible immediately afterwards, in the same field the
        # cursor was already on.
        set_value("source", "file")
        open_picker("capture")
        return
    state.form_error.set(
        "Кнопка «Файл» выбирает: захват, свой словарь или файл правил. "
        "Сейчас в форме нет ни одного из них — переключи Источник или Подбор."
    )


#: Where the chosen file goes. ``None`` means the historical behaviour: fill the
#: field and go back to the form. A callable means the screen that opened the
#: picker wants to act on the file itself -- picking a capture from the result
#: or the audit screen has to *start* the run, not fill a form field three
#: screens away.
_after_pick: Optional[Callable[[Path], None]] = None


def open_picker(field: str) -> None:
    global _after_pick
    # Any other route into the picker is a form field: clear the routing so a
    # previous "pick and run" cannot hijack this one.
    _after_pick = None
    state.picker_origin.set(state.phase.peek())
    state.file_field.set(field)
    current = _path(str(state.form_values.peek().get(field, "")))
    directory = current if current and current.is_dir() else current.parent if current else ROOT
    while not directory.is_dir() and directory != directory.parent:
        directory = directory.parent
    list_directory(directory)
    navigation.push("file_picker")


def pick_file_directly(on_pick: Callable[[Path], None], field: str = "capture") -> None:
    """Open the picker and hand the chosen file straight to ``on_pick``.

    Used by the screens whose whole message is "live capture cannot run here, use
    a file instead": making the user navigate to the parameters form first meant
    four keystrokes of menu walking to hand over one file, and the form then
    wanted Enter on the start button as well.
    """
    open_picker(field)
    global _after_pick
    _after_pick = on_pick


def list_directory(directory: Path) -> None:
    allowed = {"capture": {".pcap", ".pcapng", ".cap", ".22000", ".hc22000"},
               "wordlist": {".txt", ".lst", ".dic"}, "rules_path": {".rule"}}[state.file_field.peek()]
    try:
        entries = sorted((p for p in directory.iterdir() if p.is_dir() or p.suffix.lower() in allowed),
                         key=lambda p: (not p.is_dir(), p.name.lower()))
        if directory.parent != directory:
            entries.insert(0, directory.parent)
        state.file_directory.set(str(directory))
        state.file_entries.set(entries)
        state.file_selected.set(0)
        state.file_error.set("")
    except OSError as exc:
        state.file_error.set(f"Не удалось открыть папку: {exc}")


def choose_file() -> None:
    global _after_pick
    entries = state.file_entries.peek()
    index = state.file_selected.peek()
    if not 0 <= index < len(entries):
        return
    path = entries[index]
    if path.is_dir():
        list_directory(path)
        return
    after, _after_pick = _after_pick, None
    set_value(state.file_field.peek(), str(path))
    state.form_cursor.set(len(str(path)))
    if after is not None:
        after(path)
        return
    navigation.back("crack_form")


def close_picker() -> None:
    """Leave the picker, keeping whatever was already typed in the field."""
    global _after_pick
    _after_pick = None
    navigation.back("crack_form")


def list_parent() -> None:
    """Go up one directory in the file picker."""
    previous = Path(state.file_directory.peek())
    list_directory(previous.parent)
    entries = state.file_entries.peek()
    if previous in entries:
        state.file_selected.set(entries.index(previous))


def move_selection(step: int) -> None:
    entries = state.file_entries.peek()
    state.file_selected.set(max(0, min(len(entries) - 1,
                                       state.file_selected.peek() + step)))


def picker_key(event) -> None:
    """The picker's key handling, split so the action bar can reuse each part.

    Every branch is a named function above, because the bar's buttons do the same
    things and two copies of "go to the parent directory" would eventually differ.
    """
    if state.phase.peek() != "file_picker":
        return
    if hasattr(event, "stop_propagation"):
        event.stop_propagation()
    key = (getattr(event, "name", "") or getattr(event, "code", "")).lower()
    if key in controls.ESCAPE:
        close_picker()
    elif key == "left":
        list_parent()
    elif key == "backspace":
        list_parent()
    elif key in CHOOSE:
        choose_file()
    elif key in ("up", "down", "pageup", "pagedown"):
        page = controls.list_page("file_picker")
        move_selection({"up": -1, "down": 1, "pageup": -page, "pagedown": page}[key] * getattr(event, "repeat_count", 1))
    elif key == "home":
        state.file_selected.set(0)
    elif key == "end":
        state.file_selected.set(max(0, len(state.file_entries.peek()) - 1))
