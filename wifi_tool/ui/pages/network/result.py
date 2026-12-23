"""Result view inside Сеть: verdict, secret toggle, inline details, delete capture, log."""
from __future__ import annotations

from pathlib import Path

from opentui import Box, Column

from .... import capture_store, settings
from ... import controls, dialogs, navigation, state
from ...actions import Action, group_actions, is_ctrl, key_of
from ...controller import open_settings, pick_capture_file
from ...theme import (ACCENT, OUTLINE, SUCCESS, TEXT_PRIMARY, TEXT_SECONDARY,
                      WARNING, fmt_duration)
from ...widgets import (action_bar, action_bar_height, secret_lines, text_line,
                        workspace_log, workspace_section, wrap)

#: Toggle availability for hiding/showing recovered passwords.
REVEAL_SECRET = True
LOCAL_KEY_METHOD = "ключ Windows"


def _retry() -> None:
    result = state.result.peek()
    if result is not None:
        from ...controller import retry_result

        retry_result(result)


def _open_parameters() -> None:
    result = state.result.peek()
    if result is not None and result.request is not None:
        from ...forms import open_form

        state.settings_tab.set("params")
        open_form(result.network, options=result.request.options,
                  capture=result.request.capture_path)
        return
    open_settings("params", result.network if result else None,
                  capture=state.form_values.peek().get("capture", ""),
                  from_cli=True)


def _capture_file(result) -> Path | None:
    if result is None or result.request is None or not result.request.capture_path:
        return None
    path = Path(result.request.capture_path)
    return path if capture_store.related_files(path) else None


def _show_message(title: str, lines: list[str]) -> None:
    dialogs.open_select(
        title,
        [*(Action(line, lambda: None, enabled=False) for line in lines),
         Action("Закрыть", lambda: None)],
        searchable=False,
    )


def _confirm_delete_capture() -> None:
    result = state.result.peek()
    path = _capture_file(result)
    if path is None:
        _show_message("Удалить захват", ["Файл захвата уже удалён или перемещён."])
        return
    files = capture_store.related_files(path)
    lines = [f"{item.name} · {item.stat().st_size} байт" for item in files]
    lines.append("Файлы будут удалены с диска без корзины.")
    dialogs.open_select("Удалить захват?", [
        *(Action(line, lambda: None, enabled=False) for line in lines),
        Action("Отмена", lambda: None),
        Action("Удалить", lambda: _delete_capture(path), danger=True),
    ], searchable=False)


def _delete_capture(path: Path) -> None:
    try:
        deleted = capture_store.delete_capture(path)
    except capture_store.CaptureDeleteError as exc:
        _show_message("Не удалось удалить захват", [str(exc)])
        return
    names = [item.name for item in deleted]
    state.push_log("Удалён захват: " + ", ".join(names))
    _show_message("Захват удалён", names)


def _shown(result) -> bool:
    if result is None or not result.password:
        return False
    if result.method == LOCAL_KEY_METHOD:
        return True
    if not result.success:
        return False
    token = state.revealed_secret.peek()
    if token == ("result", id(result)):
        return True
    if token == ("hidden", id(result)):
        return False
    return bool(REVEAL_SECRET and settings.reveal_secret())


def _masked(result) -> bool:
    return bool(result is not None and result.success and result.password
                and result.method != LOCAL_KEY_METHOD)


def _missing_components() -> bool:
    ready = state.readiness.peek()
    return ready is not None and (ready.hashcat is None or ready.wordlist is None)


def _install_now() -> None:
    from ... import controller

    controller.download_tools()


def _unverified_profile_key(result) -> bool:
    return (result is not None and result.method == LOCAL_KEY_METHOD
            and result.verified is False)


def _verify_now() -> None:
    from ... import controller

    result = state.result.peek()
    if result is not None and result.password:
        controller.start_verify_capture(result.network, result.password)


def _toggle_password() -> None:
    result = state.result.peek()
    if result and result.success and result.password:
        if _shown(result):
            state.revealed_secret.set(("hidden", id(result)))
        else:
            state.revealed_secret.set(("result", id(result)))
        controls.set_focus("network_result", "action:secret")


def _toggle_details() -> None:
    state.network_details_open.set(not state.network_details_open.peek())


def _exporter_module():
    try:
        from .... import exporter
        return exporter
    except Exception:
        return None


def _append_result_log(message: str) -> None:
    result = state.result.peek()
    if result is not None and isinstance(result.log, list):
        result.log.append(message)
    state.push_log(message)


def _copy_password() -> None:
    result = state.result.peek()
    if result is None or not result.password:
        return
    exp = _exporter_module()
    if exp is None:
        _append_result_log("Модуль экспорта недоступен")
        return
    try:
        ok, message = exp.copy_to_clipboard(result.password)
    except Exception as exc:
        ok, message = False, str(exc)
    _append_result_log("Пароль скопирован в буфер обмена" if ok else f"Не удалось скопировать: {message}")


def _export_report(out_path: Path | None = None) -> None:
    result = state.result.peek()
    if result is None:
        return
    exp = _exporter_module()
    if exp is None:
        _append_result_log("Модуль экспорта недоступен")
        return
    if out_path is None:
        raw_name = (result.network.ssid or result.network.bssid or "network")
        slug = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in raw_name).strip("_") or "network"
        out_path = Path("reports") / f"report-{slug}.md"
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        saved = exp.export_result(result, out_path, fmt="md", redact=False)
        _append_result_log(f"Отчёт сохранён: {saved}")
    except Exception as exc:
        _append_result_log(f"Ошибка экспорта отчёта: {exc}")


def result_actions(has_result: bool = True) -> list[Action]:
    result = state.result.peek()
    actions: list[Action] = []
    downloading = state.install_state.peek() == "working"
    if REVEAL_SECRET and _masked(result):
        revealed = _shown(result)
        actions.append(Action("Скрыть пароль" if revealed else "Показать пароль",
                              _toggle_password, primary=True, identifier="secret",
                              category="Основное"))
    if has_result and result is not None and result.password:
        actions.append(Action("Копировать пароль", _copy_password,
                              identifier="copy", category="Основное"))
    if has_result and result is not None and not result.success and _missing_components():
        actions.append(Action("Идёт установка…" if downloading else "Установить компоненты",
                              _install_now, enabled=not downloading,
                              primary=not actions, category="Основное"))
    if has_result and _unverified_profile_key(result):
        actions.append(Action("Повторный захват", _verify_now, enabled=not downloading,
                              primary=not actions, category="Основное",
                              description="Захватить рукопожатие и проверить этот ключ по MIC."))
    if has_result and result is not None and result.request is not None:
        capture = result.method == "захват" or result.request.mode in ("capture", "board")
        actions.append(Action("Повторить захват" if capture else "Повторить подбор", _retry,
                              enabled=not downloading, primary=not actions, category="Основное"))
    if has_result and result is not None and not result.success:
        actions.append(Action("Файл захвата", pick_capture_file,
                              description="Другой источник данных", category="Источники"))
    actions.append(Action("Параметры", _open_parameters, enabled=has_result, category="Настройки"))
    if has_result and _capture_file(result) is not None:
        actions.append(Action("Удалить захват", _confirm_delete_capture, danger=True,
                              description="Удалить выбранный файл захвата и его хэши",
                              category="Настройки"))
    if result is not None and (result.error or result.remedy or result.summary):
        label = "Скрыть подробности" if state.network_details_open.peek() else "Подробности"
        actions.append(Action(label, _toggle_details, category="Сведения"))
    if has_result and result is not None:
        actions.append(Action("Экспорт отчёта", _export_report,
                              identifier="export", category="Сведения"))
    return group_actions(actions)


def lines_of(result, fallback) -> list[str]:
    if result is not None and state.install_state.peek() != "idle":
        return fallback if isinstance(fallback, list) else []
    candidate = getattr(result, "log", []) if result else fallback
    return candidate if isinstance(candidate, list) else []


def _result_rows(inner: int) -> list:
    value = state.result.peek()
    if value is None:
        return [text_line("Результат недоступен", inner, color=WARNING)]
    unverified = _unverified_profile_key(value)
    is_capture = value.method == "захват"
    title = ("Захват готов" if value.success else "Захват не получен") if is_capture else (
        "Ключ профиля найден · не подтверждён" if unverified else
        "Пароль найден" if value.success else "Пароль не найден")
    if not value.success and any(word in value.error.casefold()
                                for word in ("остановлен", "остановлено", "отменён")):
        title = "Операция остановлена"
    rows = [text_line(title, inner, bold=True,
                      color=WARNING if unverified else SUCCESS if value.success else WARNING)]
    revealed = _shown(value)
    detail = (value.summary if is_capture and value.success else
              value.password if revealed else
              "Пароль: [скрыто]" if value.success else value.error) or "Нет данных"
    shown = secret_lines([detail], value.password, revealed)[0]
    for line in wrap(shown, inner)[:3]:
        rows.append(text_line(line, inner, color=SUCCESS if value.success else TEXT_PRIMARY,
                              bold=value.success))
    if not value.success and value.remedy:
        rows.append(text_line("Далее: " + value.remedy.splitlines()[0], inner, color=ACCENT))
    rows.append(text_line(f"{value.method or '—'} · {fmt_duration(value.elapsed)}", inner))
    return rows


def handle_key(event) -> None:
    if state.phase.peek() != "result" or is_ctrl(event):
        return
    event.stop_propagation()
    actions = result_actions(state.result.peek() is not None)
    default = controls.action_id(next((a for a in actions if a.enabled), actions[0]))
    key = key_of(event)
    if key in controls.ESCAPE:
        if state.network_details_open.peek():
            state.network_details_open.set(False)
        else:
            navigation.home()
        return
    if key == "p" and _masked(state.result.peek()):
        _toggle_password()
        return
    if key == "c":
        value = state.result.peek()
        if value is not None and value.password:
            _copy_password()
        return
    if key == "e":
        if state.result.peek() is not None:
            _export_report()
        return
    if key == "r":
        value = state.result.peek()
        if value is not None and value.request is not None and state.install_state.peek() != "working":
            _retry()
        return
    if key == "i":
        value = state.result.peek()
        if value is not None and (value.error or value.remedy or value.summary):
            _toggle_details()
        return
    if key == "s" and state.result.peek() is not None:
        _open_parameters()
        return
    if controls.handle_action_key(event, "network_result", actions,
                                    regions=("log",), default=default, horizontal=True):
        return
    if controls.peek_focus("network_result", ["log", *controls.all_action_ids(actions)],
                           default=default) == "log":
        controls.scroll_log(key, lines_of(state.result.peek(), state.log.peek()))


def render(width: int, height: int) -> tuple[list, str]:
    inner = max(8, width - 4)
    value = state.result.peek()
    rows = _result_rows(inner)
    actions = result_actions(value is not None)
    default = controls.action_id(next((a for a in actions if a.enabled), actions[0]))
    show_details = state.network_details_open.peek() and value is not None
    detail_card = None
    extra_h = 0
    if show_details:
        text = "\n".join(part for part in (value.summary, value.error, value.remedy) if part)
        revealed = _shown(value)
        detail_lines = wrap(
            "\n".join(secret_lines(text.splitlines(), value.password, revealed)),
            max(8, inner - 2),
        )[:max(1, min(6, height - 10))]
        if detail_lines:
            detail_card = Box(
                Column(*(text_line(line, max(8, inner - 2)) for line in detail_lines)),
                border=True, border_style="rounded", border_color=OUTLINE,
                title=" Подробности ", padding_x=1,
                height=len(detail_lines) + 2, flex_shrink=0, overflow="hidden",
            )
            extra_h = len(detail_lines) + 2

    bar_h = action_bar_height(actions, width)
    log_height = max(3, height - 3 - len(rows) - extra_h - bar_h - 1)
    state.log_page.set(max(1, log_height - 2))
    focus = controls.focused("network_result", ["log", *controls.all_action_ids(actions)],
                             default=default)
    lines = secret_lines(
        lines_of(value, state.log.peek()),
        value.password if value else "",
        _shown(value),
    )
    body: list = [
        workspace_section("", Column(*rows), height=len(rows), flex_shrink=0),
    ]
    if detail_card is not None:
        body.append(detail_card)
    body.extend([
        action_bar("network_result", actions, width=width,
                   regions=("log",), default=default),
        workspace_log(lines, width, log_height, state.log_scroll(),
                      focused=focus == "log", border_style="rounded",
                      on_focus=lambda: controls.set_focus("network_result", "log")),
    ])
    hint = ("←→ кнопка · Enter · P пароль · C копир. · E экспорт · R повтор · I скрыть · Esc"
            if show_details else
            "←→ кнопка · Enter · P пароль · C копир. · E экспорт · R повтор · I подробн. · Esc")
    return body, hint
