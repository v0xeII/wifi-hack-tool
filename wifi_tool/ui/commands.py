"""Contextual command registry and global entry points.

Based on OpenCode's command-palette.tsx / config/keybind.ts at commit
3865c696efc97f30a34ea55b1d0ea4c26d939ecd: reachable commands, descriptions,
search, one modal dispatcher, and Ctrl+P for the command list.
"""
from __future__ import annotations

from dataclasses import replace

from . import dialogs, navigation, state
from .actions import Action, group_actions, key_of

DESCRIPTIONS = {
    "Аудит": "Открыть сведения о выбранной сети и план проверки.",
    "Отчёт": "Открыть сведения о выбранной сети и план проверки.",
    "Ключи": "Посмотреть сохранённые профили и ключи Windows.",
    "Стик и порт": "Выбрать COM-порт стика M5StickC и проверить связь с ним.",
    "Захваты с платы": "Сохранённые файлы со стика и найденные в них пары EAPOL.",
    "Настройка": "Источник данных, метод, словарь и лимит времени.",
    "Параметры": "Изменить источник данных и параметры подбора.",
    "Файл захвата": "Выбрать готовый файл захвата .pcapng и сразу проверить его.",
    "Обновить": "Повторно прочитать список для этого экрана.",
    "Начать подбор": (
        "Запустить проверку выбранной сети: сначала ключ из истории "
        "подключений Windows, затем захват и подбор."
    ),
    "Захват адаптером": "Записать данные адаптером без подбора пароля.",
    "Проверить компоненты": "Обновить доступность компонентов.",
    "Файл": "Выбрать файл для текущего поля: захват, словарь или правила.",
    "Установить компоненты": "Недостающие инструменты и словари.",
    "Справка": "Методы проверки, источники данных и ограничения.",
    "Назад": "Вернуться на предыдущий экран, сохранив выбор.",
    "Закрыть": "Закрыть справку и вернуться на предыдущий экран.",
    "К списку сетей": "Открыть главный экран.",
    "Повторить подбор": "Те же параметры запуска.",
    "Остановить": "Остановить текущий процесс и дождаться результата.",
    "Выход": "Завершить приложение.",
    "Открыть": "Открыть выбранную папку или выбрать файл.",
    "Вверх": "Перейти в родительскую папку.",
    "Выбрать": "Использовать выбранную точку доступа из файла.",
    "Страница +": "Следующая страница справки.",
    "Страница −": "Предыдущая страница справки.",
}


def confirm_exit() -> None:
    from .controller import quit_app

    dialogs.open_select("Завершить приложение?", [
        Action("Продолжить работу", lambda: None),
        Action("Завершить приложение", quit_app, danger=True),
    ], searchable=False)


def confirm_stop() -> None:
    from .controller import cancel_attack

    if state.cancelled.peek():
        return
    source = state.run_source.peek()
    capture = source == "board" or state.capture_left.peek() is not None
    operation = "ожидание" if source == "board" else "захват" if capture else "подбор"
    title = f"Остановить {operation}?"
    dialogs.open_select(title, [
        Action(f"Продолжить {operation}", lambda: None),
        Action(f"Остановить {operation}", cancel_attack, danger=True),
    ], searchable=False)


def open_parameters() -> None:
    from . import forms

    phase = state.phase.peek()
    network = state.selected_network()
    if phase == "audit":
        network = state.audit_network.peek()
    elif phase == "result" and state.result.peek() is not None:
        network = state.result.peek().network
    elif phase == "saved":
        from .pages.home.saved_view import _selected_profile
        from ..models import Network

        profile = _selected_profile()
        network = Network(ssid=profile.name, bssid="", auth=profile.auth) if profile else None
    forms.open_form(network)


def show_last_result() -> None:
    latest = state.last_result.peek() or state.result.peek()
    if latest is not None:
        navigation.push("result")
        state.result.set(latest)
        state.log_scroll.set(0)


def saved_action() -> tuple[Action, ...]:
    """The entry into the connection history, or nothing when it is off.

    A shortcut that is switched off must not stay on the menu as a row that
    presses and says no: the user should not have to remember why half their
    networks are not in the list.
    """
    from .. import profiles as profiles_mod
    from . import controller

    if not profiles_mod.HISTORY_ENABLED:
        return ()
    return (Action("Ключи", controller.go_to_saved,
                   description=DESCRIPTIONS["Ключи"], category="Переходы"),)


def available() -> list[Action]:
    """Every command for the current screen: local ones first, then the shared block.

    The shared block is the same on every screen that is not a blocking flow --
    same labels, same order, same descriptions. Screens differ only in their own
    actions, which is what makes «the menu» one thing to learn instead of one per
    screen.
    """
    from .pages.home import page as home_page, saved_view, spectrum_widget
    from .pages.network import finder, overview, result, running, targets
    from .pages.settings import help_tab, params_tab
    from . import forms

    def _picker_actions() -> list[Action]:
        entries = state.file_entries.peek()
        selected = min(state.file_selected.peek(), max(0, len(entries) - 1))
        label = "Открыть папку" if entries and entries[selected].is_dir() else "Выбрать файл"
        return [
            Action(label, forms.choose_file, primary=True, enabled=bool(entries),
                   identifier="primary", category="Основное"),
            Action("На уровень выше", forms.list_parent, category="Переходы"),
            Action("Назад", forms.close_picker, category="Переходы"),
        ]

    phase = state.phase.peek()
    providers = {
        "start": home_page.home_actions,
        "scan": home_page.scan_actions,
        "audit": lambda: overview.audit_actions(
            overview._blocker(state.audit_network.peek(), state.readiness.peek())
            if state.audit_network.peek() is not None else "Нет выбранной сети"),
        "saved": saved_view.saved_actions,
        "crack_form": lambda: params_tab.form_actions(
            forms.start_problem() or state.form_error.peek()),
        "file_picker": _picker_actions,
        "method_help": help_tab.help_actions,
        "capture_targets": lambda: targets.target_actions(len(state.capture_targets.peek())),
        "crack": lambda: running.crack_actions(not state.cancelled.peek()),
        "result": lambda: result.result_actions(state.result.peek() is not None),
        "finder": finder.finder_actions,
        "spectrum": spectrum_widget.spectrum_actions,
    }
    local = providers.get(phase, home_page.scan_actions)()
    items = [
        replace(item,
                run=(confirm_exit if item.label == "Выход" else
                     confirm_stop if item.label in ("Остановить", "Остановить ожидание") else item.run),
                description=item.description or DESCRIPTIONS.get(item.label, ""),
                category=item.category or "Основное")
        for item in local
    ]
    if phase not in BLOCKING and state.install_state.peek() != "working":
        labels = {item.label for item in items}
        items.extend(item for item in _shared_commands() if item.label not in labels)
    return group_actions(items)


#: Views that own a blocking flow: a run in progress, a file dialog, a document.
#: They get only their own commands -- yanking the user to the settings from
#: inside a running capture would leave the operation running with nobody
#: watching it.
BLOCKING = navigation.BLOCKING


def _shared_commands() -> list[Action]:
    """The block every non-blocking screen shares, in one fixed order.

    Order matters twice: it is what the user learns once and finds again
    everywhere, and «Ключи» is last of the transitions on purpose, so Shift+Tab
    from «Выход» reaches the same row on every screen.
    """
    from . import board_captures, board_setup, controller, forms

    phase = state.phase.peek()
    items = [
        Action("Захваты с платы", board_captures.browse,
               enabled=not controller._board_busy
               and (bool(state.board.peek()) or controller.board_is_plugged()),
               description=DESCRIPTIONS["Захваты с платы"], category="Источники"),
    ]
    if phase != "crack_form":
        items.append(Action("Параметры", open_parameters,
                            description=DESCRIPTIONS["Параметры"], category="Настройки"))
    items.append(Action("Стик и порт", board_setup.open_board_setup,
                        description=DESCRIPTIONS["Стик и порт"], category="Настройки"))
    items.append(Action("Справка", forms.open_help,
                        description=DESCRIPTIONS["Справка"], category="Сведения"))
    if phase != "scan":
        items.append(Action("К списку сетей", controller.go_to_scan,
                            description=DESCRIPTIONS["К списку сетей"], category="Переходы"))
    latest = state.last_result.peek() or state.result.peek()
    if latest is not None and phase != "result":
        items.append(Action("Последний результат", show_last_result,
                            description="Показать последний завершённый результат.",
                            category="Переходы"))
    if phase != "saved":
        items.extend(saved_action())
    items.append(Action("Выход", confirm_exit, danger=True,
                        description=DESCRIPTIONS["Выход"], category="Приложение"))
    return items


def open_menu() -> None:
    dialogs.open_select(f"Команды · {navigation.LABELS.get(state.phase.peek(), '')}",
                        available(), palette=True)


def handle_global(event) -> bool:
    """Global keys only. There is no command menu to open any more.

    Every screen writes its own commands on itself (buttons, shortcuts), so F1
    is not a navigation key. Ctrl+C stays: it is what a terminal user presses
    to get out, and it asks before quitting.
    """
    key = key_of(event)
    if bool(getattr(event, "ctrl", False)) and key == "c":
        event.stop_propagation()
        confirm_exit()
        return True
    return False
