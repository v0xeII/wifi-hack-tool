"""The WiFi crack TUI: argument parsing, UAC elevation, and the render loop.
Reached two ways, and both must keep working: 'wifi-tool' (or 'python -m
wifi_tool') from an installed package, and 'python main.py' from a clone, which
is a two-line wrapper around here. The UAC re-launch restarts sys.argv[0], so
under the first it re-runs the console script and under the second the file --
both land back in main() below.

Options:
  --file PATH   Crack an existing capture (.pcap/.pcapng/.22000) instead of
                scanning. Useful without admin rights or capture hardware.
  --auto        Start in the one-key automatic mode. In the TUI this is what
                Enter does on a selected network.
  --no-elevate  Do not ask for administrator rights.
  --agent       Headless Wi-Fi audit for an AI agent: scan, try the automatic
                ladder per network, print JSON/text with SSID and password.
                Remaining arguments are passed to wifi_tool.agent.
"""
from __future__ import annotations

import asyncio
import argparse
import os
import sys
from pathlib import Path

from opentui import render

from . import __version__
from . import first_run
from .assets import is_admin, relaunch_elevated
from .console import enable_utf8_console
from .options import CrackOptions
from .ui import controller
from .ui.app import App
from .ui.terminal_input import renderer_config, terminal_session


def _parse_args(argv: list[str]) -> dict:
    parser = argparse.ArgumentParser(description="Аудит пароля собственной Wi-Fi сети")
    parser.add_argument("--file", help="готовый захват .pcap/.pcapng или файл .22000")
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument("--wordlist", type=Path, help="свой словарь кандидатов")
    candidates.add_argument("--mask", help="маска hashcat, например 'MyHome?d?d'")
    parser.add_argument("--rules", type=Path, help="файл правил для словаря")
    parser.add_argument("--no-rules", action="store_true", help="проверять словарь без мутаций")
    parser.add_argument("--runtime", type=int, default=600, help="лимит подбора в секундах (600)")
    parser.add_argument(
        "--auto",
        action="store_true",
        help="автоматический режим: без вопросов, Enter в TUI делает то же",
    )
    parser.add_argument("--bssid", help="целевая точка доступа в файле захвата")
    parser.add_argument(
        "--scenario",
        choices=first_run.SCENARIOS,
        help="сразу открыть сценарий: network (сеть), file (готовый файл), saved (ключи Windows)",
    )
    parser.add_argument(
        "--no-welcome",
        action="store_true",
        help="не показывать первый экран с выбором сценария",
    )
    parser.add_argument("--no-elevate", action="store_true")
    opts = vars(parser.parse_args(argv))
    # --auto and --wordlist/--mask describe the same run in two ways; say so
    # instead of silently letting one of them win.
    if opts["auto"] and (opts["wordlist"] or opts["mask"] or opts["no_rules"]):
        parser.error("--auto нельзя сочетать с --wordlist, --mask или --no-rules")
    audit = CrackOptions(
        wordlist=opts["wordlist"], rules=opts["rules"], mask=opts["mask"],
        runtime=opts["runtime"], bssid=opts["bssid"], use_rules=not opts["no_rules"],
    )
    try:
        audit.validate()
    except ValueError as exc:
        parser.error(str(exc))
    opts["crack_options"] = audit
    return opts


def _elevate() -> bool:
    """Re-launch elevated; returns True if the new process owns the session."""
    print("Нужны права администратора: перезапускаю с повышением привилегий...")
    ok = relaunch_elevated()
    if not ok:
        print(
            "Не удалось получить права администратора.\n"
            "Запусти вручную: правый клик по терминалу -> \"Запуск от имени администратора\"."
        )
    return ok


async def _run(pending_path: str | None, automatic: bool = False, opts: dict | None = None) -> None:
    """Start the UI and schedule bootstrap on the controller's background loop.

    The boot task is created here rather than in a mount callback so it does not
    depend on when (or whether) the renderer flushes mount callbacks. OpenTUI's
    renderer blocks while running its frame loop, so the controller owns a
    separate event loop for the asynchronous pipeline.

    ``automatic`` is what ``--auto`` asks for: run the one-key path with no
    questions asked. With a capture file there is nothing to choose, so it starts
    immediately; otherwise the scan has to finish first to know the target.
    """
    controller.bind(None)
    if pending_path and automatic:
        controller.start_capture_run(pending_path)
    elif pending_path:
        controller.open_crack_form(capture=pending_path, from_cli=True)
    elif automatic:
        controller.boot_auto()
    else:
        # ``opts`` is optional so a caller that only wants the render loop (the
        # headless tests) does not have to fabricate a whole argparse result.
        opts = opts or {}
        controller.boot(welcome=False if opts.get("no_welcome") else None,
                        scenario=opts.get("scenario"))
    try:
        with terminal_session():
            await render(App, renderer_config())
    finally:
        controller.stop_pending()


def _strip_self_path(argv: list[str]) -> list[str]:
    """Drop any argument that is just the running executable's own path.

    Observed on Windows 11 with Windows Terminal set as the default console
    host: double-clicking the exe in Explorer launches it with its own path
    repeated as an argument, on top of the one already in ``sys.argv[0]``.
    This parser has no positional argument at all -- every option is a flag --
    so a bare token identical to the executable's path can never be real
    input; left in, it is the whole difference between a double-click that
    opens the TUI and one that prints "unrecognized arguments: <that same
    path>" and exits.
    """
    self_path = os.path.normcase(os.path.abspath(sys.argv[0]))
    return [a for a in argv if os.path.normcase(os.path.abspath(a)) != self_path]


def _ensure_cli_utf8() -> None:
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _run_doctor(argv: list[str]) -> int:
    import json
    from . import doctor

    _ensure_cli_utf8()
    parser = argparse.ArgumentParser(prog="wifi-tool --doctor", description="Диагностика окружения")
    parser.add_argument("--json", action="store_true", help="вывести диагностику в JSON")
    opts = parser.parse_args(argv)
    data = doctor.collect_diagnostics()
    if opts.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(doctor.format_diagnostics(data))
    return 0


def _run_export_loot(argv: list[str]) -> int:
    from . import exporter, loot

    _ensure_cli_utf8()
    parser = argparse.ArgumentParser(prog="wifi-tool --export-loot", description="Экспорт найденных ключей")
    parser.add_argument("path", type=Path, help="путь к файлу отчёта (.md, .json, .csv)")
    parser.add_argument("--format", choices=("md", "json", "csv"), default=None,
                        help="формат (по умолчанию по расширению файла)")
    parser.add_argument("--redact", action="store_true", help="скрыть пароли в отчёте")
    opts = parser.parse_args(argv)
    fmt = opts.format
    if not fmt:
        suffix = opts.path.suffix.lower()
        fmt = "json" if suffix == ".json" else ("csv" if suffix == ".csv" else "md")
    entries = loot.load_entries(include_potfile=True)
    out = exporter.export_loot(entries, opts.path, fmt=fmt, redact=bool(opts.redact))
    print(f"Экспортировано записей: {len(entries)} -> {out}")
    return 0


def _run_batch_crack(argv: list[str]) -> int:
    import dataclasses
    import inspect
    import json
    from . import batch_crack

    _ensure_cli_utf8()
    parser = argparse.ArgumentParser(prog="wifi-tool --batch-crack",
                                     description="Пакетный подбор всех захватов в captures/")
    parser.add_argument("--captures-dir", type=Path, default=None, help="папка с захватами")
    parser.add_argument("--wordlist", type=Path, default=None, help="словарь кандидатов")
    parser.add_argument("--rules", type=Path, default=None, help="файл правил hashcat")
    parser.add_argument("--mask", default=None, help="маска hashcat")
    parser.add_argument("--timeout", type=float, default=None, help="лимит времени, сек")
    parser.add_argument("--json", action="store_true", help="вывести результат в JSON")
    opts = parser.parse_args(argv)
    res = batch_crack.run_batch(
        opts.captures_dir,
        wordlist=opts.wordlist,
        rules=opts.rules,
        mask=opts.mask,
        timeout=opts.timeout,
    )
    if inspect.isawaitable(res):
        res = asyncio.run(res)
    if opts.json:
        payload = dataclasses.asdict(res) if dataclasses.is_dataclass(res) else res
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    else:
        print(res)
    return 0


def _run_analyze(argv: list[str]) -> int:
    import json
    from . import analyzer

    _ensure_cli_utf8()
    parser = argparse.ArgumentParser(prog="wifi-tool --analyze",
                                     description="Пассивный анализ Beacon/ProbeResp (PMF, WPS)")
    parser.add_argument("path", type=Path, help="путь к .pcap/.pcapng/.cap файлу")
    parser.add_argument("--json", action="store_true", help="вывести результат в JSON")
    opts = parser.parse_args(argv)
    try:
        records = analyzer.analyze_capture(opts.path)
    except (OSError, ValueError) as exc:
        print(f"Ошибка анализа: {exc}", file=sys.stderr)
        return 1
    if opts.json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
    else:
        print(analyzer.format_analysis(records))
    return 0


def _run_wpasec_upload(argv: list[str]) -> int:
    from . import wpasec

    _ensure_cli_utf8()
    parser = argparse.ArgumentParser(prog="wifi-tool --wpasec-upload",
                                     description="Загрузить захват на wpa-sec (opt-in)")
    parser.add_argument("path", type=Path, help="путь к файлу захвата")
    parser.add_argument("--wpasec-key", default=None, help="API-ключ wpa-sec (или WPASEC_KEY)")
    parser.add_argument("--base-url", default=wpasec.DEFAULT_BASE_URL, help="базовый URL wpa-sec")
    opts = parser.parse_args(argv)
    key = wpasec.resolve_api_key(opts.wpasec_key)
    ok, msg = wpasec.upload_capture(opts.path, key, base_url=opts.base_url)
    print(msg, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def _run_wpasec_sync(argv: list[str]) -> int:
    import dataclasses
    import json
    from . import wpasec

    _ensure_cli_utf8()
    parser = argparse.ArgumentParser(prog="wifi-tool --wpasec-sync",
                                     description="Скачать найденные пароли с wpa-sec в loot")
    parser.add_argument("--wpasec-key", default=None, help="API-ключ wpa-sec (или WPASEC_KEY)")
    parser.add_argument("--base-url", default=wpasec.DEFAULT_BASE_URL, help="базовый URL wpa-sec")
    parser.add_argument("--json", action="store_true", help="вывести результат в JSON")
    opts = parser.parse_args(argv)
    key = wpasec.resolve_api_key(opts.wpasec_key)
    try:
        added = wpasec.sync_potfile(key, base_url=opts.base_url)
    except Exception as exc:  # noqa: BLE001
        print(f"Ошибка синхронизации wpa-sec: {exc}", file=sys.stderr)
        return 1
    if opts.json:
        print(json.dumps([dataclasses.asdict(e) for e in added], ensure_ascii=False, indent=2))
    else:
        print(f"Синхронизировано новых записей wpa-sec: {len(added)}")
    return 0


def main() -> int:
    argv = _strip_self_path(sys.argv[1:])
    # ``wifi-tool --agent ...`` (or ``agent ...``) hands the run to the
    # headless audit runner in wifi_tool.agent: no TUI, no elevation, JSON on
    # stdout for an AI agent to parse. Parsed before the TUI parser, which
    # knows none of those flags.
    if argv and argv[0] in ("--agent", "agent"):
        from .agent import main as agent_main
        return agent_main(argv[1:])
    if argv and argv[0] in ("--doctor", "doctor"):
        return _run_doctor(argv[1:])
    if argv and argv[0] in ("--export-loot", "export-loot"):
        return _run_export_loot(argv[1:])
    if argv and argv[0] in ("--batch-crack", "batch-crack"):
        return _run_batch_crack(argv[1:])
    if argv and argv[0] in ("--analyze", "analyze"):
        return _run_analyze(argv[1:])
    if argv and argv[0] in ("--wpasec-upload", "wpasec-upload"):
        return _run_wpasec_upload(argv[1:])
    if argv and argv[0] in ("--wpasec-sync", "wpasec-sync"):
        return _run_wpasec_sync(argv[1:])
    opts = _parse_args(argv)
    controller.configure_cracking(opts["crack_options"])
    # Answered on the command line means answered: the choice is stored now, so
    # the welcome screen stays away on later launches too.
    if opts["scenario"]:
        first_run.remember(opts["scenario"])

    # Before anything is drawn: a Windows console left on code page 866 turns
    # every box-drawing character and Cyrillic letter into mojibake, because
    # Python writes UTF-8 and the console decodes it as CP866.
    for note in enable_utf8_console():
        print(f"[консоль] {note}")

    # enable_utf8_console exports PYTHONIOENCODING for child processes, but this
    # process's own streams were already bound to the locale at startup. Left
    # alone they keep encoding as CP1251/CP866 and every label comes out as
    # mojibake, which is what the board output used to trigger.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):  # pragma: no cover - exotic hosts
            pass

    # An existing capture needs neither scanning nor live capture, so it works
    # fine without administrator rights.
    if not opts["no_elevate"] and not opts["file"] and not is_admin():
        if _elevate():
            return 0

    asyncio.run(_run(opts["file"], opts["auto"], opts))
    return 0


