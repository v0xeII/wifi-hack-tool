"""Headless Wi-Fi audit runner for AI agents (OpenCode).

    uv run python -m wifi_tool.agent --json

Scans the networks Windows can see, reduces every SSID to one target (the
strongest BSSID) and runs the same automatic recovery ladder as the TUI
(:func:`wifi_tool.pipeline.auto_attack`) on each one. JSON goes to stdout,
progress goes to stderr, so a calling agent can parse the result without
scraping log lines.

A matching capture already in ``captures/`` is tried before a live capture
unless ``--live`` is given: on a machine whose adapter has no monitor mode
that is the only way a captured handshake can still be checked. Every network
gets an explicit status (``found``, ``open``, ``not_found``, ``unsupported``,
``unconfirmed``, ``error``, ``scanned``) -- a blocked capture is reported as
an error with its reason, never as a found or missing password.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Sequence

from . import __version__, pipeline
from .models import CrackResult, Network
from .options import validate_mask

CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")
DEFAULT_CAPTURE_DIR = pipeline.ASSETS_DIR.parent / "captures"
DEFAULT_RUNTIME = 600
DEFAULT_SCAN_TIMEOUT = 20.0


def _ensure_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):  # pragma: no cover - exotic hosts
            pass


def group_networks(networks: Iterable[Network]) -> list[Network]:
    """One target per SSID, keeping the strongest BSSID; hidden stay per BSSID.

    ``netsh`` repeats one SSID once per BSSID (2.4/5 GHz, mesh nodes). They
    share the WPA key, so testing the strongest one is enough and repeating
    the full ladder for every radio would only multiply the time.
    """
    best: dict[str, Network] = {}
    for net in networks:
        ssid = (net.ssid or "").strip()
        key = f"ssid:{ssid.casefold()}" if ssid else f"bssid:{net.bssid.lower()}"
        current = best.get(key)
        if current is None or net.signal > current.signal:
            best[key] = net
    return sorted(best.values(),
                  key=lambda n: (-n.signal, (n.ssid or "").casefold(), n.bssid.lower()))


def _bssids_for(target: Network, networks: Sequence[Network]) -> list[str]:
    if target.ssid:
        peers = [n for n in networks if n.ssid == target.ssid]
    else:
        peers = [target]
    return sorted({n.bssid for n in peers if n.bssid})


def _channels_for(target: Network, networks: Sequence[Network]) -> list[int]:
    if target.ssid:
        peers = [n for n in networks if n.ssid == target.ssid]
    else:
        peers = [target]
    return sorted({n.channel for n in peers if n.channel})


def find_saved_capture(network: Network, directory: Path) -> Path | None:
    """Newest capture in ``directory`` matching this BSSID by name or content."""
    if not directory.is_dir():
        return None
    compact = (network.bssid or "").replace(":", "").replace("-", "").lower()
    if len(compact) == 12:
        matches: list[Path] = []
        for path in directory.iterdir():
            if not path.is_file() or path.suffix.lower() not in CAPTURE_SUFFIXES:
                continue
            stem = path.stem.lower().replace(":", "").replace("-", "")
            if compact in stem:
                matches.append(path)
        if matches:
            matches.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            return matches[0]
    from . import capture_index

    return capture_index.find_for(network.bssid or "", network.ssid or "", captures_dir=directory)


def _unsupported_note(network: Network) -> str:
    if network.is_open:
        return "Открытая сеть: пароль для подключения не требуется."
    if network.is_wep:
        return "WEP: автоматический офлайн-подбор эту схему не поддерживает."
    if network.is_wpa3_only:
        return ("WPA3-only (SAE): офлайн-рукопожатие недоступно, ключ можно "
                "взять только из сохранённого профиля Windows.")
    return ("Схема защиты не подходит для офлайн-подбора: нужна "
            "WPA/WPA2-Personal (PSK).")


def make_entry(
    network: Network,
    *,
    status: str,
    password: str | None = None,
    method: str = "",
    verified: bool | None = None,
    elapsed: float = 0.0,
    error: str = "",
    remedy: str = "",
    note: str = "",
    source: str = "scan",
    capture_file: str = "",
    networks: Sequence[Network] | None = None,
) -> dict[str, Any]:
    """One JSON-ready audit record for ``network``."""
    entry: dict[str, Any] = {
        "ssid": network.ssid,
        "bssid": network.bssid,
        "channel": network.channel,
        "signal": network.signal,
        "auth": network.auth,
        "protection": network.protection,
        "crackable": bool(network.crackable),
        "open": bool(network.is_open),
        "bssids": _bssids_for(network, networks) if networks is not None else [network.bssid],
        "channels": _channels_for(network, networks) if networks is not None else [network.channel],
        "status": status,
        "password": password,
        "method": method,
        "verified": verified,
        "elapsed_seconds": round(max(0.0, float(elapsed)), 3),
        "error": error,
        "remedy": remedy,
        "note": note,
        "source": source,
    }
    if capture_file:
        entry["capture_file"] = capture_file
    return entry


def entry_from_result(
    network: Network,
    result: CrackResult,
    *,
    source: str,
    capture_file: str = "",
    networks: Sequence[Network] | None = None,
) -> dict[str, Any]:
    """Turn a :class:`CrackResult` into a stable status record."""
    if result.success:
        note = "Пароль подтверждён проверкой хэша." if result.verified is True else ""
        return make_entry(
            network, status="found", password=result.password,
            method=result.method, verified=result.verified,
            elapsed=result.elapsed, error=result.error, remedy=result.remedy,
            note=note, source=source, capture_file=capture_file, networks=networks,
        )
    if result.password and result.verified is False:
        return make_entry(
            network, status="unconfirmed", password=result.password,
            method=result.method, verified=False, elapsed=result.elapsed,
            error=result.error, remedy=result.remedy,
            note="Кандидат из сохранённого профиля не подтверждён рукопожатием.",
            source=source, capture_file=capture_file, networks=networks,
        )
    return make_entry(
        network, status="not_found", password=None, method=result.method,
        verified=result.verified, elapsed=result.elapsed, error=result.error,
        remedy=result.remedy, note="Пароль не найден среди проверенных кандидатов.",
        source=source, capture_file=capture_file, networks=networks,
    )


def entry_from_error(
    network: Network,
    exc: BaseException,
    *,
    elapsed: float,
    source: str,
    capture_file: str = "",
    networks: Sequence[Network] | None = None,
) -> dict[str, Any]:
    """A pipeline refusal is ``unsupported`` when the scheme cannot be cracked."""
    message = str(exc)
    remedy = getattr(exc, "remedy", "")
    if not network.crackable and not network.is_open:
        return make_entry(
            network, status="unsupported", elapsed=elapsed, error="",
            note=_unsupported_note(network), source=source,
            capture_file=capture_file, networks=networks,
        )
    return make_entry(
        network, status="error", elapsed=elapsed, error=message, remedy=remedy,
        source=source, capture_file=capture_file, networks=networks,
    )


def readiness_payload(r: pipeline.Readiness | None,
                      error: str = "") -> dict[str, Any] | None:
    if r is None:
        return None
    payload: dict[str, Any] = {
        "admin": bool(r.admin),
        "adapter": r.adapter.name if r.adapter else None,
        "adapter_description": r.adapter.description if r.adapter else None,
        "can_scan": bool(r.can_scan),
        "can_crack": bool(r.can_crack),
        "hashcat": str(r.hashcat) if r.hashcat else None,
        "wordlist": str(r.wordlist) if r.wordlist else None,
        "rules": str(r.rules) if r.rules else None,
        "backend": r.backend.title if r.backend else None,
        "interface": r.iface.name if r.iface else None,
        "capture_problem": r.capture_problem,
        "problems": list(r.problems),
    }
    if error:
        payload["error"] = error
    return payload


def _phase_label(phase: str) -> str:
    return {
        "saved": "профиль Windows",
        "capture": "захват",
        "convert": "конвертация",
        "crack": "подбор",
    }.get(phase, phase)


async def run_audit(
    args: argparse.Namespace,
    *,
    scan_fn: Callable[..., Awaitable[list[Network]]] = pipeline.scan_networks,
    readiness_fn: Callable[[], pipeline.Readiness] = pipeline.check_readiness,
    attack_fn: Callable[..., Awaitable[CrackResult]] = pipeline.auto_attack,
    log_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Scan, run the ladder per target and return the JSON-ready payload."""
    started = time.monotonic()
    logs: list[str] = []

    def log(line: str) -> None:
        logs.append(line)
        if not getattr(args, "quiet", False):
            print(line, file=sys.stderr, flush=True)
        if log_fn is not None:
            log_fn(line)

    networks: list[Network] = []
    fatal = ""
    try:
        networks = await scan_fn(
            on_log=log,
            timeout=float(getattr(args, "scan_timeout", DEFAULT_SCAN_TIMEOUT)),
        )
    except pipeline.PipelineError as exc:
        fatal = str(exc)
        log(f"[ошибка сканирования] {fatal}")
    except Exception as exc:  # noqa: BLE001 - still produce an answer
        fatal = f"{type(exc).__name__}: {exc}"
        log(f"[ошибка сканирования] {fatal}")

    targets = group_networks(networks)
    wanted_ssids = [s for s in (getattr(args, "ssid", None) or []) if s]
    if wanted_ssids:
        wanted = {s.casefold() for s in wanted_ssids}
        targets = [t for t in targets if (t.ssid or "").casefold() in wanted]
    skipped_limit = 0
    max_networks = int(getattr(args, "max_networks", 0) or 0)
    if max_networks > 0 and len(targets) > max_networks:
        skipped_limit = len(targets) - max_networks
        targets = targets[:max_networks]

    readiness: pipeline.Readiness | None = None
    readiness_error = ""
    if not fatal:
        try:
            readiness = await asyncio.to_thread(readiness_fn)
        except Exception as exc:  # noqa: BLE001
            readiness_error = f"{type(exc).__name__}: {exc}"
            log(f"[readiness] {readiness_error}")

    entries: list[dict[str, Any]] = []
    if not fatal:
        scan_only = bool(getattr(args, "scan_only", False))
        live_only = bool(getattr(args, "live", False))
        capture_dir = Path(getattr(args, "capture_dir", DEFAULT_CAPTURE_DIR) or DEFAULT_CAPTURE_DIR)
        for target in targets:
            label = target.label
            if scan_only:
                entries.append(make_entry(
                    target, status="scanned", note="Только сканирование (--scan-only).",
                    source="scan", networks=networks,
                ))
                continue
            if target.is_open:
                entries.append(make_entry(
                    target, status="open", password=None,
                    note=_unsupported_note(target), source="scan", networks=networks,
                ))
                continue
            if not target.crackable:
                # WEP, WPA3-only, enterprise: the offline ladder cannot help
                # them, so report the reason instead of spending the budget.
                entries.append(make_entry(
                    target, status="unsupported", password=None,
                    note=_unsupported_note(target), source="scan", networks=networks,
                ))
                continue

            saved = None if live_only else find_saved_capture(target, capture_dir)
            source = "capture" if saved is not None else "live"
            capture_file = str(saved) if saved is not None else ""
            log(f"\n=== {label} ({target.bssid}) — {source} ===")

            def on_log(line: str, _label: str = label) -> None:
                log(f"[{_label}] {line}")

            def on_phase(phase: str, _label: str = label) -> None:
                log(f"[{_label}] этап: {_phase_label(phase)}")

            t0 = time.monotonic()
            try:
                result = await attack_fn(
                    target,
                    readiness=readiness,
                    capture_seconds=int(getattr(args, "capture_seconds", pipeline.CAPTURE_SECONDS)),
                    deauth=bool(getattr(args, "deauth", False)),
                    capture_path=saved,
                    wordlist=getattr(args, "wordlist", None),
                    mask=getattr(args, "mask", None),
                    total_runtime=float(getattr(args, "runtime", DEFAULT_RUNTIME)),
                    cb=pipeline.Callbacks(on_log=on_log, on_phase=on_phase),
                )
                entry = entry_from_result(
                    target, result, source=source, capture_file=capture_file,
                    networks=networks,
                )
            except pipeline.PipelineError as exc:
                entry = entry_from_error(
                    target, exc, elapsed=time.monotonic() - t0,
                    source=source, capture_file=capture_file, networks=networks,
                )
            except Exception as exc:  # noqa: BLE001 - keep testing the rest
                entry = make_entry(
                    target, status="error", elapsed=time.monotonic() - t0,
                    error=f"{type(exc).__name__}: {exc}", source=source,
                    capture_file=capture_file, networks=networks,
                )
            entries.append(entry)

    summary: dict[str, Any] = {
        "networks_scanned": len(networks),
        "targets": len(targets),
        "skipped_limit": skipped_limit,
    }
    for entry in entries:
        status = entry["status"]
        summary[status] = summary.get(status, 0) + 1
    summary["found_passwords"] = summary.get("found", 0)

    payload: dict[str, Any] = {
        "tool": "wifi_tool.agent",
        "version": __version__,
        "ok": not fatal,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "options": {
            "scan_only": bool(getattr(args, "scan_only", False)),
            "live": bool(getattr(args, "live", False)),
            "runtime_per_network": float(getattr(args, "runtime", DEFAULT_RUNTIME)),
            "capture_seconds": int(getattr(args, "capture_seconds", pipeline.CAPTURE_SECONDS)),
            "deauth": bool(getattr(args, "deauth", False)),
            "mask": getattr(args, "mask", None),
            "wordlist": str(getattr(args, "wordlist", "") or "") or None,
            "ssid_filter": wanted_ssids,
        },
        "readiness": readiness_payload(readiness, readiness_error),
        "networks": entries,
        "summary": summary,
    }
    if fatal:
        payload["error"] = fatal
    return payload


def format_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2)


def format_text(payload: dict[str, Any]) -> str:
    lines: list[str] = []
    summary = payload.get("summary", {})
    lines.append(
        f"Wi-Fi аудит (агент) — сетей видно {summary.get('networks_scanned', 0)}, "
        f"целей {summary.get('targets', 0)}"
    )
    r = payload.get("readiness")
    if isinstance(r, dict):
        lines.append(
            f"Адаптер: {r.get('adapter') or 'нет'} | hashcat: {r.get('hashcat') or 'нет'} | "
            f"словарь: {r.get('wordlist') or 'нет'} | админ: {'да' if r.get('admin') else 'нет'}"
        )
        if r.get("capture_problem"):
            lines.append(f"Захват: {r['capture_problem']}")
        problems = r.get("problems") or []
        for problem in problems:
            lines.append(f"  [!] {problem}")
    if payload.get("error"):
        lines.append(f"ОШИБКА: {payload['error']}")
    for entry in payload.get("networks", []):
        lines.append("")
        ssid = entry.get("ssid") or "(hidden)"
        lines.append(f"{ssid}  [{entry.get('status')}]")
        lines.append(
            f"  BSSID: {entry.get('bssid')}  каналы: "
            f"{','.join(str(c) for c in entry.get('channels', []))}  "
            f"сигнал: {entry.get('signal')}%  защита: "
            f"{entry.get('auth') or '?'} / {entry.get('protection') or '?'}"
        )
        if entry.get("password") is not None:
            verified = {True: "подтверждён", False: "НЕ подтверждён", None: "не проверен"}[
                entry.get("verified")
            ]
            lines.append(f"  пароль: {entry['password']}  ({verified})")
        if entry.get("method"):
            lines.append(f"  метод: {entry['method']}")
        if entry.get("source"):
            extra = f" — {entry['capture_file']}" if entry.get("capture_file") else ""
            lines.append(f"  источник: {entry['source']}{extra}")
        if entry.get("note"):
            lines.append(f"  примечание: {entry['note']}")
        if entry.get("error"):
            lines.append(f"  ошибка: {entry['error']}")
        if entry.get("remedy"):
            lines.append(f"  что делать: {entry['remedy']}")
    lines.append("")
    parts = [f"{key}={value}" for key, value in summary.items()]
    lines.append("Итог: " + ", ".join(parts))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi_tool.agent",
        description="Автоматический аудит доступных Wi-Fi сетей для ИИ-агента",
    )
    parser.add_argument("--json", action="store_true",
                        help="вывести результат в JSON (для OpenCode)")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="формат вывода (по умолчанию text)")
    parser.add_argument("--scan-only", action="store_true",
                        help="только просканировать сети, не запускать подбор")
    parser.add_argument("--ssid", action="append", metavar="NAME",
                        help="проверять только эту сеть (можно несколько раз)")
    parser.add_argument("--runtime", type=int, default=DEFAULT_RUNTIME,
                        help=f"лимит подбора на сеть, секунд (по умолчанию {DEFAULT_RUNTIME})")
    parser.add_argument("--capture-seconds", type=int, default=pipeline.CAPTURE_SECONDS,
                        help="сколько слушать захват на сеть, секунд")
    parser.add_argument("--scan-timeout", type=float, default=DEFAULT_SCAN_TIMEOUT,
                        help="таймаут сканирования netsh, секунд")
    parser.add_argument("--deauth", action="store_true",
                        help="отправлять деаут для ускорения рукопожатия")
    parser.add_argument("--live", action="store_true",
                        help="не использовать готовые захваты из captures/")
    parser.add_argument("--capture-dir", type=Path, default=DEFAULT_CAPTURE_DIR,
                        help=f"папка готовых захватов (по умолчанию {DEFAULT_CAPTURE_DIR})")
    parser.add_argument("--max-networks", type=int, default=0,
                        help="проверить не больше N сетей (0 — все)")
    parser.add_argument("--wordlist", type=Path,
                        help="свой словарь кандидатов")
    parser.add_argument("--mask", help="маска hashcat (первым этапом)")
    parser.add_argument("--quiet", action="store_true",
                        help="не печатать прогресс в stderr")
    parser.add_argument("--output", type=Path,
                        help="сохранить вывод в файл")
    parser.add_argument("--report", type=Path,
                        help="экспортировать отчёт в md/json/csv (по расширению файла)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.runtime <= 0:
        parser.error("--runtime должен быть больше 0")
    if args.capture_seconds <= 0:
        parser.error("--capture-seconds должен быть больше 0")
    if args.max_networks < 0:
        parser.error("--max-networks не может быть отрицательным")
    if args.mask is not None:
        try:
            validate_mask(args.mask)
        except ValueError as exc:
            parser.error(f"--mask: {exc}")

    try:
        payload = asyncio.run(run_audit(args))
    except KeyboardInterrupt:
        print("Прервано.", file=sys.stderr)
        return 130
    as_json = bool(args.json or args.format == "json")
    rendered = format_json(payload) if as_json else format_text(payload)
    print(rendered)
    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Не удалось сохранить {args.output}: {exc}", file=sys.stderr)
    if getattr(args, "report", None):
        from . import exporter

        suffix = args.report.suffix.lower()
        fmt = "json" if suffix == ".json" else ("csv" if suffix == ".csv" else "md")
        try:
            exporter.export_agent_report(payload, args.report, fmt=fmt)
        except (OSError, ValueError) as exc:
            print(f"Не удалось экспортировать отчёт {args.report}: {exc}", file=sys.stderr)
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
