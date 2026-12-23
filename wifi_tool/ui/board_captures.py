"""Browse stored board captures without starting a capture or a password run."""
from __future__ import annotations

import asyncio
import zlib
from dataclasses import dataclass
from pathlib import Path

from .. import bruce, hc22000
from ..options import ensure_captures_dir
from . import controller, dialogs, forms, state
from .actions import Action


@dataclass
class StoredCapture:
    name: str
    path: Path | None = None
    report: hc22000.ConversionReport | None = None
    error: str = ""

    @property
    def label(self) -> str:
        name = Path(self.name).stem
        if bruce.bssid_of(self.name) and len(name) > 16:
            name = name[16:]
        if self.error:
            return f"{name} · ошибка чтения"
        return f"{name} · EAPOL {len(self.report.eapol)} · PMKID {len(self.report.pmkid)}"


def _crc32_hex(data: bytes) -> str:
    return f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"


def read_stored_captures(board, destination: Path) -> list[StoredCapture]:
    """Read every saved file, refreshing local copies the board has changed.

    Uses ``wtcaps`` (name + size + CRC32) when the board supports it so
    unchanged local files are skipped without re-downloading over 115200 baud
    and downloaded files are verified against CRC32. Falls back to
    ``captures_present()`` on older firmware.
    """
    destination.mkdir(parents=True, exist_ok=True)
    entries = None
    manifest_fn = getattr(board, "list_captures_manifest", None)
    if callable(manifest_fn):
        try:
            candidate = manifest_fn()
            if isinstance(candidate, (list, tuple)):
                entries = candidate
        except bruce.BoardError:
            entries = None
    if entries is None:
        entries = board.captures_present()

    captures = []
    for entry in entries:
        capture = StoredCapture(entry.name)
        try:
            if Path(entry.name).name != entry.name or "\\" in entry.name:
                raise bruce.BoardError("плата вернула некорректное имя файла")
            path = destination / entry.name
            raw_crc = getattr(entry, "crc32", "")
            expected_crc = raw_crc if isinstance(raw_crc, str) else ""
            use_cached = False
            if expected_crc and path.is_file():
                try:
                    cached = path.read_bytes()
                    if (not entry.size or len(cached) == entry.size) and _crc32_hex(cached) == expected_crc:
                        use_cached = True
                except OSError:
                    use_cached = False
            if not use_cached:
                data = board.read_file(entry.path, size=entry.size)
                if entry.size and len(data) != entry.size:
                    raise bruce.BoardError(f"получено {len(data)} из {entry.size} байт")
                if expected_crc and _crc32_hex(data) != expected_crc:
                    raise bruce.BoardError(
                        f"ошибка CRC32 для {entry.name}: получено {_crc32_hex(data)}, ожидалось {expected_crc}"
                    )
                if not path.exists() or path.read_bytes() != data:
                    temporary = path.with_name(path.name + ".part")
                    temporary.write_bytes(data)
                    temporary.replace(path)
            capture.path = path
            capture.report = hc22000.convert(path)
        except (bruce.BoardError, hc22000.CaptureFormatError, OSError) as exc:
            capture.error = str(exc)
        captures.append(capture)
    return captures


def _show_error(message: str) -> None:
    from .widgets import wrap

    width = max(8, min(64, getattr(controller._renderer, "width", 72) - 8))
    dialogs.open_select("Ошибка чтения захвата", [
        *(Action(line, lambda: None, enabled=False) for line in wrap(message, width)),
        Action("Закрыть", lambda: None),
    ], searchable=False)


def _show_capture(capture: StoredCapture) -> None:
    if capture.error:
        _show_error(capture.error)
        return
    report = capture.report
    details = [
        capture.name,
        f"Кадров EAPOL: {report.eapol_frames}",
        f"Пар EAPOL: {len(report.eapol)} · PMKID: {len(report.pmkid)}",
    ]
    if report.truncated:
        details.append("Файл обрезан: " + report.detail)
    dialogs.open_select("Сохранённый захват", [
        *(Action(line, lambda: None, enabled=False) for line in details),
        Action("Открыть параметры", lambda: forms.open_form(capture=str(capture.path)), primary=True),
        Action("Назад к захватам", browse),
    ], searchable=False)


def browse() -> None:
    if state.phase.peek() == "crack":
        return
    wait_for_board = False
    if controller._board_busy:
        if state.live_clients_scanning.peek():
            controller.cancel_live_clients()
            wait_for_board = True
        else:
            return
    else:
        controller._board_busy = True
    loading = Action("Читаю сохранённые захваты…", lambda: None, enabled=False)
    dialogs.open_select("Захваты с платы", [loading], searchable=False)
    try:
        controller._spawn(_load(loading, wait_for_board=wait_for_board))
    except Exception:
        if not wait_for_board:
            controller._board_busy = False
        dialogs.close()
        raise


def _still_loading(loading: Action) -> bool:
    layers = dialogs.stack.peek()
    return bool(layers and any(item is loading for item in layers[-1].items))


async def _load(loading: Action, *, wait_for_board: bool = False) -> None:
    owned = not wait_for_board
    if wait_for_board:
        waited = 0.0
        while controller._board_busy and waited < 6.0:
            if not _still_loading(loading):
                return
            await asyncio.sleep(0.1)
            waited += 0.1
        if not _still_loading(loading):
            return
        if controller._board_busy:
            dialogs.close()
            _show_error("Плата занята другой операцией — повторите через пару секунд.")
            return
        controller._board_busy = True
        owned = True

    captures = []
    error = ""
    transfer = asyncio.create_task(asyncio.to_thread(_read_board))
    try:
        captures = await asyncio.shield(transfer)
    except asyncio.CancelledError:
        # The serial reader still owns the port until its blocking read ends.
        # Drain it before allowing another board operation to take the lease.
        await controller._drain(transfer)
        raise
    except Exception as exc:
        error = str(exc) or type(exc).__name__
    finally:
        if owned:
            controller._board_busy = False
    if not _still_loading(loading):
        return
    dialogs.close()
    if error:
        _show_error(error)
        return
    items = [Action(capture.label, lambda capture=capture: _show_capture(capture),
                    description=capture.name, category="Источники") for capture in captures]
    if not items:
        items.append(Action("На плате нет сохранённых файлов захвата", lambda: None, enabled=False))
    items.extend([
        Action("Обновить список", browse),
        Action("Закрыть", lambda: None),
    ])
    dialogs.open_select(f"Захваты с платы ({len(captures)})", items)


def _read_board() -> list[StoredCapture]:
    board = controller._open_board_blocking()
    try:
        if board is None:
            raise bruce.BoardError(controller._board_open_reason())
        return read_stored_captures(board, ensure_captures_dir())
    finally:
        controller._release_board(board)
