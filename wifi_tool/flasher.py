"""Safe app-only ESP32 flasher for M5StickC Plus 2 running Bruce.

CRITICAL SAFETY CONTRACT (see ``STACK.md``):
- ALWAYS writes **only** the app partition at ``0x10000`` (max ``0x4E0000``).
- NEVER writes at ``0x0`` (which would overwrite ``nvs`` at ``0x9000..0xF000``
  and break Wi-Fi) and NEVER touches LittleFS/SPIFFS (``0x4F0000``), so all
  saved Bruce settings and handshake captures remain intact.
- Forces UTF-8 environment variables so ``esptool`` does not hit the Windows
  ``cp1251`` encoding crash seen under PlatformIO upload.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import app_dir

APP_OFFSET = "0x10000"
MIN_APP_BYTES = 100 * 1024
MAX_APP_BYTES = 0x4E0000
BAUD = "921600"

_ESP_IMAGE_MAGIC = b"\xe9"
_ESP32_CHIP_ID = 0x0000
_PROGRESS_RE = re.compile(r"\((\d+)\s*%\)")
_PIO_PYTHON = Path.home() / ".platformio" / "penv" / "Scripts" / "python.exe"
_PIO_ESPTOOL = Path.home() / ".platformio" / "packages" / "tool-esptoolpy" / "esptool.py"


@dataclass(frozen=True)
class FlashResult:
    ok: bool
    message: str
    port: str = ""
    firmware: Path | None = None


def firmware_candidates() -> list[Path]:
    root = app_dir()
    return [
        root / "assets" / "firmware" / "m5stack-cplus2-wifi-toolkit.bin",
        root / "firmware" / ".pio" / "build" / "m5stack-cplus2" / "firmware.bin",
    ]


def find_firmware() -> Path | None:
    """Return the first valid local WiFi Toolkit firmware image, or None."""
    for candidate in firmware_candidates():
        if candidate.is_file():
            try:
                validate_firmware(candidate)
                return candidate
            except ValueError:
                continue
    return None


def validate_firmware(path: Path) -> None:
    """Ensure ``path`` is a valid ESP32 app image that fits inside 0x4E0000."""
    if not path.is_file():
        raise ValueError(f"Файл прошивки не найден: {path}")
    size = path.stat().st_size
    if size < MIN_APP_BYTES:
        raise ValueError(f"Файл прошивки слишком мал ({size} байт): {path.name}")
    if size > MAX_APP_BYTES:
        raise ValueError(
            f"Файл прошивки больше раздела app ({size} > {MAX_APP_BYTES} байт)"
        )
    with path.open("rb") as fh:
        header = fh.read(24)
    if len(header) < 24 or header[:1] != _ESP_IMAGE_MAGIC:
        magic = header[:1].hex() if header else "EOF"
        raise ValueError(
            f"Неверный заголовок ESP32-образа (ожидался 0xE9, получен {magic})"
        )
    chip_id = int.from_bytes(header[12:14], "little")
    if chip_id != _ESP32_CHIP_ID:
        raise ValueError(
            f"Образ собран не под ESP32 (chip_id=0x{chip_id:04X}, ожидался 0x{_ESP32_CHIP_ID:04X})"
        )


def find_esptool() -> list[str] | None:
    """Locate a runnable esptool command without requiring PlatformIO CLI."""
    if _PIO_PYTHON.is_file() and _PIO_ESPTOOL.is_file():
        return [str(_PIO_PYTHON), str(_PIO_ESPTOOL)]
    if _PIO_ESPTOOL.is_file():
        return [sys.executable, str(_PIO_ESPTOOL)]
    if importlib.util.find_spec("esptool") is not None:
        return [sys.executable, "-m", "esptool"]
    local_exe = app_dir() / "assets" / "esptool.exe"
    if local_exe.is_file():
        return [str(local_exe)]
    which = shutil.which("esptool") or shutil.which("esptool.py")
    if which:
        return [which]
    return None


def build_flash_command(
    port: str,
    firmware: Path,
    *,
    esptool_cmd: list[str] | None = None,
) -> list[str]:
    """Build the safe app-only ``0x10000`` write_flash command line."""
    clean_port = (port or "").strip()
    if not clean_port:
        raise ValueError("Не указан COM-порт для прошивки")
    validate_firmware(firmware)
    prefix = list(esptool_cmd) if esptool_cmd else (find_esptool() or [])
    if not prefix:
        raise ValueError(
            "esptool не найден. Установите PlatformIO или пакет esptool (pip install esptool)."
        )
    return [
        *prefix,
        "--chip", "esp32",
        "--port", clean_port,
        "--baud", BAUD,
        "--before", "default_reset",
        "--after", "hard_reset",
        "write_flash",
        "--flash_mode", "keep",
        "--flash_freq", "keep",
        "--flash_size", "keep",
        APP_OFFSET,
        str(firmware),
    ]


def flash_app(
    port: str,
    firmware: Path | None = None,
    *,
    on_log: Callable[[str], None] | None = None,
    on_progress: Callable[[int], None] | None = None,
    timeout: float = 180.0,
) -> FlashResult:
    """Flash the WiFi Toolkit app partition (``0x10000``) onto ``port``."""
    log = on_log or (lambda _line: None)
    clean_port = (port or "").strip()
    target_fw = firmware or find_firmware()
    if target_fw is None:
        return FlashResult(
            ok=False,
            message="Файл прошивки firmware.bin не найден (assets/firmware или firmware/.pio/build/m5stack-cplus2/).",
            port=clean_port,
        )
    try:
        cmd = build_flash_command(clean_port, target_fw)
    except ValueError as exc:
        return FlashResult(ok=False, message=str(exc), port=clean_port, firmware=target_fw)

    log(f"[прошивка] порт {clean_port}, образ {target_fw.name} ({target_fw.stat().st_size} байт), смещение {APP_OFFSET}")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    last_lines: list[str] = []
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        assert proc.stdout is not None

        def _drain_stdout() -> None:
            assert proc.stdout is not None
            try:
                for raw in proc.stdout:
                    line = raw.rstrip("\r\n")
                    if not line:
                        continue
                    last_lines.append(line)
                    if len(last_lines) > 12:
                        last_lines.pop(0)
                    match = _PROGRESS_RE.search(line)
                    if match and on_progress is not None:
                        try:
                            on_progress(max(0, min(100, int(match.group(1)))))
                        except ValueError:
                            pass
                    log(f"[esptool] {line}")
            except Exception:
                pass

        reader = threading.Thread(target=_drain_stdout, name="esptool-stdout", daemon=True)
        reader.start()
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.stdout.close()
            except Exception:
                pass
            reader.join(timeout=1.0)
            return FlashResult(
                ok=False,
                message="Прошивка превысила таймаут. Проверьте кабель и повторите.",
                port=clean_port,
                firmware=target_fw,
            )
        reader.join(timeout=2.0)
    except OSError as exc:
        return FlashResult(
            ok=False,
            message=f"Не удалось запустить esptool: {exc}",
            port=clean_port,
            firmware=target_fw,
        )

    if code != 0:
        detail = last_lines[-1] if last_lines else f"код {code}"
        return FlashResult(
            ok=False,
            message=f"Ошибка прошивки (код {code}): {detail}",
            port=clean_port,
            firmware=target_fw,
        )
    if on_progress is not None:
        on_progress(100)
    return FlashResult(
        ok=True,
        message=f"Прошивка WiFi Toolkit успешно записана на {clean_port} ({APP_OFFSET}).",
        port=clean_port,
        firmware=target_fw,
    )
