"""Safe removal of a capture file and the hash files derived from it.

Deleting a capture is an explicit action on one known file, never a directory
sweep: only suffixes this program itself accepts as captures or hc22000 hashes
are touched, symlinks are left alone, and a sibling hash is removed only when
it shares the capture's stem (``name.pcapng`` -> ``name.22000``).
"""
from __future__ import annotations

from pathlib import Path

#: Suffixes accepted as a capture or a converted hash file.
CAPTURE_SUFFIXES = frozenset({".pcap", ".cap", ".pcapng", ".22000", ".hc22000"})

#: Converted hash files that may sit next to a raw capture under the same stem.
DERIVED_SUFFIXES = (".22000", ".hc22000")


class CaptureDeleteError(RuntimeError):
    """The selected capture could not be deleted."""


def _regular(path: Path) -> bool:
    try:
        return path.is_file() and not path.is_symlink()
    except OSError:
        return False


def related_files(capture: str | Path) -> list[Path]:
    """Existing files that deleting ``capture`` would remove.

    Returns an empty list when the path is not a capture suffix or is already
    absent. The capture itself comes first, followed by any converted hash file
    sharing its stem.
    """
    target = Path(capture)
    if target.suffix.lower() not in CAPTURE_SUFFIXES:
        return []
    files: list[Path] = []
    if _regular(target):
        files.append(target)
    if target.suffix.lower() not in DERIVED_SUFFIXES:
        for suffix in DERIVED_SUFFIXES:
            derived = target.with_suffix(suffix)
            if derived not in files and _regular(derived):
                files.append(derived)
    return files


def delete_capture(capture: str | Path) -> list[Path]:
    """Delete ``capture`` and its same-stem hash siblings; return what went.

    Raises :class:`CaptureDeleteError` when the path is not a capture, nothing
    is left to remove, or any unlink fails; the message names what was already
    deleted so the caller can report the partial result honestly.
    """
    target = Path(capture)
    if target.suffix.lower() not in CAPTURE_SUFFIXES:
        raise CaptureDeleteError(f"это не файл захвата: {target.name}")
    files = related_files(target)
    if not files:
        raise CaptureDeleteError(f"файл захвата уже не найден: {target}")
    deleted: list[Path] = []
    errors: list[str] = []
    for path in files:
        try:
            path.unlink()
        except OSError as exc:
            errors.append(f"{path.name}: {exc}")
        else:
            deleted.append(path)
    if errors:
        done = ", ".join(path.name for path in deleted)
        raise CaptureDeleteError(
            "не удалось удалить: " + "; ".join(errors)
            + (f" (уже удалено: {done})" if done else "")
        )
    return deleted
