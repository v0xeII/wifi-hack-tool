"""Hashcat hybrid (-a 6 / -a 7) and combinator (-a 1) attack helpers.

Additive module for WPA2-PSK cracking:
- ``-a 6`` (Wordlist + Mask): appends digit/year suffixes (``?d?d``, ``?d?d?d``,
  ``?d?d?d?d``) to high-yield wordlists.
- ``-a 7`` (Mask + Wordlist): prepends digit prefixes (``?d?d``) to wordlists.
- ``-a 1`` (Combinator): concatenates two wordlists.

Provides mask syntax validation for partial (1..63 byte) hybrid masks, exact
keyspace calculation, and default high-yield stage builders for the auto ladder.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

HYBRID_WORDLIST_MASK = 6
HYBRID_MASK_WORDLIST = 7
COMBINATOR_MODE = 1

#: Hashcat built-in mask charset sizes.
MASK_CHARSETS: dict[str, int] = {
    "d": 10,
    "l": 26,
    "u": 26,
    "s": 33,
    "a": 95,
    "h": 16,
    "H": 16,
    "b": 256,
}

#: Default high-yield hybrid masks applied to the quick (top-4800) wordlist.
QUICK_HYBRID_SPECS: tuple[tuple[str, str, str, int], ...] = (
    ("hybrid_quick_d2", "частые + 2 цифры (?d?d)", "?d?d", HYBRID_WORDLIST_MASK),
    ("hybrid_prefix_quick_d2", "2 цифры + частые (?d?d + словарь)", "?d?d", HYBRID_MASK_WORDLIST),
    ("hybrid_quick_d3", "частые + 3 цифры (?d?d?d)", "?d?d?d", HYBRID_WORDLIST_MASK),
    ("hybrid_quick_d4", "частые + 4 цифры/год (?d?d?d?d)", "?d?d?d?d", HYBRID_WORDLIST_MASK),
)

#: Default high-yield hybrid masks applied to the per-network targeted list.
TARGETED_HYBRID_SPECS: tuple[tuple[str, str, str, int], ...] = (
    ("hybrid_prefix_targeted_d2", "2 цифры + кандидаты сети (?d?d + сеть)", "?d?d", HYBRID_MASK_WORDLIST),
    ("hybrid_targeted_d2", "кандидаты сети + 2 цифры (?d?d)", "?d?d", HYBRID_WORDLIST_MASK),
)


@dataclass(frozen=True)
class HybridSpec:
    """Declarative specification of one hybrid stage for the auto ladder."""

    key: str
    title: str
    wordlist: Path
    mask: str
    attack_mode: int


def validate_hybrid_mask(mask: str) -> None:
    """Validate hashcat mask syntax for a hybrid prefix/suffix (1..63 bytes)."""
    if not mask:
        raise ValueError("Маска для гибридной атаки не может быть пустой")
    if mask.startswith("-"):
        raise ValueError("Маска не должна начинаться с дефиса")
    length = 0
    i = 0
    while i < len(mask):
        if mask[i] == "?":
            i += 1
            if i == len(mask) or mask[i] not in "ludsabhH?":
                raise ValueError("Неизвестный символ маски; доступны ?l ?u ?d ?s ?a ?b ?h ?H и ??")
            length += 1
        else:
            length += len(mask[i].encode("utf-8"))
        i += 1
    if not 1 <= length <= 63:
        raise ValueError("Для гибридной атаки длина маски должна быть от 1 до 63 байт")


def mask_keyspace(mask: str) -> float:
    """Return the exact candidate count of ``mask`` across hashcat charsets."""
    total = 1.0
    i = 0
    n = len(mask)
    while i < n:
        if mask[i] == "?" and i + 1 < n:
            ch = mask[i + 1]
            if ch != "?":
                total *= MASK_CHARSETS.get(ch, 1)
            i += 2
        else:
            i += 1
    return total


def hybrid_candidates(wordlist_lines: float, mask: str) -> float:
    """Total candidates for a hybrid (-a 6 / -a 7) run: ``lines * keyspace(mask)``."""
    lines = max(0.0, float(wordlist_lines))
    if lines == 0.0 or not mask:
        return 0.0
    return lines * mask_keyspace(mask)


def combinator_candidates(left_lines: float, right_lines: float) -> float:
    """Total candidates for a combinator (-a 1) run: ``left * right``."""
    return max(0.0, float(left_lines)) * max(0.0, float(right_lines))


def build_hybrid_stages(
    *,
    targeted: Path | None = None,
    quick: Path | None = None,
) -> list[HybridSpec]:
    """Assemble high-yield hybrid stages for the available wordlists on disk."""
    specs: list[HybridSpec] = []
    if quick is not None and quick.is_file():
        for key, title, mask, mode in QUICK_HYBRID_SPECS:
            specs.append(HybridSpec(key=key, title=title, wordlist=quick, mask=mask, attack_mode=mode))
    if targeted is not None and targeted.is_file():
        for key, title, mask, mode in TARGETED_HYBRID_SPECS:
            specs.append(HybridSpec(key=key, title=title, wordlist=targeted, mask=mask, attack_mode=mode))
    return specs
