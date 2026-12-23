"""Curated high-efficiency WPA2 hashcat ruleset and strong-rules discovery.

Writes a compact (~175 rules) WPA2-focused rule file on demand when no larger
user-supplied ruleset (``OneRuleToRuleThemStill.rule``, ``hob064.rule``,
``dive.rule``) is installed under ``assets/rules/``.
"""
from __future__ import annotations

from pathlib import Path

from . import first_run, options

WPA_RULES_FILENAME = "wpa_curated.rule"

#: User-supplied heavy/strong rulesets, preferred in order if present on disk.
STRONG_RULE_NAMES: tuple[str, ...] = (
    "OneRuleToRuleThemStill.rule",
    "OneRuleToRuleThemAll.rule",
    "hob064.rule",
    "dive.rule",
)

#: Compact (~175 rules) high-hit WPA2 hashcat rules: case, digits, years,
#: symbols, prepends, leet substitutions, and combined capitalize+suffixes.
CURATED_WPA_RULES: tuple[str, ...] = (
    # Identity, case, reverse, duplicate
    ":", "c", "u", "l", "t", "C", "r", "d", "f",
    # Single digit & symbol appends
    "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9",
    "$!", "$@", "$#", "$$", "$_", "$.", "$*", "$?",
    # Common 2-digit appends
    "$0 $0", "$0 $1", "$0 $7", "$1 $0", "$1 $1", "$1 $2", "$1 $3", "$1 $4",
    "$1 $5", "$1 $9", "$2 $0", "$2 $1", "$2 $2", "$2 $3", "$2 $4", "$2 $5",
    "$2 $6", "$3 $3", "$4 $2", "$5 $5", "$6 $9", "$7 $7", "$8 $8", "$8 $9",
    "$9 $0", "$9 $5", "$9 $8", "$9 $9",
    # Common 3-6 digit appends
    "$1 $2 $3", "$3 $2 $1", "$0 $0 $0", "$1 $1 $1", "$7 $7 $7", "$8 $8 $8", "$9 $9 $9",
    "$1 $2 $3 $4", "$0 $0 $0 $0", "$1 $1 $1 $1", "$7 $7 $7 $7",
    "$1 $2 $3 $4 $5", "$1 $2 $3 $4 $5 $6",
    # Years (1980..2026 high-hit range)
    "$1 $9 $8 $0", "$1 $9 $8 $5", "$1 $9 $8 $8", "$1 $9 $8 $9",
    "$1 $9 $9 $0", "$1 $9 $9 $1", "$1 $9 $9 $2", "$1 $9 $9 $3", "$1 $9 $9 $4",
    "$1 $9 $9 $5", "$1 $9 $9 $6", "$1 $9 $9 $7", "$1 $9 $9 $8", "$1 $9 $9 $9",
    "$2 $0 $0 $0", "$2 $0 $0 $1", "$2 $0 $0 $2", "$2 $0 $0 $3", "$2 $0 $0 $4",
    "$2 $0 $0 $5", "$2 $0 $0 $6", "$2 $0 $0 $7", "$2 $0 $0 $8", "$2 $0 $0 $9",
    "$2 $0 $1 $0", "$2 $0 $1 $1", "$2 $0 $1 $2", "$2 $0 $1 $3", "$2 $0 $1 $4",
    "$2 $0 $1 $5", "$2 $0 $1 $6", "$2 $0 $1 $7", "$2 $0 $1 $8", "$2 $0 $1 $9",
    "$2 $0 $2 $0", "$2 $0 $2 $1", "$2 $0 $2 $2", "$2 $0 $2 $3", "$2 $0 $2 $4",
    "$2 $0 $2 $5", "$2 $0 $2 $6",
    # Capitalize + common suffixes
    "c $0", "c $1", "c $2", "c $3", "c $7", "c $9",
    "c $!", "c $@", "c $#", "c $_", "c $.",
    "c $0 $0", "c $0 $1", "c $1 $1", "c $1 $2", "c $2 $3", "c $2 $4",
    "c $2 $5", "c $2 $6", "c $7 $7", "c $8 $8", "c $9 $9",
    "c $1 $2 $3", "c $7 $7 $7", "c $0 $0 $0",
    "c $1 $2 $3 $4", "c $1 $2 $3 $!", "c $1 $2 $3 $4 $!",
    "c $2 $0 $2 $0", "c $2 $0 $2 $1", "c $2 $0 $2 $2", "c $2 $0 $2 $3",
    "c $2 $0 $2 $4", "c $2 $0 $2 $5", "c $2 $0 $2 $6",
    "c $2 $0 $2 $4 $!", "c $2 $0 $2 $5 $!", "c $2 $0 $2 $6 $!",
    # Uppercase / duplicate + common suffixes
    "u $1", "u $!", "u $1 $2 $3", "u $1 $2 $3 $4",
    "u $2 $0 $2 $4", "u $2 $0 $2 $5", "u $2 $0 $2 $6",
    "d $1", "d $!", "d $1 $2 $3",
    # Prepends
    "^0", "^1", "^2", "^!", "^@", "^_", "^3 ^2 ^1", "^1 ^2 ^3",
    # Symbol + digit combos
    "$1 $!", "$2 $!", "$1 $2 $3 $!", "$1 $2 $3 $4 $!",
    "$! $1", "$@ $1", "$_ $1 $2 $3",
    "$2 $0 $2 $4 $!", "$2 $0 $2 $5 $!", "$2 $0 $2 $6 $!",
    # Leet substitutions
    "sa@", "sa4", "se3", "si1", "so0", "ss5", "ss$", "st7",
    "sa4 se3", "se3 so0", "sa4 si1", "sa4 so0", "si1 so0", "sa4 se3 so0",
    "c sa@", "c sa4", "c se3", "c si1", "c so0", "c ss$",
    "c sa4 $1 $2 $3", "c se3 $1 $2 $3", "c so0 $1 $2 $3",
    # Trim + mutate
    "[", "]", "] $1", "] $1 $2 $3", "[ c",
)


def ensure_wpa_rules(dest_dir: Path | None = None) -> Path:
    """Ensure the curated WPA2 rule file exists on disk and return its path."""
    target_dir = Path(dest_dir) if dest_dir is not None else (options.ASSETS_DIR / "rules")
    content = "# Curated high-efficiency WPA2 hashcat rules (wifi_tool.rules_pack)\n" + "".join(
        f"{rule}\n" for rule in CURATED_WPA_RULES
    )
    target = target_dir / WPA_RULES_FILENAME
    try:
        if target.is_file() and target.stat().st_size > 0:
            return target
        target_dir.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target
    except OSError:
        fallback_dir = first_run.state_dir() / "rules"
        fallback_dir.mkdir(parents=True, exist_ok=True)
        fallback = fallback_dir / WPA_RULES_FILENAME
        if not fallback.is_file() or fallback.stat().st_size == 0:
            fallback.write_text(content, encoding="utf-8")
        return fallback


def find_strong_rules(assets_dir: Path | None = None) -> Path | None:
    """Return a strong user-supplied ruleset if present, else the curated WPA2 pack."""
    base = Path(assets_dir) if assets_dir is not None else options.ASSETS_DIR
    for directory in (base / "rules", base):
        for name in STRONG_RULE_NAMES:
            candidate = directory / name
            if candidate.is_file() and candidate.stat().st_size > 0:
                return candidate
    try:
        return ensure_wpa_rules(base / "rules")
    except OSError:
        return None
