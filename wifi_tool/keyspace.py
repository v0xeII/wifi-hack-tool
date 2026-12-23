"""RU/CIS human-password keyspace, calendar dates, and Russian phone masks.

Additive candidate generator for WPA2-PSK cracking:
- Valid calendar dates (``DDMMYYYY`` and ``YYYYMMDD``), prioritizing 1970..2010.
- Curated RU/CIS Latin transliteration & EN-keyboard layout bases for ``-a 6``
  hybrid suffix attacks.
- Ready-to-crack WPA-PSK (8..63 bytes) candidates combining dates + mutated bases.
- Top Russian mobile phone masks (``89XX?d?d?d?d?d?d?d``, 10^7 each).
"""
from __future__ import annotations

import calendar
from pathlib import Path
from typing import Sequence

MIN_PSK_BYTES = 8
MAX_PSK_BYTES = 63
MIN_BASE_BYTES = 4
MAX_BASE_BYTES = 24

#: Top Russian mobile operator prefixes (11-digit ``89XXXXXXXXX`` format).
RU_PHONE_PREFIXES: tuple[str, ...] = (
    "8916", "8926", "8903", "8999", "8985", "8915", "8925", "8905",
    "8906", "8910", "8911", "8921", "8950", "8960", "8965", "8977",
)

_PRIORITY_YEAR_START = 1970
_PRIORITY_YEAR_END = 2010

_RU_NAMES: tuple[str, ...] = (
    # Male names & diminutives (Latin translit)
    "alexander", "alexandr", "sasha", "shura", "sergey", "sergei", "serega",
    "dmitry", "dmitriy", "dima", "dimon", "andrey", "andrei", "aleksey",
    "alexey", "lesha", "maxim", "maksim", "maks", "ivan", "vanya", "mikhail",
    "misha", "nikolay", "kolya", "pavel", "pasha", "roman", "roma", "vladimir",
    "vova", "vlad", "denis", "anton", "artem", "artyom", "evgeny", "evgeniy",
    "zhenya", "igor", "oleg", "viktor", "victor", "vitya", "yury", "yuri",
    "yura", "konstantin", "kostya", "kirill", "ilya", "nikita", "egor",
    "danil", "daniil", "timur", "ruslan", "artur", "vadim", "vitaly",
    "vitaliy", "stanislav", "stas", "boris", "valery", "valera", "vasily",
    "vasya", "vyacheslav", "slava", "georgy", "gosha", "grigory", "grisha",
    "leonid", "lenya", "petr", "petya", "stepan", "stepa", "fedor", "fedya",
    "yaroslav", "bogdan", "gleb", "matvey", "arseny", "mark", "eduard",
    "albert", "marat", "renat", "eldar", "tamerlan", "rustam", "damir",
    # Female names & diminutives
    "elena", "lena", "olga", "olya", "natalya", "natalia", "natasha",
    "tatiana", "tatyana", "tanya", "irina", "ira", "svetlana", "sveta",
    "ekaterina", "katya", "anna", "anya", "maria", "mariya", "masha",
    "anastasia", "nastya", "yulia", "julia", "yulya", "daria", "darya",
    "dasha", "victoria", "viktoria", "vika", "marina", "galina", "galya",
    "lyudmila", "lyuda", "valentina", "valya", "nadezhda", "nadya", "larisa",
    "oksana", "alina", "polina", "ksenia", "ksusha", "valeria", "lera",
    "kristina", "diana", "veronika", "nika", "alisa", "sofia", "sonya",
    "milana", "karina", "olesya", "evgenia", "lyubov", "lyuba", "tamara",
    "inna", "alla", "vera", "nina", "rita", "margarita", "elizaveta", "liza",
    "varvara", "varya", "uliana", "kira", "angelina", "albina", "dinara",
)

_RU_CITIES: tuple[str, ...] = (
    "moscow", "moskva", "piter", "novosibirsk", "ekaterinburg", "kazan",
    "samara", "omsk", "chelyabinsk", "rostov", "volgograd", "perm",
    "krasnoyarsk", "voronezh", "saratov", "krasnodar", "tolyatti", "izhevsk",
    "barnaul", "ulyanovsk", "irkutsk", "khabarovsk", "yaroslavl", "vladivostok",
    "tyumen", "sochi", "kaliningrad", "minsk", "almaty", "astana", "kiev",
    "kyiv", "tashkent", "baku", "erevan", "tbilisi", "bishkek", "siberia",
    "ural", "kavkaz", "crimea", "krym",
)

#: Common Russian words typed on an English keyboard layout.
_EN_LAYOUT_RU: tuple[str, ...] = (
    "ghbdtn",    # привет
    "gfhjkm",    # пароль
    "vjcrdf",    # москва
    "rjvg.nth",  # компьютер
    "bynthytn",  # интернет
    "ljvfiybq",  # домашний
    "cfif",      # саша
    "vfif",      # маша
    "lbfyf",     # диана
    "rfnz",      # катя
    "yfcnz",     # настя
    "lfif",      # даша
    "jkmuf",     # ольга
    "ktif",      # леша
    "lbvf",      # дима
    "cthutq",    # сергей
    "fylhtq",    # андрей
    "fktrctq",   # алексей
    "vfrcbv",    # максим
    "rkfcc",     # класс
    "cegth",     # супер
    "k.,jdm",    # любовь
    "cxfcnmt",   # счастье
    "cjkywt",    # солнце
    "rjirf",     # кошка
    "cj,frf",    # собака
    "rjnbr",     # котик
    "pfqrf",     # зайка
    "vfvf",      # мама
    "gfgf",      # папа
    "ctvmz",     # семья
    "lhepmz",    # друзья
    "hf,jnf",    # работа
    "irjkf",     # школа
    "hjccbz",    # россия
    "gbnth",     # питер
    "rbtd",      # киев
    "vbycr",     # минск
    "gj,tlf",    # победа
    "drjynfrnt", # вконтакте
    "zyltrc",    # яндекс
    "hjenth",    # роутер
    "dfqafq",    # вайфай
    "vbif",      # миша
    "djdf",      # вова
    "gfif",      # паша
    "ntktajy",   # телефон
    "rjyatnf",   # конфета
    "ujhjl",     # город
    "ptvkz",     # земля
    "dtcyf",     # весна
    "ktnj",      # лето
    "jctym",     # осень
    "pbvf",      # зима
    "lj,hj",     # добро
    "pfdnhf",    # завтра
    "ctujlyz",   # сегодня
    "vthctltc",  # мерседес
    "njqjnf",    # тойота
    "cgfhnfr",   # спартак
    "ptybn",     # зенит
    "lbyfvj",    # динамо
)

_RU_WORDS: tuple[str, ...] = (
    "privet", "parol", "domashniy", "domashny", "semya", "mama", "papa",
    "babushka", "dedushka", "sestra", "brat", "dochka", "synok", "lyubov",
    "solnce", "solntse", "kotik", "koshka", "sobaka", "zayka", "malysh",
    "radost", "schastye", "druzya", "rabota", "shkola", "rossiya", "russia",
    "rodina", "pobeda", "zvezda", "kosmos", "vostok", "zapad", "sever",
    "vesna", "leto", "osen", "zima", "dobro", "super", "klass", "krutoy",
    "master", "komputer", "telefon", "internet", "router", "vayfay",
    "kvartira", "dacha", "garazh", "ofis", "magazin", "kafe", "medved",
    "volk", "bars", "sokol", "orel", "drakon", "tiger", "bmwclub", "lada",
)

_RU_ISPS_AND_CLUBS: tuple[str, ...] = (
    # ISPs & routers
    "rostelecom", "beeline", "megafon", "tele2", "domru", "mgts", "akado",
    "onlime", "netbynet", "yota", "keenetic", "zyxel", "tplink", "dlink",
    "huawei", "xiaomi", "asus", "mikrotik", "tenda", "mercusys", "netgear",
    "linksys", "sagemcom", "eltex", "sercomm", "kyivstar", "beltelecom",
    "kazakhtelecom",
    # Sports clubs
    "spartak", "zenit", "cska", "dynamo", "dinamo", "lokomotiv", "rubin",
    "torpedo", "shakhtar", "kairat", "barys", "avangard", "salavat",
)

_CANDIDATE_SUFFIXES: tuple[str, ...] = (
    "123", "1234", "12345", "123456",
    "2020", "2021", "2022", "2023", "2024", "2025", "2026",
    "!", "00", "01", "07", "11", "22", "33", "55", "69", "77", "88", "99",
    "000", "777", "888", "999", "1990", "1995", "2000",
)


def _is_valid_psk(value: str) -> bool:
    if not value or value != value.strip():
        return False
    raw = value.encode("utf-8", "ignore")
    return MIN_PSK_BYTES <= len(raw) <= MAX_PSK_BYTES


def generate_dates(start_year: int = 1950, end_year: int = 2026) -> list[str]:
    """Generate valid calendar dates (``DDMMYYYY`` and ``YYYYMMDD``), deduplicated.

    Years in ``1970..2010`` are emitted first because they cover the majority
    of real-world birthdate passwords. Invalid dates (e.g. Feb 29 on non-leap
    years, Feb 30, Apr 31) are never generated.
    """
    if start_year > end_year:
        return []
    priority = [
        y for y in range(max(start_year, _PRIORITY_YEAR_START),
                         min(end_year, _PRIORITY_YEAR_END) + 1)
    ]
    priority_set = set(priority)
    ordered_years = priority + [y for y in range(start_year, end_year + 1) if y not in priority_set]

    out: list[str] = []
    seen: set[str] = set()
    for year in ordered_years:
        for month in range(1, 13):
            days = calendar.monthrange(year, month)[1]
            for day in range(1, days + 1):
                for formatted in (
                    f"{day:02d}{month:02d}{year:04d}",
                    f"{year:04d}{month:02d}{day:02d}",
                ):
                    if formatted not in seen:
                        seen.add(formatted)
                        out.append(formatted)
    return out


def generate_ru_cis_bases() -> list[str]:
    """Curated compact list of RU/CIS base words (4..24 ASCII bytes) for ``-a 6``."""
    out: list[str] = []
    seen: set[str] = set()
    for group in (_RU_NAMES, _RU_CITIES, _EN_LAYOUT_RU, _RU_WORDS, _RU_ISPS_AND_CLUBS):
        for word in group:
            try:
                raw = word.encode("ascii")
            except UnicodeEncodeError:
                continue
            if not (MIN_BASE_BYTES <= len(raw) <= MAX_BASE_BYTES):
                continue
            if word not in seen:
                seen.add(word)
                out.append(word)
    return out


def generate_ru_cis_candidates() -> list[str]:
    """Ready-to-crack WPA-PSK (8..63 bytes) dates + RU/CIS base variants, deduplicated."""
    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen and _is_valid_psk(value):
            seen.add(value)
            out.append(value)

    for date_str in generate_dates():
        add(date_str)

    for base in generate_ru_cis_bases():
        forms = (base,) if base == base.title() else (base, base.title())
        for form in forms:
            add(form)
            for suffix in _CANDIDATE_SUFFIXES:
                add(f"{form}{suffix}")
    return out


def ru_phone_masks(prefixes: Sequence[str] = RU_PHONE_PREFIXES) -> list[str]:
    """Return 11-digit Russian mobile phone masks (``10^7`` candidates each)."""
    return [f"{prefix}?d?d?d?d?d?d?d" for prefix in prefixes if prefix]


def write_ru_cis_wordlist(path: str | Path) -> int:
    """Write :func:`generate_ru_cis_candidates` to ``path``; returns line count."""
    candidates = generate_ru_cis_candidates()
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("".join(f"{c}\n" for c in candidates), encoding="utf-8")
    return len(candidates)


def write_ru_cis_bases(path: str | Path) -> int:
    """Write :func:`generate_ru_cis_bases` to ``path``; returns line count."""
    bases = generate_ru_cis_bases()
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("".join(f"{b}\n" for b in bases), encoding="utf-8")
    return len(bases)
