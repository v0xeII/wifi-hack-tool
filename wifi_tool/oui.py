"""Compact offline IEEE OUI vendor lookup and default-key pattern hints.

Maps the first 3 bytes (``xx:xx:xx``) of a BSSID/MAC to common router, ISP,
and mobile vendors without requiring network access or external databases.
"""
from __future__ import annotations

import re

_HEX_RE = re.compile(r"^[0-9a-f]{6,12}$")

#: Common router, ISP CPE, Wi-Fi chipset, and mobile device OUI prefixes.
OUI_VENDORS: dict[str, str] = {
    # TP-Link / Mercusys
    "00:27:19": "TP-Link", "10:fe:ed": "TP-Link", "14:cc:20": "TP-Link",
    "18:a6:f7": "TP-Link", "1c:3b:f3": "TP-Link", "30:b5:c2": "TP-Link",
    "50:c7:bf": "TP-Link", "54:c8:0f": "TP-Link", "60:e3:27": "TP-Link",
    "64:70:02": "TP-Link", "74:da:88": "TP-Link", "84:16:f9": "TP-Link",
    "90:f6:52": "TP-Link", "98:da:c4": "TP-Link", "a4:2b:b0": "TP-Link",
    "b0:4e:26": "TP-Link", "b0:be:76": "TP-Link", "c0:25:e9": "TP-Link",
    "c4:6e:1f": "TP-Link", "d8:07:b6": "TP-Link", "e8:94:f6": "TP-Link",
    "ec:08:6b": "TP-Link", "f4:f2:6d": "TP-Link", "f8:1a:67": "TP-Link",
    "04:95:e6": "Mercusys", "28:ee:52": "Mercusys", "38:6b:1c": "Mercusys",
    "7c:8b:ca": "Mercusys", "9c:53:22": "Mercusys",
    # Keenetic / ZyXEL
    "50:ff:20": "Keenetic", "52:ff:20": "Keenetic", "e4:18:6b": "Keenetic",
    "28:28:5d": "ZyXEL", "40:4a:03": "ZyXEL", "5c:f4:ab": "ZyXEL",
    "60:31:97": "ZyXEL", "a0:e4:cb": "ZyXEL", "b0:b2:dc": "ZyXEL",
    "cc:5d:4e": "ZyXEL", "e8:37:7a": "ZyXEL", "ec:43:f6": "ZyXEL",
    # Huawei / Honor
    "00:e0:fc": "Huawei", "04:f9:38": "Huawei", "0c:96:bf": "Huawei",
    "10:47:80": "Huawei", "20:08:ed": "Huawei", "24:09:95": "Huawei",
    "28:6e:d4": "Huawei", "34:6b:d3": "Huawei", "48:46:fb": "Huawei",
    "54:89:98": "Huawei", "70:7b:e8": "Huawei", "80:b6:86": "Huawei",
    "88:cf:98": "Huawei", "ac:e2:15": "Huawei", "c8:d1:5e": "Huawei",
    "d4:6a:a8": "Huawei", "e0:24:7f": "Huawei", "f4:55:9c": "Huawei",
    # ZTE
    "00:1e:73": "ZTE", "14:60:80": "ZTE", "2c:26:c5": "ZTE",
    "34:4b:50": "ZTE", "54:22:f8": "ZTE", "68:1a:b2": "ZTE",
    "78:31:2b": "ZTE", "9c:d2:4b": "ZTE", "c8:64:c7": "ZTE",
    "d4:37:d7": "ZTE", "f8:df:a8": "ZTE",
    # MikroTik
    "00:0c:42": "MikroTik", "18:fd:74": "MikroTik", "2c:c8:1b": "MikroTik",
    "48:8f:5a": "MikroTik", "4c:5e:0c": "MikroTik", "64:d1:54": "MikroTik",
    "6c:3b:6b": "MikroTik", "74:4d:28": "MikroTik", "b8:69:f4": "MikroTik",
    "cc:2d:e0": "MikroTik", "d4:ca:6d": "MikroTik", "dc:2c:6e": "MikroTik",
    "e4:8d:8c": "MikroTik",
    # Asus
    "04:92:26": "Asus", "08:60:6e": "Asus", "10:c3:7b": "Asus",
    "1c:87:2c": "Asus", "2c:4d:54": "Asus", "30:85:a9": "Asus",
    "38:d5:47": "Asus", "50:46:5d": "Asus", "60:45:cb": "Asus",
    "70:8b:cd": "Asus", "ac:22:0b": "Asus", "b0:6e:bf": "Asus",
    "bc:ee:7b": "Asus", "d8:50:e6": "Asus", "f0:79:59": "Asus",
    # D-Link
    "00:17:9a": "D-Link", "00:26:5a": "D-Link", "14:d6:4d": "D-Link",
    "1c:7e:e5": "D-Link", "28:10:7b": "D-Link", "34:08:04": "D-Link",
    "78:54:2e": "D-Link", "90:94:e4": "D-Link", "b8:a3:86": "D-Link",
    "c0:a0:bb": "D-Link", "cc:b2:55": "D-Link", "f0:7d:68": "D-Link",
    # Netgear
    "00:14:6c": "Netgear", "20:4e:7f": "Netgear", "28:c6:8e": "Netgear",
    "44:94:fc": "Netgear", "6c:b0:ce": "Netgear", "84:1b:5e": "Netgear",
    "a0:21:b7": "Netgear", "c0:3f:0e": "Netgear", "e0:46:9a": "Netgear",
    # Ubiquiti
    "00:27:22": "Ubiquiti", "04:18:d6": "Ubiquiti", "18:e8:29": "Ubiquiti",
    "24:a4:3c": "Ubiquiti", "44:d9:e7": "Ubiquiti", "68:72:51": "Ubiquiti",
    "74:83:c2": "Ubiquiti", "78:8a:20": "Ubiquiti", "80:2a:a8": "Ubiquiti",
    "dc:9f:db": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
    # Xiaomi
    "04:cf:8c": "Xiaomi", "14:f6:5a": "Xiaomi", "28:6c:07": "Xiaomi",
    "34:ce:00": "Xiaomi", "50:64:2b": "Xiaomi", "64:09:80": "Xiaomi",
    "78:11:dc": "Xiaomi", "8c:be:be": "Xiaomi", "98:fa:e3": "Xiaomi",
    "c4:0b:cb": "Xiaomi", "d4:97:0b": "Xiaomi", "f8:a4:5f": "Xiaomi",
    # Russian / CIS ISP CPE (Sercomm, Eltex, Sagemcom, Qtech, Tenda)
    "00:0e:8e": "Sercomm", "14:c0:3e": "Sercomm", "44:e9:dd": "Sercomm",
    "88:03:55": "Sercomm", "c4:ea:1d": "Sercomm", "e4:6f:13": "Sercomm",
    "a8:f9:4b": "Eltex", "e0:d9:e3": "Eltex", "c0:a3:6e": "Eltex",
    "00:1f:9f": "Sagemcom", "34:8a:ae": "Sagemcom", "44:32:c8": "Sagemcom",
    "68:a3:78": "Sagemcom", "a4:3e:51": "Sagemcom", "e8:f1:b0": "Sagemcom",
    "00:26:4a": "Qtech", "58:63:56": "Qtech", "f8:f0:82": "Qtech",
    "04:95:73": "Tenda", "50:0f:f5": "Tenda", "c8:3a:35": "Tenda",
    "cc:2d:21": "Tenda", "d8:32:14": "Tenda", "e8:65:d4": "Tenda",
    # Linksys / Cisco
    "00:18:39": "Linksys", "00:25:9c": "Linksys", "20:aa:4b": "Linksys",
    "58:6d:8f": "Linksys", "c0:56:27": "Linksys",
    "00:0c:29": "Cisco", "00:1b:d5": "Cisco", "00:24:14": "Cisco",
    "34:bd:c8": "Cisco", "68:bc:0c": "Cisco", "cc:ef:48": "Cisco",
    # Apple
    "00:1c:b3": "Apple", "18:af:61": "Apple", "28:cf:e9": "Apple",
    "3c:15:c2": "Apple", "60:f8:1d": "Apple", "7c:d1:c3": "Apple",
    "8c:85:90": "Apple", "a4:5e:60": "Apple", "ac:bc:32": "Apple",
    "d0:25:98": "Apple", "f0:18:98": "Apple",
    # Samsung
    "00:12:fb": "Samsung", "18:3a:2d": "Samsung", "34:23:ba": "Samsung",
    "50:cc:f8": "Samsung", "78:47:1d": "Samsung", "8c:71:f8": "Samsung",
    "a0:82:1f": "Samsung", "cc:07:ab": "Samsung", "e4:12:1d": "Samsung",
    # Chipsets / Embedded (Intel, Realtek, Espressif, Raspberry Pi)
    "00:15:00": "Intel", "3c:a9:f4": "Intel", "68:05:ca": "Intel",
    "8c:8d:28": "Intel", "a4:34:d9": "Intel", "dc:53:60": "Intel",
    "00:e0:4c": "Realtek", "52:54:00": "Realtek", "80:1f:02": "Realtek",
    "24:0a:c4": "Espressif", "30:ae:a4": "Espressif", "7c:9e:bd": "Espressif",
    "a4:cf:12": "Espressif", "ec:fa:bc": "Espressif",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
}

#: Actionable default-key pattern hints per vendor.
VENDOR_HINTS: dict[str, tuple[str, ...]] = {
    "TP-Link": ("Часто 8-значный цифровой пароль со стикера (?d?d?d?d?d?d?d?d)",),
    "Mercusys": ("Часто 8-значный цифровой или простой буквенно-цифровой ключ",),
    "Keenetic": ("Обычно 8-символьный ключ со стикера (буквы+цифры) или WPS PIN",),
    "ZyXEL": ("Часто 8–10 символов (верхний регистр + цифры) со стикера",),
    "Huawei": ("Операторские ONT: часто 8–12 буквенно-цифровых символов или хвост MAC",),
    "ZTE": ("Операторские роутеры: часто 8-символьный hex/alnum ключ со стикера",),
    "Sercomm": ("Часто используется провайдерами (МГТС/МТС/Ростелеком): ключ со стикера или 8–10 цифр",),
    "Eltex": ("Провайдерские ONT (Ростелеком): часто серийный номер или 8–10 цифр/hex",),
    "Sagemcom": ("Провайдерские роутеры: часто 8–10 цифр или верхний регистр hex",),
    "Qtech": ("Провайдерские CPE: часто 8-значные цифры или хвост MAC",),
    "Netgear": ("Классический шаблон: прилагательное + существительное + 3 цифры",),
    "D-Link": ("Часто 8–10 символов (буквы/цифры) или 8 цифр со стикера",),
    "Tenda": ("Часто 8 цифр или простой пользовательский пароль",),
    "Asus": ("Часто 8–10 цифр/букв; на старых прошивках возможен WPS",),
    "Xiaomi": ("Пользовательский пароль задаётся при первичной настройке (часто слова/даты/телефон)",),
    "MikroTik": ("По умолчанию без пароля или задан администратором вручную",),
    "Ubiquiti": ("Обычно корпоративный или вручную заданный пароль",),
}


def normalize_oui(bssid: str) -> str:
    """Extract lowercase ``xx:xx:xx`` OUI prefix from a BSSID/MAC, or ``""``."""
    compact = (bssid or "").replace(":", "").replace("-", "").replace(".", "").strip().lower()
    if not _HEX_RE.match(compact):
        return ""
    return f"{compact[0:2]}:{compact[2:4]}:{compact[4:6]}"


def lookup_vendor(bssid: str) -> str:
    """Return the vendor name for ``bssid``, or ``""`` if unknown."""
    prefix = normalize_oui(bssid)
    return OUI_VENDORS.get(prefix, "") if prefix else ""


def vendor_hints(bssid: str) -> tuple[str, ...]:
    """Return default-key pattern notes for ``bssid``'s vendor, or ``()``."""
    vendor = lookup_vendor(bssid)
    return VENDOR_HINTS.get(vendor, ()) if vendor else ()
