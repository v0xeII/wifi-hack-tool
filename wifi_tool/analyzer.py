"""Passive 802.11 security analyzer (PMF/802.11w, WPS, Rogue/Evil-Twin detection).

Reads Beacon and Probe Response Information Elements from ``.pcap``/``.pcapng``/
``.cap`` captures without transmitting anything, and flags security downgrades
or authentication mismatches across scan snapshots.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import hc22000

_BROADCAST = b"\xff\xff\xff\xff\xff\xff"
_ZERO_MAC = b"\x00\x00\x00\x00\x00\x00"

_IE_SSID = 0x00
_IE_RSN = 0x30
_IE_VENDOR = 0xDD
_WPS_OUI_TYPE = b"\x00\x50\xf2\x04"
_WPS_ATTR_AP_SETUP_LOCKED = 0x1057

_PMF_RANK = {"none": 0, "capable": 1, "required": 2}


def _lookup_vendor(bssid: str) -> str:
    """Lazy OUI lookup so analyzer stays resilient if oui.py is absent."""
    try:
        from . import oui  # noqa: PLC0415

        return str(oui.lookup_vendor(bssid) or "")
    except Exception:  # noqa: BLE001
        return ""


def _iter_ies(frame: bytes, offset: int) -> Iterable[tuple[int, bytes]]:
    n = len(frame)
    pos = offset
    while pos + 2 <= n:
        ie_id = frame[pos]
        ie_len = frame[pos + 1]
        end = pos + 2 + ie_len
        if end > n:
            break
        yield ie_id, frame[pos + 2 : end]
        pos = end


def parse_rsn_pmf(rsn_body: bytes) -> str:
    """Extract PMF (802.11w) policy from an RSN IE body (without tag/len).

    Returns ``"required"``, ``"capable"``, or ``"none"``.
    """
    # Version (2) + Group Cipher (4) + Pairwise Count (2)
    if len(rsn_body) < 8:
        return "none"
    off = 6
    pairwise_count = struct.unpack_from("<H", rsn_body, off)[0]
    off += 2 + 4 * pairwise_count
    if off + 2 > len(rsn_body):
        return "none"
    akm_count = struct.unpack_from("<H", rsn_body, off)[0]
    off += 2 + 4 * akm_count
    if off + 2 > len(rsn_body):
        return "none"
    rsn_caps = struct.unpack_from("<H", rsn_body, off)[0]
    mfpr = bool(rsn_caps & 0x0040)  # bit 6: MFPR
    mfpc = bool(rsn_caps & 0x0080)  # bit 7: MFPC
    if mfpr:
        return "required"
    if mfpc:
        return "capable"
    return "none"


def parse_wps_ie(vendor_body: bytes) -> tuple[bool, bool]:
    """Parse a Vendor-Specific IE body; returns ``(is_wps, wps_locked)``."""
    if len(vendor_body) < 4 or vendor_body[:4] != _WPS_OUI_TYPE:
        return False, False
    locked = False
    off = 4
    n = len(vendor_body)
    while off + 4 <= n:
        attr_type, attr_len = struct.unpack_from(">HH", vendor_body, off)
        off += 4
        if off + attr_len > n:
            break
        val = vendor_body[off : off + attr_len]
        if attr_type == _WPS_ATTR_AP_SETUP_LOCKED and attr_len >= 1:
            if int.from_bytes(val, "big") == 1:
                locked = True
        off += attr_len
    return True, locked


def analyze_capture(path: str | Path) -> list[dict[str, Any]]:
    """Analyze Beacon and Probe Response frames in ``path`` per BSSID.

    Returns a list of dicts with keys:
    ``bssid``, ``ssid``, ``vendor``, ``pmf``, ``wps``, ``wps_locked``, ``deauth_viable``.
    """
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Файл захвата не найден: {target}")

    by_bssid: dict[str, dict[str, Any]] = {}
    for linktype, data in hc22000.iter_frames(target):
        if linktype == hc22000.LINKTYPE_IEEE802_11_RADIOTAP:
            frame = hc22000.strip_radiotap(data)
        elif linktype in (hc22000.LINKTYPE_IEEE802_11, hc22000.LINKTYPE_RAW):
            frame = data
        else:
            continue
        # 24-byte 802.11 mgmt header + 12-byte fixed parameters
        if len(frame) < 36:
            continue
        fc0 = frame[0]
        ftype = (fc0 >> 2) & 0x03
        subtype = (fc0 >> 4) & 0x0F
        if ftype != 0 or subtype not in (0x08, 0x05):  # Beacon / Probe Response
            continue

        bssid_raw = frame[16:22]  # addr3 = BSSID
        if bssid_raw == _BROADCAST:
            bssid_raw = frame[10:16]  # fallback addr2
        if bssid_raw in (_BROADCAST, _ZERO_MAC):
            continue
        bssid = hc22000.mac_str(bssid_raw)

        rec = by_bssid.get(bssid)
        if rec is None:
            rec = {
                "bssid": bssid,
                "ssid": "",
                "vendor": _lookup_vendor(bssid),
                "pmf": "none",
                "wps": False,
                "wps_locked": False,
                "deauth_viable": True,
            }
            by_bssid[bssid] = rec

        for ie_id, body in _iter_ies(frame, 36):
            if ie_id == _IE_SSID and body and not all(b == 0 for b in body):
                decoded = body.decode("utf-8", "replace")
                if decoded and not rec["ssid"]:
                    rec["ssid"] = decoded
            elif ie_id == _IE_RSN:
                pmf = parse_rsn_pmf(body)
                if _PMF_RANK[pmf] > _PMF_RANK[rec["pmf"]]:
                    rec["pmf"] = pmf
            elif ie_id == _IE_VENDOR:
                is_wps, locked = parse_wps_ie(body)
                if is_wps:
                    rec["wps"] = True
                    if locked:
                        rec["wps_locked"] = True

        rec["deauth_viable"] = rec["pmf"] != "required"

    return sorted(by_bssid.values(), key=lambda r: ((r["ssid"] or "").casefold(), r["bssid"]))


def _field(net: Any, name: str, default: Any = "") -> Any:
    if isinstance(net, dict):
        return net.get(name, default)
    return getattr(net, name, default)


def _auth_family(auth: str, protection: str) -> str:
    h = f"{auth} {protection}".lower()
    if not (auth or "").strip() or any(m in h for m in ("open", "открыт", "none", "нет")):
        if "wpa" not in h and "wep" not in h and "sae" not in h:
            return "open"
    if "wep" in h:
        return "wep"
    if "enterprise" in h or "802.1x" in h or "корпоратив" in h:
        return "enterprise"
    has_wpa3 = "wpa3" in h or "sae" in h
    has_wpa2 = "wpa2" in h
    if has_wpa3 and has_wpa2:
        return "wpa3_transition"
    if has_wpa3:
        return "wpa3_sae"
    if has_wpa2:
        return "wpa2_psk"
    if "wpa" in h:
        return "wpa_psk"
    return "other"


def detect_rogue_aps(networks: Sequence[Any]) -> list[dict[str, Any]]:
    """Flag same-SSID BSSIDs exhibiting security downgrades or auth mismatches.

    Accepts :class:`wifi_tool.models.Network` objects or dicts with ``ssid``,
    ``bssid``, ``auth``, and ``protection`` fields.
    """
    groups: dict[str, list[Any]] = {}
    display_name: dict[str, str] = {}
    for net in networks:
        ssid = str(_field(net, "ssid", "") or "").strip()
        if not ssid:
            continue
        key = ssid.casefold()
        groups.setdefault(key, []).append(net)
        display_name.setdefault(key, ssid)

    anomalies: list[dict[str, Any]] = []
    for key, peers in sorted(groups.items()):
        bssids = sorted({str(_field(n, "bssid", "")).lower() for n in peers if _field(n, "bssid", "")})
        if len(bssids) < 2:
            continue

        families: set[str] = set()
        auth_labels: set[str] = set()
        ciphers: set[str] = set()
        for net in peers:
            auth = str(_field(net, "auth", "") or "")
            prot = str(_field(net, "protection", "") or "")
            families.add(_auth_family(auth, prot))
            auth_labels.add(f"{auth or '?'} / {prot or '?'}")
            low_p = prot.lower()
            if "tkip" in low_p:
                ciphers.add("tkip")
            elif any(c in low_p for c in ("ccmp", "aes", "gcmp")):
                ciphers.add("ccmp")

        ssid = display_name[key]
        has_weak_open = bool(families & {"open", "wep"})
        has_wpa = bool(families & {"wpa_psk", "wpa2_psk", "wpa3_sae", "wpa3_transition", "enterprise"})

        if has_weak_open and has_wpa:
            anomalies.append(
                {
                    "ssid": ssid,
                    "type": "security_downgrade",
                    "severity": "high",
                    "bssids": bssids,
                    "auths": sorted(auth_labels),
                    "detail": (
                        f"SSID «{ssid}» одновременно вещается как защищённая сеть и "
                        "как Open/WEP — возможен Evil-Twin или точка со снижением защиты."
                    ),
                }
            )
        elif len(families) > 1:
            anomalies.append(
                {
                    "ssid": ssid,
                    "type": "auth_mismatch",
                    "severity": "medium",
                    "bssids": bssids,
                    "auths": sorted(auth_labels),
                    "detail": (
                        f"SSID «{ssid}» имеет несовпадающие схемы аутентификации "
                        f"({', '.join(sorted(families))}) на разных BSSID."
                    ),
                }
            )
        elif "tkip" in ciphers and "ccmp" in ciphers:
            anomalies.append(
                {
                    "ssid": ssid,
                    "type": "cipher_downgrade",
                    "severity": "medium",
                    "bssids": bssids,
                    "auths": sorted(auth_labels),
                    "detail": (
                        f"SSID «{ssid}» смешивает CCMP и устаревший TKIP на разных BSSID."
                    ),
                }
            )
    return anomalies


def format_analysis(records: Sequence[dict[str, Any]]) -> str:
    """Human-readable table for CLI ``--analyze`` output."""
    if not records:
        return "В файле захвата не найдено Beacon/ProbeResp кадров."
    lines = [
        f"Анализ захвата: найдено AP — {len(records)}",
        "SSID | BSSID | Вендор | PMF (802.11w) | WPS | Деаут",
        "-" * 72,
    ]
    for rec in records:
        wps_str = "нет"
        if rec.get("wps"):
            wps_str = "да (locked)" if rec.get("wps_locked") else "да"
        deauth_str = "да" if rec.get("deauth_viable") else "нет (PMF)"
        lines.append(
            f"{rec.get('ssid') or '(hidden)'} | {rec.get('bssid')} | "
            f"{rec.get('vendor') or '—'} | {rec.get('pmf')} | {wps_str} | {deauth_str}"
        )
    return "\n".join(lines)
