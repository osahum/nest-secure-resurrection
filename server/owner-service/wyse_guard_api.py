#!/usr/bin/env python3
"""Local authenticated REST + SSE bridge API for Nest Secure Resurrection."""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import re
import secrets
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse
try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment,misc]

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
for _cand in (_HERE.parent, _HERE.parent / "enrollment", _HERE.parent / "local-enrollment", Path("/opt/nest-guard-enrollment")):
    if (_cand / "guard_alarm.py").exists() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

import guard_alarm  # type: ignore
import nest_tag_pcsc  # type: ignore
import nsr_pair_qr  # type: ignore
import nsr_setup  # type: ignore
import wyse_ghome  # type: ignore
import wyse_homekit  # type: ignore
import wyse_setup_ui  # type: ignore

DEFAULT_STATE_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/state/guard-wdm-state.json")
DEFAULT_DETECTS_STATE_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/state/detects-wdm-state.json")
DEFAULT_SETTINGS_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/guard-settings.json")
DEFAULT_ACCOUNTS_DB = Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/accounts.sqlite")
DEFAULT_DETECT_ENROLL_SCRIPT = Path("/opt/nest-guard-enrollment/detect_enroll.py")
DEFAULT_TOKEN_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/api-token")
DEFAULT_HISTORY_DB = Path("/var/lib/nest-guard-controller/owner-service-v2/state/guard-history.sqlite")
DEFAULT_COMMAND_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/state/guard-command.json")
DEFAULT_COMMAND_RESULT_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/state/guard-command-result.json")
DEFAULT_GATEWAY_CONTAINER = "wyse-owner-gateway"

DETECT_PLACEMENT_TO_MAJOR = {"DOOR": 1, "WINDOW": 2, "WALL": 3, "OBJECT": 4}
DETECT_MAJOR_TO_PLACEMENT = {v: k for k, v in DETECT_PLACEMENT_TO_MAJOR.items()}
DETECT_PATHLIGHT_TO_WIRE = {"OFF": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4}
DETECT_WIRE_TO_PATHLIGHT = {v: k for k, v in DETECT_PATHLIGHT_TO_WIRE.items()}
DETECT_CHIME_TO_WIRE = {"OFF": 0, "SINGLE": 1, "DOUBLE": 2}
DETECT_WIRE_TO_CHIME = {v: k for k, v in DETECT_CHIME_TO_WIRE.items()}
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")

ARM_MODE_WIRE_TO_NAME = {
    1: "DISARMED",
    2: "HOME_AND_GUARDING",
    3: "AWAY_AND_GUARDING",
}
ARM_MODE_NAME_TO_WIRE = {v: k for k, v in ARM_MODE_WIRE_TO_NAME.items()}

ARM_STATE_WIRE_TO_NAME = {
    1: "DISARMED",
    2: "ARMING",
    3: "ARMED",
}

ALARM_STATE_WIRE_TO_NAME = {
    1: "NOT_ALARMING",
    2: "PREALARMING",
    3: "ALARMING",
}

ALARM_URGENCY_ORDER = {
    "NOT_ALARMING": 0,
    "PREALARMING": 1,
    "ALARMING": 2,
}

INSTALLATION_MODE_WIRE_TO_NAME = {
    1: "IDLE",
    2: "PIR_TEST",
    3: "PINCODE_TEST",
    4: "NFC_TEST",
}

DISTURBANCE_TRIGGER_LABELS = {
    1: "Door or window opened",
    2: "Door or window tampering",
    3: "Tamper detected at Nest Guard",
    4: "Window opened",
    5: "Glass break detected",
    6: "Nest Guard was moved",
    7: "Motion detected by sensor",
    8: "Motion detected at Nest Guard",
    9: "Nest Guard was moved",
    10: "Low battery",
    11: "Critically low battery",
    12: "Sensor tamper detected",
    13: "Door lock tamper detected",
    14: "Nest Guard tamper detected",
    15: "Failed passcode attempts on lock",
    16: "Door forced open",
    17: "Sensor offline",
    18: "Lock offline",
    19: "Nest Guard offline",
    20: "Door or window left open",
    22: "Wireless interference detected",
    27: "Repeated failed passcodes",
    28: "Security button pressed on Guard",
    31: "Motion detected by sensor",
    43: "Guard hardware fault",
    48: "Panic alarm triggered",
    52: "Glass break detected",
    53: "Guard sound check failed",
}

BLOCKING_ISSUE_LABELS = {
    1: "Door open",
    4: "Window open",
    10: "Low battery",
    11: "Critically low battery",
    12: "Sensor tamper",
    14: "Nest Guard tamper",
    17: "Sensor offline",
    19: "Nest Guard offline",
    20: "Door or window open",
    22: "Wireless interference detected",
    43: "Guard hardware issue",
    49: "Passcode or schedule issue (CredentialsProblem)",
    50: "All issues cleared",
    53: "Guard sound check issue",
    54: "All issues cleared",
}

PREDEFINED_WHERES: dict[int, str] = {
    0: "Entryway",
    1: "Basement",
    2: "Hallway",
    3: "Den",
    4: "Attic",
    5: "Master Bedroom",
    6: "Downstairs",
    7: "Garage",
    8: "Kids Room",
    9: "Bathroom",
    10: "Kitchen",
    11: "Family Room",
    12: "Living Room",
    13: "Bedroom",
    14: "Office",
    15: "Upstairs",
    16: "Dining Room",
    22: "Shed",
}

VALID_EXIT_DELAYS_SEC = (0, 10, 15, 30, 45, 60, 120, 180, 300)
VALID_PREALARM_DELAYS_SEC = (0, 15, 30, 45, 60, 120, 180, 300)

DEFAULT_GUARD_OPTIONS: dict[str, Any] = {
    "exit_allowance_sec": 60,
    "prealarm_home_sec": 30,
    "prealarm_away_sec": 30,
    "arming_requires_auth": False,
    "motion_detection_enabled": True,
    "pet_rejection_enabled": False,
    "bypass_feature_enabled": True,
    "home_motion_enabled": False,
    "away_motion_enabled": True,
    "home_glass_break_enabled": False,
    "away_glass_break_enabled": True,
    "microphone_enabled": True,
    "where_id": None,
    "guard_room": "",
    "guard_label": "Nest Guard",
}


def normalize_guard_options(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize Nest Guard hardware & alarm option fields from guard-settings.json."""
    out = dict(DEFAULT_GUARD_OPTIONS)
    if not isinstance(raw, dict):
        return out

    def _pick_delay(key: str, valid: tuple[int, ...], default: int) -> int:
        val = raw.get(key, default)
        try:
            iv = int(val)
        except (TypeError, ValueError):
            return default
        if iv in valid:
            return iv
        return min(valid, key=lambda v: abs(v - iv))

    out["exit_allowance_sec"] = _pick_delay("exit_allowance_sec", VALID_EXIT_DELAYS_SEC, 60)
    out["prealarm_home_sec"] = _pick_delay("prealarm_home_sec", VALID_PREALARM_DELAYS_SEC, 30)
    out["prealarm_away_sec"] = _pick_delay("prealarm_away_sec", VALID_PREALARM_DELAYS_SEC, 30)

    for bkey in (
        "arming_requires_auth",
        "motion_detection_enabled",
        "pet_rejection_enabled",
        "bypass_feature_enabled",
        "home_motion_enabled",
        "away_motion_enabled",
        "home_glass_break_enabled",
        "away_glass_break_enabled",
        "microphone_enabled",
    ):
        if bkey in raw:
            out[bkey] = bool(raw[bkey])

    if not out["microphone_enabled"]:
        out["home_glass_break_enabled"] = False
        out["away_glass_break_enabled"] = False

    where_raw = raw.get("where_id")
    if isinstance(where_raw, int) and where_raw in PREDEFINED_WHERES:
        out["where_id"] = where_raw
        out["guard_room"] = PREDEFINED_WHERES[where_raw]
    else:
        out["where_id"] = None
        out["guard_room"] = str(raw.get("guard_room") or "").strip()[:40]
        for wid, wname in PREDEFINED_WHERES.items():
            if wname.lower() == out["guard_room"].lower():
                out["where_id"] = wid
                out["guard_room"] = wname
                break

    label = str(raw.get("guard_label") or "Nest Guard").strip()[:40]
    out["guard_label"] = label or "Nest Guard"
    return out

SECURITY_ACTOR_METHOD_LABELS = {
    1: "Nest Guard",
    2: "Guard keypad",
    3: "Passcode",
    4: "Nest Tag",
    5: "App",
    6: "App",
    7: "Reminder",
    8: "Reminder",
    9: "App",
    10: "App",
    11: "Low power",
    12: "Voice assistant",
    14: "Schedule",
}


def ensure_api_token(token_file: Path = DEFAULT_TOKEN_FILE) -> str:
    """Load the 32-byte hex Bearer API token or generate one atomically with mode 0600."""
    if token_file.exists():
        existing = token_file.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            os.chmod(token_file, 0o600)
            return existing
    token_file.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(32)
    tmp_path = token_file.with_suffix(".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
    finally:
        if tmp_path.exists():
            os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, token_file)
    return token


def _atomic_write_json(path: Path, payload: Any, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
    finally:
        if tmp_path.exists():
            os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)


# ───────────────────────── Nest Tags (NFC) ─────────────────────────

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
MAX_NFC_TAGS = 10
_TOKEN_ID_RE = re.compile(r"^[0-9a-f]{16}$")


def _p256_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    return (x3, (lam * (x1 - x3) - y1) % _P256_P)


def _p256_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _p256_add(result, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return result


def nfc_public_key_valid(pub: bytes) -> bool:
    """True for an uncompressed NIST P-256 point (65 bytes, 0x04 prefix) that lies on the curve."""
    if len(pub) != 65 or pub[0] != 0x04:
        return False
    x = int.from_bytes(pub[1:33], "big")
    y = int.from_bytes(pub[33:65], "big")
    if x >= _P256_P or y >= _P256_P:
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _der_ecdsa_to_rs(sig: bytes) -> tuple[int, int] | None:
    try:
        if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2 or sig[2] != 0x02:
            return None
        rlen = sig[3]
        r = int.from_bytes(sig[4:4 + rlen], "big")
        pos = 4 + rlen
        if sig[pos] != 0x02 or sig[pos + 1] != len(sig) - pos - 2:
            return None
        s_val = int.from_bytes(sig[pos + 2:], "big")
        return r, s_val
    except IndexError:
        return None


def nfc_verify_tag_proof(pub: bytes, token_id_hex: str, challenge: bytes, signature_der: bytes) -> bool:
    """A Nest Tag proves it owns its key by signing SHA-256(challenge || token_id) with ECDSA P-256."""
    if not nfc_public_key_valid(pub) or len(challenge) < 8:
        return False
    rs = _der_ecdsa_to_rs(signature_der)
    if rs is None:
        return False
    r, s_val = rs
    if not (0 < r < _P256_N and 0 < s_val < _P256_N):
        return False
    digest = hashlib.sha256(challenge + bytes.fromhex(token_id_hex)).digest()
    z = int.from_bytes(digest, "big")
    w = pow(s_val, -1, _P256_N)
    x = int.from_bytes(pub[1:33], "big")
    y = int.from_bytes(pub[33:65], "big")
    point = _p256_add(_p256_mul(z * w % _P256_N, _P256_G), _p256_mul(r * w % _P256_N, (x, y)))
    return point is not None and point[0] % _P256_N == r


def _clean_tag_label(raw: Any, default: str = "Nest Tag") -> str:
    text = re.sub(r"[{}\[\]\"\\\x00-\x1f]", "", str(raw or "")).strip()[:32]
    return text or default


def _normalize_nfc_tokens(raw_list: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    used: set[int] = set()
    if not isinstance(raw_list, list):
        return out
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        token_id = str(entry.get("token_id") or "").lower()
        key_hex = str(entry.get("public_key_hex") or "").lower()
        user_id = str(entry.get("user_id") or "").lower()
        if not _TOKEN_ID_RE.match(token_id) or int(token_id, 16) == 0 or not _TOKEN_ID_RE.match(user_id):
            continue
        try:
            if not nfc_public_key_valid(bytes.fromhex(key_hex)):
                continue
        except ValueError:
            continue
        if any(t["token_id"] == token_id for t in out):
            continue
        try:
            dict_key = int(entry.get("dict_key") or 0)
        except (TypeError, ValueError):
            dict_key = 0
        if dict_key <= 0 or dict_key > 65535 or dict_key in used:
            dict_key = 1
            while dict_key in used:
                dict_key += 1
        used.add(dict_key)
        tag_on = bool(entry["tag_on"]) if "tag_on" in entry else bool(entry.get("enabled", True))
        out.append(
            {
                "dict_key": dict_key,
                "token_id": token_id,
                "user_id": user_id,
                "public_key_hex": key_hex,
                "serial": str(entry.get("serial") or "")[:32],
                "label": _clean_tag_label(entry.get("label")),
                "tag_on": tag_on,
                "enabled": tag_on,
                "added_utc": str(entry.get("added_utc") or ""),
            }
        )
    return out


def _reconcile_nfc_tokens(tokens: list[dict[str, Any]], users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tags follow their person: gone with them when removed, silent while they are paused."""
    by_uid = {str(u["user_id"]).lower(): u for u in users}
    out: list[dict[str, Any]] = []
    for tag in tokens:
        person = by_uid.get(tag["user_id"])
        if person is None:
            continue
        person_on = bool(person.get("user_enabled", person.get("enabled", True)))
        out.append({**tag, "enabled": bool(tag.get("tag_on", True)) and person_on})
    return out


def public_tag_view(tag: dict[str, Any], users: list[dict[str, Any]]) -> dict[str, Any]:
    person = next((u for u in users if str(u["user_id"]).lower() == tag["user_id"]), None)
    return {
        "id": tag["token_id"],
        "token_id": tag["token_id"],
        "serial": tag.get("serial", ""),
        "label": tag.get("label") or "Nest Tag",
        "user_id": tag["user_id"],
        "person_name": person["name"] if person else "",
        "enabled": bool(tag.get("tag_on", True)),
        "active": bool(tag.get("enabled", True)),
        "added_utc": tag.get("added_utc", ""),
    }


def _find_person(users: list[dict[str, Any]], ref: Any) -> dict[str, Any] | None:
    if not users:
        return None
    if ref in (None, ""):
        return next((u for u in users if u.get("dict_key") == 1), users[0])
    needle = str(ref).lower()
    return next((u for u in users if str(u["user_id"]).lower() == needle or str(u["id"]).lower() == needle), None)


_DAY_SHORT = {1: "Mon", 2: "Tue", 3: "Wed", 4: "Thu", 5: "Fri", 6: "Sat", 7: "Sun"}


def normalize_schedule(raw: Any, *, allow_scheduled: bool = True) -> dict[str, Any]:
    if not allow_scheduled or not isinstance(raw, dict):
        return {
            "mode": "always",
            "days": [1, 2, 3, 4, 5, 6, 7],
            "start_min": 540,
            "end_min": 1020,
            "start_date": None,
            "end_date": None,
        }
    mode = str(raw.get("mode") or "always").lower()
    if mode not in ("always", "scheduled"):
        mode = "always"
    days_raw = raw.get("days")
    if isinstance(days_raw, list):
        days = sorted({int(d) for d in days_raw if isinstance(d, int) and 1 <= d <= 7})
    else:
        days = [1, 2, 3, 4, 5, 6, 7]
    if not days:
        days = [1, 2, 3, 4, 5, 6, 7]
    start_min = int(raw.get("start_min") if isinstance(raw.get("start_min"), int) else 540)
    end_min = int(raw.get("end_min") if isinstance(raw.get("end_min"), int) else 1020)
    start_min = max(0, min(1439, start_min))
    end_min = max(0, min(1440, end_min))
    start_date = str(raw["start_date"]).strip()[:10] if raw.get("start_date") else None
    end_date = str(raw["end_date"]).strip()[:10] if raw.get("end_date") else None
    return {
        "mode": mode,
        "days": days,
        "start_min": start_min,
        "end_min": end_min,
        "start_date": start_date or None,
        "end_date": end_date or None,
    }


def _fmt_minutes_12h(minutes: int) -> str:
    m = max(0, min(1440, int(minutes))) % 1440
    h24, mins = divmod(m, 60)
    ampm = "AM" if h24 < 12 else "PM"
    h12 = h24 % 12 or 12
    return f"{h12}:{mins:02d} {ampm}"


def format_schedule_label(schedule: dict[str, Any] | None) -> str:
    sch = normalize_schedule(schedule)
    if sch["mode"] != "scheduled":
        return "Always active"
    days = sch["days"]
    if days == [1, 2, 3, 4, 5, 6, 7]:
        day_str = "Daily"
    elif days == [1, 2, 3, 4, 5]:
        day_str = "Mon–Fri"
    elif days == [6, 7]:
        day_str = "Weekends"
    else:
        day_str = ", ".join(_DAY_SHORT[d] for d in days if d in _DAY_SHORT)
    time_str = f"{_fmt_minutes_12h(sch['start_min'])} – {_fmt_minutes_12h(sch['end_min'])}"
    if sch["start_date"] or sch["end_date"]:
        sd = sch["start_date"] or "…"
        ed = sch["end_date"] or "…"
        return f"{day_str} • {time_str} ({sd} to {ed})"
    return f"{day_str} • {time_str}"


def resolve_utc_offset_minutes(
    settings_data: dict[str, Any] | None,
    now_utc: datetime | None = None,
) -> int:
    """Resolve current UTC offset in minutes, dynamically tracking DST via IANA timezone_name."""
    data = settings_data if isinstance(settings_data, dict) else {}
    tz_name = str(data.get("timezone_name") or "").strip()
    if tz_name and tz_name.upper() != "UTC" and ZoneInfo is not None:
        try:
            ref = now_utc or datetime.now(timezone.utc)
            off = ref.astimezone(ZoneInfo(tz_name)).utcoffset()
            if off is not None:
                return int(round(off.total_seconds() / 60.0))
        except Exception:
            pass
    if "utc_offset_minutes" in data and data["utc_offset_minutes"] is not None:
        try:
            return int(data["utc_offset_minutes"])
        except (TypeError, ValueError):
            pass
    return 0


def is_schedule_active(
    schedule: dict[str, Any] | None,
    utc_offset_minutes: int = 0,
    now_utc: datetime | None = None,
) -> bool:
    sch = normalize_schedule(schedule)
    if sch["mode"] != "scheduled":
        return True
    ref_utc = now_utc or datetime.now(timezone.utc)
    local_dt = ref_utc + timedelta(minutes=int(utc_offset_minutes))
    local_date = local_dt.strftime("%Y-%m-%d")
    if sch["start_date"] and local_date < sch["start_date"]:
        return False
    if sch["end_date"] and local_date > sch["end_date"]:
        return False
    iso_day = local_dt.isoweekday()  # 1=Mon..7=Sun
    if iso_day not in sch["days"]:
        return False
    cur_min = local_dt.hour * 60 + local_dt.minute
    start_m = sch["start_min"]
    end_m = sch["end_min"]
    if start_m <= end_m:
        return start_m <= cur_min < end_m
    # Overnight wrap (e.g. 22:00 to 06:00)
    return cur_min >= start_m or cur_min < end_m


def _normalize_users_from_settings(settings_data: dict[str, Any]) -> list[dict[str, Any]]:
    tz_off = resolve_utc_offset_minutes(settings_data)
    users = settings_data.get("users")
    out: list[dict[str, Any]] = []
    if isinstance(users, list) and users:
        for idx, entry in enumerate(users, start=1):
            if not isinstance(entry, dict):
                continue
            pin = str(entry.get("pin", "")).strip()
            if not pin:
                continue
            dict_key = int(entry.get("dict_key") or idx)
            uid_hex = str(entry.get("user_id") or f"18b430000000{dict_key:04x}").lower()
            role = str(entry.get("role") or ("Owner" if dict_key == 1 else "Family"))
            allow_sched = dict_key != 1 and role.lower() != "owner"
            schedule = normalize_schedule(entry.get("schedule"), allow_scheduled=allow_sched)
            user_enabled = bool(entry["user_enabled"]) if "user_enabled" in entry else bool(entry.get("enabled", True))
            sched_active = is_schedule_active(schedule, tz_off)
            eff_enabled = bool(user_enabled and sched_active)
            out.append(
                {
                    "id": str(entry.get("id") or f"user_{dict_key}"),
                    "dict_key": dict_key,
                    "user_id": uid_hex,
                    "name": str(entry.get("name") or ("Owner" if dict_key == 1 else f"User {dict_key}")),
                    "role": role,
                    "pin": pin,
                    "user_enabled": user_enabled,
                    "enabled": eff_enabled,
                    "schedule": schedule,
                    "schedule_active": sched_active,
                    "schedule_label": format_schedule_label(schedule),
                }
            )
    elif settings_data.get("pin"):
        uid_hex = str(settings_data.get("user_id") or "18b4300000000001").lower()
        sch = normalize_schedule(None, allow_scheduled=False)
        out.append(
            {
                "id": "user_1",
                "dict_key": 1,
                "user_id": uid_hex,
                "name": "Owner",
                "role": "Owner",
                "pin": str(settings_data["pin"]).strip(),
                "user_enabled": True,
                "enabled": True,
                "schedule": sch,
                "schedule_active": True,
                "schedule_label": "Always active",
            }
        )
    return out


def public_user_view(user: dict[str, Any], utc_offset_minutes: int | None = None) -> dict[str, Any]:
    """Return user metadata suitable for API responses without ever exposing the PIN."""
    sch = normalize_schedule(user.get("schedule"), allow_scheduled=(user.get("dict_key") != 1 and str(user.get("role", "")).lower() != "owner"))
    user_enabled = bool(user.get("user_enabled", user.get("enabled", True)))
    sched_active = (
        is_schedule_active(sch, utc_offset_minutes)
        if utc_offset_minutes is not None
        else bool(user.get("schedule_active", True))
    )
    return {
        "id": user["id"],
        "dict_key": user["dict_key"],
        "user_id": user["user_id"],
        "name": user["name"],
        "role": user["role"],
        "enabled": user_enabled,
        "schedule_active": sched_active,
        "pin_length": len(user["pin"]),
        "schedule": sch,
        "schedule_label": format_schedule_label(sch),
    }


def load_settings_raw(settings_file: Path) -> dict[str, Any]:
    if not settings_file.exists():
        return {}
    loaded = json.loads(settings_file.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


def _normalize_detect_node_id(raw_id: Any) -> str | None:
    s = str(raw_id or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s if _HEX16_RE.match(s) else None


def normalize_detect_entry(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a configured Nest Detect entry for settings persistence and API output."""
    node_id = _normalize_detect_node_id(raw.get("node_id"))
    if not node_id:
        raise ValueError("Detect node_id must be 16 hex characters")

    placement_raw = str(raw.get("placement") or "").strip().upper()
    if placement_raw in DETECT_PLACEMENT_TO_MAJOR:
        major = DETECT_PLACEMENT_TO_MAJOR[placement_raw]
    else:
        try:
            major = int(raw.get("major_fixture_type", 1))
        except (TypeError, ValueError):
            major = 1
        if major not in DETECT_MAJOR_TO_PLACEMENT:
            major = 1
    placement = DETECT_MAJOR_TO_PLACEMENT[major]

    try:
        minor = int(raw.get("minor_fixture_type", 2 if major == 1 else 1))
    except (TypeError, ValueError):
        minor = 2 if major == 1 else 1
    max_minor = {1: 6, 2: 9, 3: 3, 4: 1}[major]
    if minor < 1 or minor > max_minor:
        minor = 2 if major == 1 else 1

    where_label_in = str(raw.get("where_label") or "").strip()[:32]
    matched_id = next(
        (wid for wid, wname in PREDEFINED_WHERES.items() if wname.lower() == where_label_in.lower()),
        None,
    )
    where_raw = raw.get("where_id")
    if isinstance(where_raw, int) and not isinstance(where_raw, bool) and where_raw in PREDEFINED_WHERES:
        if where_raw == 0 and where_label_in and matched_id is not None and matched_id != 0:
            # Self-heal portal-paired Detects saved with where_id=0 alongside a predefined room label.
            where_id = matched_id
            where_label = PREDEFINED_WHERES[matched_id]
        else:
            where_id = where_raw
            where_label = where_label_in or PREDEFINED_WHERES[where_id]
    else:
        where_id = matched_id if matched_id is not None else 0
        where_label = where_label_in or PREDEFINED_WHERES[where_id]

    default_label = {"DOOR": "Door Sensor", "WINDOW": "Window Sensor", "WALL": "Motion Sensor"}.get(
        placement, "Nest Detect"
    )
    fixture_label = str(raw.get("fixture_label") or default_label).strip()[:40] or default_label

    path_mode_raw = str(raw.get("pathlight_mode") or "").strip().upper()
    if path_mode_raw in DETECT_PATHLIGHT_TO_WIRE:
        pathlight_brightness = DETECT_PATHLIGHT_TO_WIRE[path_mode_raw]
    else:
        try:
            pathlight_brightness = int(raw.get("pathlight_brightness", 2))
        except (TypeError, ValueError):
            pathlight_brightness = 2
        if pathlight_brightness not in DETECT_WIRE_TO_PATHLIGHT:
            pathlight_brightness = 2
    pathlight_mode = DETECT_WIRE_TO_PATHLIGHT[pathlight_brightness]

    chime_mode_raw = str(raw.get("chime_mode") or "").strip().upper()
    if chime_mode_raw in DETECT_CHIME_TO_WIRE:
        chime_sound = DETECT_CHIME_TO_WIRE[chime_mode_raw]
    else:
        try:
            chime_sound = int(raw.get("chime_sound", 1))
        except (TypeError, ValueError):
            chime_sound = 1
        if chime_sound not in DETECT_WIRE_TO_CHIME:
            chime_sound = 1
    chime_mode = DETECT_WIRE_TO_CHIME[chime_sound]

    out_det: dict[str, Any] = {
        "node_id": node_id,
        "placement": placement,
        "major_fixture_type": major,
        "minor_fixture_type": minor,
        "where_id": where_id,
        "where_label": where_label,
        "fixture_label": fixture_label,
        "quiet_open_enabled": bool(raw.get("quiet_open_enabled", True)),
        "pathlight_brightness": pathlight_brightness,
        "pathlight_mode": pathlight_mode,
        "chime_sound": chime_sound,
        "chime_mode": chime_mode,
        "motion_enabled": bool(raw.get("motion_enabled", True)),
        "home_enabled": bool(raw.get("home_enabled", True)),
        "away_enabled": bool(raw.get("away_enabled", True)),
    }
    mct_raw = raw.get("motion_custom_threshold")
    if mct_raw is not None:
        try:
            mct_val = int(mct_raw)
        except (TypeError, ValueError):
            mct_val = 0
        if 1 <= mct_val <= 1000:
            out_det["motion_custom_threshold"] = mct_val
    return out_det


def _normalize_detects_from_settings(settings_data: dict[str, Any]) -> list[dict[str, Any]]:
    raw_detects = settings_data.get("detects")
    if not isinstance(raw_detects, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_detects:
        if not isinstance(item, dict):
            continue
        try:
            norm = normalize_detect_entry(item)
        except ValueError:
            continue
        if norm["node_id"] in seen:
            continue
        seen.add(norm["node_id"])
        out.append(norm)
    return out


def save_settings_with_users(
    settings_file: Path,
    users: list[dict[str, Any]],
    *,
    timezone_name: str | None = None,
    utc_offset_minutes: int | None = None,
    guard_room: str | None = None,
    guard_label: str | None = None,
    guard_options: dict[str, Any] | None = None,
    detects: list[dict[str, Any]] | None = None,
    nfc_tokens: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    existing = load_settings_raw(settings_file)
    version = int(existing.get("version") or 0) + 1
    resolved_tz_name = timezone_name if timezone_name is not None else str(existing.get("timezone_name", "UTC"))
    if utc_offset_minutes is not None:
        tz_off = int(utc_offset_minutes)
    else:
        tz_off = resolve_utc_offset_minutes({**existing, "timezone_name": resolved_tz_name})
    recomputed: list[dict[str, Any]] = []
    for u in users:
        allow_sched = int(u.get("dict_key", 1)) != 1 and str(u.get("role", "")).lower() != "owner"
        sch = normalize_schedule(u.get("schedule"), allow_scheduled=allow_sched)
        u_en = bool(u.get("user_enabled", u.get("enabled", True)))
        s_act = is_schedule_active(sch, tz_off)
        recomputed.append(
            {
                **u,
                "user_enabled": u_en,
                "enabled": bool(u_en and s_act),
                "schedule": sch,
                "schedule_active": s_act,
                "schedule_label": format_schedule_label(sch),
            }
        )
    app_keys = {
        k: existing[k] if guard_alarm._is_hex_len(existing.get(k), 32) else os.urandom(32).hex()
        for k in guard_alarm._APP_KEY_NAMES
    }
    merged_opt_input = dict(existing)
    if guard_options:
        merged_opt_input.update(guard_options)
    if guard_room is not None:
        merged_opt_input["guard_room"] = guard_room
        if "where_id" not in (guard_options or {}):
            merged_opt_input["where_id"] = None
    if guard_label is not None:
        merged_opt_input["guard_label"] = guard_label
    normalized_opts = normalize_guard_options(merged_opt_input)

    detect_input = detects if detects is not None else _normalize_detects_from_settings(existing)
    normalized_detects = [normalize_detect_entry(d) for d in detect_input if isinstance(d, dict)]

    primary = next((u for u in recomputed if u.get("enabled", True)), recomputed[0] if recomputed else None)
    payload: dict[str, Any] = {
        "pin": primary["pin"] if primary else str(existing.get("pin", "")),
        "user_id": primary["user_id"] if primary else str(existing.get("user_id", "18b4300000000001")),
        "users": recomputed,
        "detects": normalized_detects,
        "timezone_name": timezone_name if timezone_name is not None else str(existing.get("timezone_name", "UTC")),
        "utc_offset_minutes": tz_off,
        **normalized_opts,
        "app_configuration_complete": bool(existing.get("app_configuration_complete", True)),
        "device_ready": bool(existing.get("device_ready", True)),
        **app_keys,
        "version": version,
        "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if guard_alarm._is_hex_len(existing.get("fabric_secret_hex"), 36):
        payload["fabric_secret_hex"] = str(existing["fabric_secret_hex"]).lower()
    tokens_in = nfc_tokens if nfc_tokens is not None else existing.get("nfc_tokens")
    if isinstance(tokens_in, list):
        payload["nfc_tokens"] = _reconcile_nfc_tokens(_normalize_nfc_tokens(tokens_in), recomputed)

    _atomic_write_json(settings_file, payload, 0o600)
    return payload


def _build_arm_command_args_hex(mode_val: int, user_id_hex: str) -> str:
    """Encode Weave 0x235a0303 CustomCommandRequest args: {1: arm_mode, 2: {1: 5 (remote app), 2: 10B user ResourceId}}."""
    uid_int = int(user_id_hex, 16)
    res_blob = (2).to_bytes(2, "little") + uid_int.to_bytes(8, "little")
    return f"152401{mode_val:02x}350224010530020a{res_blob.hex()}1818"


def _build_panic_command_args_hex(trigger: bool, user_id_hex: str) -> str:
    """Encode Weave 0x235a0307 PanicAlarmRequest args: {1: target_state (3=ALARMING, 1=NOT_ALARMING), 2: {1: 5 (remote app), 2: 10B user ResourceId}}."""
    target_state = 3 if trigger else 1
    uid_int = int(user_id_hex, 16)
    res_blob = (2).to_bytes(2, "little") + uid_int.to_bytes(8, "little")
    return f"152401{target_state:02x}350224010530020a{res_blob.hex()}1818"


def _build_motion_test_args_hex(enabled: bool) -> str:
    """Encode Weave 0x235a0305 GuardInstallationState ChangeMode args: {1: device_mode (2=PIR_TEST, 1=IDLE)}."""
    mode_val = 2 if enabled else 1
    return f"152401{mode_val:02x}18"


def _decode_user_id_from_blob(blob_hex: Any) -> str | None:
    if not isinstance(blob_hex, str) or len(blob_hex) != 20:
        return None
    try:
        raw = bytes.fromhex(blob_hex)
    except ValueError:
        return None
    if len(raw) != 10:
        return None
    uid = int.from_bytes(raw[2:10], "little")
    return f"{uid:016x}"


def _format_event_record(ev: dict[str, Any], user_by_uid: dict[str, str]) -> dict[str, Any] | None:
    pid = str(ev.get("profile_id") or "")
    data = ev.get("data")
    if not isinstance(data, dict):
        return None
    ts_ms = ev.get("timestamp_ms")
    ev_type = int(ev.get("event_type") or 0)

    if pid == "0x235a0303":
        # event_type 2 on 0x235a0303 is exit-delay timer state (1=idle, 2=active), not an arm/disarm transition.
        if ev_type == 2:
            return None
        mode_code = data.get("1")
        state_code = data.get("6") if data.get("6") is not None else data.get("5")
        if not isinstance(mode_code, int) or mode_code not in ARM_MODE_WIRE_TO_NAME:
            return None
        actor_obj = data.get("3") if isinstance(data.get("3"), dict) else {}
        method_code = actor_obj.get("1")
        actor_uid = _decode_user_id_from_blob(actor_obj.get("2"))
        actor_name = user_by_uid.get(actor_uid, "Owner") if actor_uid else "Nest Guard"
        method_label = SECURITY_ACTOR_METHOD_LABELS.get(method_code, "Guard keypad")

        if mode_code == 1:
            return {
                "profile_id": pid,
                "event_type": ev_type,
                "ts_ms": ts_ms,
                "kind": "DISARMED",
                "title": "Security set to Off",
                "subtitle": f"Disarmed by {actor_name} via {method_label}",
                "actor": actor_name,
                "severity": "info",
            }
        label = "Home and Guarding" if mode_code == 2 else "Away and Guarding"
        verb = "Arming started" if state_code == 2 else "Armed"
        return {
            "profile_id": pid,
            "event_type": ev_type,
            "ts_ms": ts_ms,
            "kind": f"ARMED_{'HOME' if mode_code == 2 else 'AWAY'}",
            "title": f"{verb}: {label}",
            "subtitle": f"{actor_name} via {method_label}",
            "actor": actor_name,
            "severity": "info",
        }

    if pid == "0x235a0301":
        alarm_code = data.get("1")
        if isinstance(alarm_code, int) and alarm_code in (2, 3):
            triggers = data.get("6") if isinstance(data.get("6"), dict) else {}
            trig_type = triggers.get("1")
            src = DISTURBANCE_TRIGGER_LABELS.get(trig_type, "Sensor trigger detected")
            if alarm_code == 2:
                return {
                    "profile_id": pid,
                    "event_type": ev_type,
                    "ts_ms": ts_ms,
                    "kind": "PREALARM",
                    "title": "Entry countdown started",
                    "subtitle": src,
                    "actor": "Nest Guard",
                    "severity": "warning",
                }
            return {
                "profile_id": pid,
                "event_type": ev_type,
                "ts_ms": ts_ms,
                "kind": "ALARM",
                "title": "Security alarm triggered",
                "subtitle": src,
                "actor": "Nest Guard",
                "severity": "critical",
            }
        # Fault/clear code
        inner = data.get("1")
        if isinstance(inner, dict) and inner.get("1") == 49:
            return {
                "profile_id": pid,
                "event_type": ev_type,
                "ts_ms": ts_ms,
                "kind": "ISSUE",
                "title": "Guard credential issue detected",
                "subtitle": "Fault code 49 reported by Guard",
                "actor": "Nest Guard",
                "severity": "warning",
            }
        return None

    if pid == "0x00000e07":
        tamper_code = data.get("1")
        if tamper_code == 2:
            return {
                "profile_id": pid,
                "event_type": ev_type,
                "ts_ms": ts_ms,
                "kind": "TAMPER",
                "title": "Tamper alert detected",
                "subtitle": "Nest Guard movement or cover tamper triggered",
                "actor": "Nest Guard",
                "severity": "critical",
            }
        return None

    return None


HISTORY_CATEGORY_KINDS: dict[str, tuple[str, ...]] = {
    "alarms": ("ALARM", "PREALARM", "TAMPER", "PANIC", "GLASS_BREAK", "DEVICE_MOVED"),
    "security": ("DISARMED", "ARMED_HOME", "ARMED_AWAY"),
    "doors": ("DOOR_OPEN", "DOOR_CLOSED", "WINDOW_OPEN", "WINDOW_CLOSED", "QUIET_OPEN"),
    "motion": ("MOTION",),
    "device": ("ISSUE", "BATTERY_DEGRADED", "POWER_OUT", "POWER_RESTORED", "OFFLINE", "ONLINE", "TAMPER_CLEARED"),
}

# Empirically calibrated Nest Detect BatteryAlgoLogTrait (0x235a0240) fixed-point scales:
# - Fresh Duracell CR123A: voltage raw 52196 -> 3.19 V (Q14 /16384), ESR raw 1064 -> 0.26 Ohm (Q12 /4096)
# - Aged shelf CR123A causing radio-TX PIR false triggers: voltage raw 44953 -> 2.74 V, ESR raw 4732 -> 1.16 Ohm
DETECT_BATTERY_VOLTAGE_SCALE = 16384.0
DETECT_BATTERY_RESISTANCE_SCALE = 4096.0
DETECT_BATTERY_TEMP_SCALE = 100.0


def _parse_detect_battery_algo_sample(ed: dict[str, Any]) -> dict[str, Any] | None:
    raw_v = _tlv_get(ed, 1)
    raw_t = _tlv_get(ed, 2)
    raw_tc = _tlv_get(ed, 3)
    raw_r = _tlv_get(ed, 4)
    if not isinstance(raw_v, int) or raw_v <= 0:
        return None
    voltage_v = round(raw_v / DETECT_BATTERY_VOLTAGE_SCALE, 2)
    if voltage_v < 1.0 or voltage_v > 4.5:
        return None
    temp_comp_v = (
        round(raw_tc / DETECT_BATTERY_VOLTAGE_SCALE, 2)
        if isinstance(raw_tc, int) and raw_tc > 0
        else None
    )
    resistance_ohm = (
        round(raw_r / DETECT_BATTERY_RESISTANCE_SCALE, 2)
        if isinstance(raw_r, int) and raw_r > 0
        else None
    )
    temperature_c = (
        round(raw_t / DETECT_BATTERY_TEMP_SCALE, 1)
        if isinstance(raw_t, int) and -4000 <= raw_t <= 8500
        else None
    )
    return {
        "battery_voltage_v": voltage_v,
        "battery_temp_comp_v": temp_comp_v,
        "battery_resistance_ohm": resistance_ohm,
        "battery_resistance_raw": int(raw_r) if isinstance(raw_r, int) and raw_r > 0 else None,
        "battery_temperature_c": temperature_c,
    }


def _classify_detect_battery_health(
    battery_status: str,
    voltage_v: float | None,
    resistance_ohm: float | None,
) -> tuple[str, bool, str | None]:
    status_up = (battery_status or "OK").upper()
    high_esr_crit = resistance_ohm is not None and resistance_ohm >= 1.50
    low_v_crit = voltage_v is not None and voltage_v < 2.60
    high_esr = resistance_ohm is not None and resistance_ohm >= 0.85
    low_v = voltage_v is not None and voltage_v < 2.85
    combined_aging = (
        resistance_ohm is not None
        and voltage_v is not None
        and resistance_ohm >= 0.65
        and voltage_v < 2.95
    )

    if status_up == "CRITICAL" or low_v_crit or high_esr_crit:
        parts = []
        if voltage_v is not None:
            parts.append(f"{voltage_v:.2f} V")
        if resistance_ohm is not None:
            parts.append(f"{resistance_ohm:.2f} Ω")
        metrics = f" ({', '.join(parts)})" if parts else ""
        return (
            "CRITICAL",
            True,
            f"CR123A battery is critically degraded{metrics}. Replace immediately to prevent sensor dropouts or false motion alerts.",
        )

    if status_up == "LOW":
        parts = []
        if voltage_v is not None:
            parts.append(f"{voltage_v:.2f} V")
        if resistance_ohm is not None:
            parts.append(f"{resistance_ohm:.2f} Ω")
        metrics = f" ({', '.join(parts)})" if parts else ""
        return (
            "LOW",
            True,
            f"CR123A battery is low{metrics}. Replace soon.",
        )

    if high_esr and low_v:
        return (
            "DEGRADED",
            True,
            f"Aging CR123A cell ({voltage_v:.2f} V, {resistance_ohm:.2f} Ω resistance). High resistance can cause phantom motion triggers during radio transmit — replace soon.",
        )
    if high_esr:
        return (
            "DEGRADED",
            True,
            f"High battery internal resistance ({resistance_ohm:.2f} Ω). Cell voltage may sag during radio transmit and cause false motion triggers — replace CR123A soon.",
        )
    if low_v or combined_aging:
        extra = f", {resistance_ohm:.2f} Ω" if resistance_ohm is not None else ""
        return (
            "DEGRADED",
            True,
            f"CR123A cell is weakening ({voltage_v:.2f} V{extra}). Replace with a fresh CR123A soon.",
        )

    return ("OK", False, None)


def _sensor_device_meta(
    nid: str,
    guard_node_id: str,
    guard_label: str,
    guard_room: str,
    detect_by_nid: dict[str, dict[str, Any]],
) -> tuple[str, str, str]:
    """Return (device_id, device_name, room_label) for a Guard or Detect node ID."""
    norm = _normalize_detect_node_id(nid) or ""
    if norm and norm in detect_by_nid:
        det = detect_by_nid[norm]
        name = str(det.get("fixture_label") or "").strip() or "Nest Detect"
        room = str(det.get("where_label") or "").strip()
        return norm, name, room
    if not norm or (guard_node_id and norm == guard_node_id):
        return guard_node_id or norm, guard_label or "Nest Guard", guard_room
    return norm, "Nest Detect", ""


def _format_sensor_decision_fact(
    ev: dict[str, Any],
    *,
    guard_node_id: str,
    guard_label: str,
    guard_room: str,
    detect_by_nid: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    if str(ev.get("profile_id") or "").lower() != "0x235a0301":
        return None
    if int(ev.get("event_type") or 0) != 3:
        return None
    ed = ev.get("data")
    if not isinstance(ed, dict):
        return None
    fact = _tlv_get(ed, 1)
    if not isinstance(fact, dict):
        return None
    ftype = _tlv_get(fact, 1)
    if not isinstance(ftype, int):
        return None
    raw_ts = _tlv_get(fact, 3)
    ts_ms = raw_ts if isinstance(raw_ts, int) and raw_ts > 1_000_000_000_000 else ev.get("timestamp_ms")
    if not isinstance(ts_ms, int) or ts_ms <= 0:
        return None

    fact_nid = _node_id_from_rid_int(_tlv_get(fact, 2)) or ""
    dev_id, dev_name, room = _sensor_device_meta(fact_nid, guard_node_id, guard_label, guard_room, detect_by_nid)
    loc_sub = room or dev_name

    if ftype == 1:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "DOOR_OPEN",
            "title": f"{dev_name} opened",
            "subtitle": room or "Door opened",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:DOOR_OPEN:{ts_ms // 3000}",
        }
    if ftype == 2:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "QUIET_OPEN",
            "title": f"{dev_name} opened quietly",
            "subtitle": f"Quiet Open · {room}" if room else "Quiet Open",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:QUIET_OPEN:{ts_ms // 3000}",
        }
    if ftype == 3:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "DOOR_CLOSED",
            "title": f"{dev_name} closed",
            "subtitle": room or "Door closed",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:DOOR_CLOSED:{ts_ms // 3000}",
        }
    if ftype == 4:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "WINDOW_OPEN",
            "title": f"{dev_name} opened",
            "subtitle": room or "Window opened",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:WINDOW_OPEN:{ts_ms // 3000}",
        }
    if ftype == 5:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "QUIET_OPEN",
            "title": f"{dev_name} opened quietly",
            "subtitle": f"Quiet Open · {room}" if room else "Quiet Open",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:QUIET_OPEN:{ts_ms // 3000}",
        }
    if ftype == 6:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "WINDOW_CLOSED",
            "title": f"{dev_name} closed",
            "subtitle": room or "Window closed",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:WINDOW_CLOSED:{ts_ms // 3000}",
        }
    if ftype in (7, 8):
        if ftype == 8:
            dev_id, dev_name, room = guard_node_id or dev_id, guard_label or "Nest Guard", guard_room
            loc_sub = room or dev_name
        return {
            "profile_id": "0x235a0201",
            "event_type": 1,
            "ts_ms": ts_ms,
            "kind": "MOTION",
            "title": "Movement noticed",
            "subtitle": loc_sub,
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"motion:{dev_id}:{ts_ms // 60000}",
        }
    if ftype == 9:
        dev_id = guard_node_id or dev_id
        dev_name = guard_label or "Nest Guard"
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "DEVICE_MOVED",
            "title": f"{dev_name} was moved",
            "subtitle": guard_room or "Movement sensor alert",
            "actor": dev_name,
            "severity": "warning",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:DEVICE_MOVED:{ts_ms // 10000}",
        }
    if ftype == 52:
        dev_id = guard_node_id or dev_id
        dev_name = guard_label or "Nest Guard"
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "GLASS_BREAK",
            "title": "Glass break detected",
            "subtitle": guard_room or dev_name,
            "actor": dev_name,
            "severity": "critical",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:GLASS_BREAK:{ts_ms // 10000}",
        }
    if ftype == 29:
        return {
            "profile_id": "0x235a0214",
            "event_type": 1,
            "ts_ms": ts_ms,
            "kind": "QUIET_OPEN",
            "title": f"{dev_name} Quiet Open pressed",
            "subtitle": room or "Sensor button",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:QUIET_OPEN_BTN:{ts_ms // 3000}",
        }
    if ftype in (14, 16):
        return {
            "profile_id": "0x00000e07",
            "event_type": 1,
            "ts_ms": ts_ms,
            "kind": "TAMPER",
            "title": f"{dev_name} cover opened",
            "subtitle": room or "Tamper alert",
            "actor": dev_name,
            "severity": "critical",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:TAMPER:{ts_ms // 5000}",
        }
    if ftype in (15, 17):
        return {
            "profile_id": "0x00000e07",
            "event_type": 1,
            "ts_ms": ts_ms,
            "kind": "TAMPER_CLEARED",
            "title": f"{dev_name} cover closed",
            "subtitle": room or "Tamper cleared",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:TAMPER_CLEARED:{ts_ms // 5000}",
        }
    if ftype == 10:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "OFFLINE",
            "title": f"{dev_name} went offline",
            "subtitle": room or "Sensor offline",
            "actor": dev_name,
            "severity": "warning",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:OFFLINE:{ts_ms // 10000}",
        }
    if ftype == 11:
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "ONLINE",
            "title": f"{dev_name} is back online",
            "subtitle": room or "Sensor reconnected",
            "actor": dev_name,
            "severity": "info",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:ONLINE:{ts_ms // 10000}",
        }
    if ftype in (31, 32):
        return {
            "profile_id": "0x235a0301",
            "event_type": 3,
            "ts_ms": ts_ms,
            "kind": "ISSUE",
            "title": f"{dev_name} battery {'critically ' if ftype == 32 else ''}low",
            "subtitle": room or "Replace battery soon",
            "actor": dev_name,
            "severity": "critical" if ftype == 32 else "warning",
            "device_id": dev_id,
            "device_name": dev_name,
            "dedup_key": f"sensor:{dev_id}:BAT_{ftype}:{ts_ms // 3600000}",
        }
    return None


def _format_guard_ambient_motion_event(
    ev: dict[str, Any],
    *,
    guard_node_id: str,
    guard_label: str,
    guard_room: str,
) -> dict[str, Any] | None:
    if str(ev.get("profile_id") or "").lower() != "0x235a0201":
        return None
    ed = ev.get("data")
    ts_ms = ev.get("timestamp_ms")
    if not isinstance(ts_ms, int) or ts_ms <= 0:
        if isinstance(ed, dict):
            start_s = _tlv_get(ed, 1)
            if isinstance(start_s, (int, float)) and start_s > 1_000_000_000:
                ts_ms = int(start_s * 1000)
    if not isinstance(ts_ms, int) or ts_ms <= 0:
        return None
    dev_name = guard_label or "Nest Guard"
    return {
        "profile_id": "0x235a0201",
        "event_type": int(ev.get("event_type") or 1),
        "ts_ms": ts_ms,
        "kind": "MOTION",
        "title": "Movement noticed",
        "subtitle": guard_room or dev_name,
        "actor": dev_name,
        "severity": "info",
        "device_id": guard_node_id,
        "device_name": dev_name,
        "dedup_key": f"motion:{guard_node_id}:{ts_ms // 60000}",
    }


def _extract_detect_direct_events(
    detects_state_file: Path | None,
    detect_by_nid: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    if detects_state_file is None or not detects_state_file.exists():
        return []
    try:
        loaded = json.loads(detects_state_file.read_text(encoding="utf-8"))
    except Exception:
        return []
    raw_detects = loaded.get("detects") if isinstance(loaded, dict) else None
    if not isinstance(raw_detects, dict):
        return []

    out: list[dict[str, Any]] = []
    for raw_nid, info in raw_detects.items():
        nid = _normalize_detect_node_id(raw_nid)
        if not nid or not isinstance(info, dict):
            continue
        det = detect_by_nid.get(nid) or {}
        dev_name = str(det.get("fixture_label") or "").strip() or "Nest Detect"
        room = str(det.get("where_label") or "").strip()
        placement = str(det.get("placement") or "DOOR").upper()
        is_window = placement == "WINDOW"

        for arr_key in ("initial_notifys", "recent_deltas"):
            arr = info.get(arr_key)
            if not isinstance(arr, list):
                continue
            for pkt in arr:
                if not isinstance(pkt, dict) or not pkt.get("hex"):
                    continue
                pkt_epoch = _parse_utc_epoch(pkt.get("ts_utc"))
                pkt_ts_ms = int(pkt_epoch * 1000) if pkt_epoch else None
                try:
                    parsed = guard_alarm.parse_wdm_notification(str(pkt["hex"]))
                except Exception:
                    continue
                for ev in parsed.get("events") or []:
                    pid = _pid_to_int(ev.get("profile_id"))
                    ed = ev.get("data") or {}
                    if not isinstance(ed, dict):
                        continue
                    ev_ts = ev.get("timestamp_ms")
                    if not isinstance(ev_ts, int) or ev_ts <= 1_000_000_000_000:
                        ev_ts = None
                        if pid == 0x235A0201:
                            s1 = _tlv_get(ed, 1)
                            if isinstance(s1, (int, float)) and s1 > 1_000_000_000:
                                ev_ts = int(s1 * 1000)
                    if ev_ts is None:
                        # Only fall back to packet arrival time for live deltas, never replayed initial_notifys
                        if arr_key != "recent_deltas":
                            continue
                        ev_ts = pkt_ts_ms
                    if not isinstance(ev_ts, int) or ev_ts <= 0:
                        continue

                    if pid == 0x235A020A:
                        ocv = _tlv_get(ed, 1)
                        if ocv == 2:
                            kind = "WINDOW_OPEN" if is_window else "DOOR_OPEN"
                            out.append({
                                "profile_id": "0x235a020a",
                                "event_type": int(ev.get("event_type") or 1),
                                "ts_ms": ev_ts,
                                "kind": kind,
                                "title": f"{dev_name} opened",
                                "subtitle": room or ("Window opened" if is_window else "Door opened"),
                                "actor": dev_name,
                                "severity": "info",
                                "device_id": nid,
                                "device_name": dev_name,
                                "dedup_key": f"sensor:{nid}:{kind}:{ev_ts // 3000}",
                            })
                        elif ocv == 1:
                            kind = "WINDOW_CLOSED" if is_window else "DOOR_CLOSED"
                            out.append({
                                "profile_id": "0x235a020a",
                                "event_type": int(ev.get("event_type") or 1),
                                "ts_ms": ev_ts,
                                "kind": kind,
                                "title": f"{dev_name} closed",
                                "subtitle": room or ("Window closed" if is_window else "Door closed"),
                                "actor": dev_name,
                                "severity": "info",
                                "device_id": nid,
                                "device_name": dev_name,
                                "dedup_key": f"sensor:{nid}:{kind}:{ev_ts // 3000}",
                            })
                    elif pid == 0x235A0201:
                        out.append({
                            "profile_id": "0x235a0201",
                            "event_type": int(ev.get("event_type") or 1),
                            "ts_ms": ev_ts,
                            "kind": "MOTION",
                            "title": "Movement noticed",
                            "subtitle": room or dev_name,
                            "actor": dev_name,
                            "severity": "info",
                            "device_id": nid,
                            "device_name": dev_name,
                            "dedup_key": f"motion:{nid}:{ev_ts // 60000}",
                        })
                    elif pid == 0x235A0214 and _tlv_get(ed, 1) == 1:
                        out.append({
                            "profile_id": "0x235a0214",
                            "event_type": int(ev.get("event_type") or 1),
                            "ts_ms": ev_ts,
                            "kind": "QUIET_OPEN",
                            "title": f"{dev_name} Quiet Open pressed",
                            "subtitle": room or "Sensor button",
                            "actor": dev_name,
                            "severity": "info",
                            "device_id": nid,
                            "device_name": dev_name,
                            "dedup_key": f"sensor:{nid}:QUIET_OPEN_BTN:{ev_ts // 3000}",
                        })
                    elif pid == 0x00000E07:
                        tv = _tlv_get(ed, 1)
                        if tv == 2:
                            out.append({
                                "profile_id": "0x00000e07",
                                "event_type": int(ev.get("event_type") or 1),
                                "ts_ms": ev_ts,
                                "kind": "TAMPER",
                                "title": f"{dev_name} cover opened",
                                "subtitle": room or "Tamper alert",
                                "actor": dev_name,
                                "severity": "critical",
                                "device_id": nid,
                                "device_name": dev_name,
                                "dedup_key": f"sensor:{nid}:TAMPER:{ev_ts // 5000}",
                            })
                        elif tv == 1:
                            out.append({
                                "profile_id": "0x00000e07",
                                "event_type": int(ev.get("event_type") or 1),
                                "ts_ms": ev_ts,
                                "kind": "TAMPER_CLEARED",
                                "title": f"{dev_name} cover closed",
                                "subtitle": room or "Tamper cleared",
                                "actor": dev_name,
                                "severity": "info",
                                "device_id": nid,
                                "device_name": dev_name,
                                "dedup_key": f"sensor:{nid}:TAMPER_CLEARED:{ev_ts // 5000}",
                            })
                    elif pid == 0x235A0240:
                        sample = _parse_detect_battery_algo_sample(ed)
                        if sample is not None:
                            b_health, b_degraded, _ = _classify_detect_battery_health(
                                "OK",
                                sample["battery_voltage_v"],
                                sample["battery_resistance_ohm"],
                            )
                            if b_degraded:
                                parts = [f"{sample['battery_voltage_v']:.2f} V"]
                                if sample["battery_resistance_ohm"] is not None:
                                    parts.append(f"{sample['battery_resistance_ohm']:.2f} Ω")
                                out.append({
                                    "profile_id": "0x235a0240",
                                    "event_type": int(ev.get("event_type") or 1),
                                    "ts_ms": ev_ts,
                                    "kind": "BATTERY_DEGRADED",
                                    "title": f"{dev_name} battery {'critically degraded' if b_health == 'CRITICAL' else 'aging'}",
                                    "subtitle": f"{' · '.join(parts)} — replace CR123A soon",
                                    "actor": dev_name,
                                    "severity": "critical" if b_health == "CRITICAL" else "warning",
                                    "device_id": nid,
                                    "device_name": dev_name,
                                    "dedup_key": f"sensor:{nid}:BAT_DEGRADED:{ev_ts // 86400000}",
                                })
    return out


class GuardHistoryStore:
    def __init__(self, db_path: Path = DEFAULT_HISTORY_DB):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._seen_dedups: set[str] = set()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        dedup_key TEXT UNIQUE NOT NULL,
                        ts_ms INTEGER NOT NULL,
                        ts_utc TEXT NOT NULL,
                        profile_id TEXT NOT NULL,
                        event_type INTEGER NOT NULL,
                        kind TEXT NOT NULL,
                        title TEXT NOT NULL,
                        subtitle TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        device_id TEXT NOT NULL DEFAULT '',
                        device_name TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(events)").fetchall()}
                if "device_id" not in cols:
                    conn.execute("ALTER TABLE events ADD COLUMN device_id TEXT NOT NULL DEFAULT ''")
                if "device_name" not in cols:
                    conn.execute("ALTER TABLE events ADD COLUMN device_name TEXT NOT NULL DEFAULT ''")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_ms DESC, id DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_device_ts ON events(device_id, ts_ms DESC, id DESC)")
            self._seen_dedups = {str(r[0]) for r in conn.execute("SELECT dedup_key FROM events")}

    def _connect(self):
        return closing(sqlite3.connect(str(self.db_path), timeout=5.0))

    def ingest_from_state(
        self,
        raw_state: dict[str, Any],
        users: list[dict[str, Any]],
        *,
        detects: list[dict[str, Any]] | None = None,
        guard_options: dict[str, Any] | None = None,
        detects_state_file: Path | None = None,
    ) -> None:
        user_by_uid = {u["user_id"].lower(): u["name"] for u in users}
        ident = raw_state.get("device_identity") or {}
        guard_node_id = _normalize_detect_node_id(
            ident.get("node_id") or raw_state.get("node_id") or raw_state.get("guard_node_id")
        ) or ""
        guard_label = str((guard_options or {}).get("guard_label") or "Nest Guard").strip() or "Nest Guard"
        guard_room = str((guard_options or {}).get("guard_room") or "").strip()
        detect_by_nid: dict[str, dict[str, Any]] = {}
        for d in detects or []:
            if isinstance(d, dict):
                nid = _normalize_detect_node_id(d.get("node_id"))
                if nid:
                    detect_by_nid[nid] = d

        now_ms = int(time.time() * 1000)
        rows: list[tuple[Any, ...]] = []

        def _append_formatted(formatted: dict[str, Any] | None) -> None:
            if not formatted:
                return
            ts_ms = formatted.get("ts_ms")
            if not isinstance(ts_ms, int) or ts_ms <= 0:
                return
            safe_ts = ts_ms if ts_ms < 2000000000000 else now_ms
            ts_utc = datetime.fromtimestamp(safe_ts / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            dedup = str(
                formatted.get("dedup_key")
                or f"{formatted['profile_id']}:{formatted['event_type']}:{formatted['kind']}:{safe_ts}"
            )
            dev_id = str(formatted.get("device_id") if "device_id" in formatted else guard_node_id)
            dev_name = str(formatted.get("device_name") if "device_name" in formatted else guard_label)
            rows.append(
                (
                    dedup,
                    safe_ts,
                    ts_utc,
                    formatted["profile_id"],
                    int(formatted["event_type"]),
                    formatted["kind"],
                    formatted["title"],
                    formatted["subtitle"],
                    formatted["actor"],
                    formatted["severity"],
                    dev_id,
                    dev_name,
                )
            )

        for ev in raw_state.get("recent_security_events") or []:
            _append_formatted(_format_event_record(ev, user_by_uid))

        for ev in raw_state.get("events") or []:
            if not isinstance(ev, dict):
                continue
            pid_l = str(ev.get("profile_id") or "").lower()
            if pid_l == "0x235a0301" and int(ev.get("event_type") or 0) == 3:
                _append_formatted(
                    _format_sensor_decision_fact(
                        ev,
                        guard_node_id=guard_node_id,
                        guard_label=guard_label,
                        guard_room=guard_room,
                        detect_by_nid=detect_by_nid,
                    )
                )
            elif pid_l == "0x235a0201":
                _append_formatted(
                    _format_guard_ambient_motion_event(
                        ev,
                        guard_node_id=guard_node_id,
                        guard_label=guard_label,
                        guard_room=guard_room,
                    )
                )

        for det_ev in _extract_detect_direct_events(detects_state_file, detect_by_nid):
            _append_formatted(det_ev)

        with self._lock:
            if guard_node_id:
                with self._connect() as conn:
                    with conn:
                        conn.execute(
                            "UPDATE events SET device_id = ?, device_name = ? WHERE device_id = ''",
                            (guard_node_id, guard_label),
                        )
            if not rows:
                return
            deduped_rows: list[tuple[Any, ...]] = []
            batch_seen: set[str] = set()
            for r in rows:
                if r[0] not in self._seen_dedups and r[0] not in batch_seen:
                    batch_seen.add(r[0])
                    deduped_rows.append(r)
            if not deduped_rows:
                return
            with self._connect() as conn:
                with conn:
                    conn.executemany(
                        """
                        INSERT OR IGNORE INTO events
                            (dedup_key, ts_ms, ts_utc, profile_id, event_type, kind, title, subtitle, actor, severity, device_id, device_name)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        deduped_rows,
                    )
            self._seen_dedups.update(r[0] for r in deduped_rows)

    def record_synthetic_event(
        self,
        *,
        profile_id: str,
        event_type: int,
        kind: str,
        title: str,
        subtitle: str,
        actor: str = "Nest Guard",
        severity: str = "warning",
        ts_ms: int | None = None,
        dedup_suffix: str = "",
        device_id: str = "",
        device_name: str = "Nest Guard",
    ) -> None:
        now_ms = int(ts_ms if ts_ms is not None else time.time() * 1000)
        ts_utc = datetime.fromtimestamp(now_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        dedup = f"syn:{profile_id}:{event_type}:{kind}:{now_ms}:{dedup_suffix}"
        with self._lock:
            with self._connect() as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO events
                            (dedup_key, ts_ms, ts_utc, profile_id, event_type, kind, title, subtitle, actor, severity, device_id, device_name)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            dedup,
                            now_ms,
                            ts_utc,
                            profile_id,
                            int(event_type),
                            kind,
                            title,
                            subtitle,
                            actor,
                            severity,
                            device_id,
                            device_name,
                        ),
                    )
            self._seen_dedups.add(dedup)

    def list_events(
        self,
        limit: int = 100,
        days: int = 0,
        device_id: str | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if int(days) > 0:
            cutoff_ms = int(time.time() * 1000) - int(days) * 86400 * 1000
            clauses.append("ts_ms >= ?")
            params.append(cutoff_ms)
        norm_dev = _normalize_detect_node_id(device_id) if device_id else None
        if norm_dev:
            clauses.append("LOWER(device_id) = ?")
            params.append(norm_dev)
        cat_key = str(category or "").strip().lower()
        if cat_key and cat_key != "all" and cat_key in HISTORY_CATEGORY_KINDS:
            kinds = HISTORY_CATEGORY_KINDS[cat_key]
            placeholders = ",".join("?" for _ in kinds)
            clauses.append(f"kind IN ({placeholders})")
            params.extend(kinds)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, ts_ms, ts_utc, profile_id, kind, title, subtitle, actor, severity, device_id, device_name
            FROM events
            {where_sql}
            ORDER BY ts_ms DESC, id DESC
            LIMIT ?
        """
        params.append(capped)
        with self._lock, self._connect() as conn:
            cur = conn.execute(sql, params)
            return [
                {
                    "id": row[0],
                    "ts_ms": row[1],
                    "ts_utc": row[2],
                    "profile_id": row[3],
                    "kind": row[4],
                    "title": row[5],
                    "subtitle": row[6],
                    "actor": row[7],
                    "severity": row[8],
                    "device_id": row[9] or "",
                    "device_name": row[10] or "",
                }
                for row in cur.fetchall()
            ]


def _estimate_battery_pct(mv: int | None) -> int | None:
    if mv is None:
        return None
    pct = round(((mv - 3200) / (4180 - 3200)) * 100)
    return max(0, min(100, pct))


def _classify_battery_health(mv: int | None) -> str:
    if mv is None:
        return "UNKNOWN"
    if mv < 3500:
        return "VERY_LOW"
    if mv < 3700:
        return "LOW"
    return "OK"


def _parse_active_disturbances(raw_triggers: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_triggers, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_triggers:
        if not isinstance(item, dict):
            continue
        code = item.get("1")
        ts_ms = item.get("2") if isinstance(item.get("2"), int) else item.get("timestamp_ms")
        label = DISTURBANCE_TRIGGER_LABELS.get(code, f"Sensor trigger ({code})")
        out.append({"code": code, "label": label, "timestamp_ms": ts_ms})
    out.sort(key=lambda d: (d["timestamp_ms"] is None, d["timestamp_ms"] or 0))
    return out


def _pid_to_int(val: Any) -> int | None:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        try:
            return int(val, 0)
        except ValueError:
            return None
    return None


def _tlv_get(data: dict[str, Any] | None, tag: int, default: Any = None) -> Any:
    if not isinstance(data, dict):
        return default
    if tag in data:
        return data[tag]
    return data.get(str(tag), default)


def _node_id_from_rid_int(raw_val: Any) -> str | None:
    if isinstance(raw_val, int) and raw_val > 0:
        return f"{raw_val & 0xFFFFFFFFFFFFFFFF:016x}"
    return None


def _parse_utc_epoch(ts_str: Any) -> float | None:
    if not isinstance(ts_str, str) or not ts_str:
        return None
    try:
        return datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def decode_detects_state(
    detects_state_file: Path,
    settings_data: dict[str, Any],
    guard_raw_status: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Combine configured Nest Detect settings, live Detect WDM state, and Guard-side facts."""
    configured = {d["node_id"]: d for d in _normalize_detects_from_settings(settings_data)}

    live_map: dict[str, dict[str, Any]] = {}
    if detects_state_file.exists():
        try:
            loaded = json.loads(detects_state_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("detects"), dict):
                for raw_nid, info in loaded["detects"].items():
                    nid = _normalize_detect_node_id(raw_nid)
                    if nid and isinstance(info, dict):
                        live_map[nid] = info
        except Exception:
            pass

    guard_facts: dict[str, set[int]] = {}
    guard_recent: dict[str, dict[str, Any]] = {}
    if isinstance(guard_raw_status, dict):
        sec = guard_raw_status.get("security") or {}
        t0306 = sec.get("0x235a0306") or {}
        for bucket in ("entries", "blocking", "nonblocking", "exceptions"):
            items = t0306.get(bucket)
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                nid = item.get("node_id") or _node_id_from_rid_int(item.get("field_2"))
                nid = _normalize_detect_node_id(nid)
                code = item.get("field_1")
                if nid and isinstance(code, int):
                    guard_facts.setdefault(nid, set()).add(code)
        t0306_raw = ((guard_raw_status.get("raw_traits") or {}).get("0x235a0306") or {}).get("data") or {}
        for k in ("1", "2", "3", 1, 2, 3):
            items = t0306_raw.get(k)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        nid = _node_id_from_rid_int(_tlv_get(item, 2))
                        code = _tlv_get(item, 1)
                        if nid and isinstance(code, int):
                            guard_facts.setdefault(nid, set()).add(code)

        for ev in guard_raw_status.get("events") or []:
            if not isinstance(ev, dict) or ev.get("profile_id") != "0x235a0301":
                continue
            ev_data = ev.get("data") or {}
            fact = _tlv_get(ev_data, 1) if isinstance(_tlv_get(ev_data, 1), dict) else ev_data
            if not isinstance(fact, dict):
                continue
            nid = _normalize_detect_node_id(_node_id_from_rid_int(_tlv_get(fact, 2)))
            ftype = _tlv_get(fact, 1)
            if not nid or not isinstance(ftype, int):
                continue
            rec = guard_recent.setdefault(nid, {})
            if ftype in (1, 2, 4, 5):
                rec["open_close_state"] = "OPEN"
            elif ftype in (3, 6):
                rec["open_close_state"] = "CLOSED"
            elif ftype == 7:
                rec["guard_online"] = True
                ev_ts = ev.get("timestamp_ms")
                ev_ep = (ev_ts / 1000.0) if (isinstance(ev_ts, int) and ev_ts > 1_000_000_000_000) else _parse_utc_epoch(ev.get("ts_utc"))
                if ev_ep is not None:
                    prev_ep = rec.get("last_motion_epoch")
                    if prev_ep is None or ev_ep > prev_ep:
                        rec["last_motion_epoch"] = ev_ep
            elif ftype == 16:
                rec["tamper_state"] = "TAMPERED"
            elif ftype == 17:
                rec["tamper_state"] = "CLEAR"
            elif ftype == 30:
                rec["battery_status"] = "OK"
            elif ftype == 31:
                rec["battery_status"] = "LOW"
            elif ftype == 32:
                rec["battery_status"] = "CRITICAL"
            elif ftype == 11:
                rec["guard_online"] = True
            elif ftype == 10:
                rec["guard_online"] = False

    has_explicit_detects = isinstance(settings_data.get("detects"), list)
    if has_explicit_detects:
        all_ids = sorted(configured.keys())
    else:
        all_ids = sorted(set(live_map.keys()) | set(guard_facts.keys()))
    now_epoch = time.time()
    out: list[dict[str, Any]] = []

    for nid in all_ids:
        cfg_entry = configured.get(nid) or normalize_detect_entry({"node_id": nid})
        live = live_map.get(nid) or {}
        facts = guard_facts.get(nid) or set()
        gr = guard_recent.get(nid) or {}

        serial_number: str | None = None
        sw_version: str | None = None
        hw_revision: int | None = None
        battery_status = "OK"
        battery_voltage_v: float | None = None
        battery_temp_comp_v: float | None = None
        battery_resistance_ohm: float | None = None
        battery_resistance_raw: int | None = None
        battery_temperature_c: float | None = None
        battery_measured_utc: str | None = None
        tamper_state = "CLEAR"
        open_close_state = "UNKNOWN"
        motion_detected = False
        last_motion_epoch: float | None = None
        last_motion_utc: str | None = None
        button_state = "UP"
        button_presses = 0

        by_seq: dict[int, dict[str, Any]] = {}
        for arr_key in ("initial_notifys", "latest_trait_packets", "recent_deltas"):
            arr = live.get(arr_key)
            if isinstance(arr, list):
                for p in arr:
                    if isinstance(p, dict) and p.get("hex"):
                        by_seq[int(p.get("seq") or 0)] = p
        packets: list[dict[str, Any]] = [by_seq[s] for s in sorted(by_seq.keys())]

        for pkt in packets:
            try:
                parsed = guard_alarm.parse_wdm_notification(str(pkt["hex"]))
            except Exception:
                continue
            for de in parsed.get("data_elements") or []:
                pid = _pid_to_int(de.get("profile_id"))
                d = de.get("data") or {}
                if not isinstance(d, dict):
                    continue
                if pid == 0x00000017:
                    if isinstance(_tlv_get(d, 6), str):
                        serial_number = _tlv_get(d, 6)
                    if isinstance(_tlv_get(d, 7), str):
                        sw_version = _tlv_get(d, 7)
                    if isinstance(_tlv_get(d, 5), int):
                        hw_revision = _tlv_get(d, 5)
                elif pid == 0x0000001C:
                    cond = _tlv_get(d, 5)
                    repl = _tlv_get(d, 32)
                    if cond == 2 or repl == 3:
                        battery_status = "CRITICAL"
                    elif repl == 2:
                        battery_status = "LOW"
                    else:
                        battery_status = "OK"
                elif pid == 0x00000E07:
                    tv = _tlv_get(d, 1)
                    if tv == 1:
                        tamper_state = "CLEAR"
                    elif tv == 2:
                        tamper_state = "TAMPERED"
                elif pid == 0x235A020A:
                    ocv = _tlv_get(d, 1)
                    if ocv == 1:
                        open_close_state = "CLOSED"
                    elif ocv == 2:
                        open_close_state = "OPEN"
                elif pid == 0x235A0214:
                    bv = _tlv_get(d, 1)
                    if bv == 1:
                        button_state = "DOWN"
                    elif bv == 2:
                        button_state = "UP"
                    cnt = _tlv_get(d, 2)
                    if not isinstance(cnt, int):
                        cnt = _tlv_get(d, 3)
                    if isinstance(cnt, int):
                        button_presses = cnt

            for ev in parsed.get("events") or []:
                pid = _pid_to_int(ev.get("profile_id"))
                ed = ev.get("data") or {}
                if not isinstance(ed, dict):
                    continue
                if pid == 0x00000E07:
                    tv = _tlv_get(ed, 1)
                    if tv == 1:
                        tamper_state = "CLEAR"
                    elif tv == 2:
                        tamper_state = "TAMPERED"
                elif pid == 0x235A020A:
                    ocv = _tlv_get(ed, 1)
                    if ocv == 1:
                        open_close_state = "CLOSED"
                    elif ocv == 2:
                        open_close_state = "OPEN"
                elif pid == 0x235A0201:
                    ev_ts = ev.get("timestamp_ms")
                    if isinstance(ev_ts, int) and ev_ts > 1_000_000_000_000:
                        ev_ep: float | None = ev_ts / 1000.0
                        ev_utc = datetime.fromtimestamp(ev_ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    else:
                        s1 = _tlv_get(ed, 1)
                        if isinstance(s1, (int, float)) and s1 > 1_000_000_000:
                            ev_ep = float(s1)
                            ev_utc = datetime.fromtimestamp(ev_ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        else:
                            ev_utc = pkt.get("ts_utc")
                            ev_ep = _parse_utc_epoch(ev_utc)
                    if ev_ep is not None and (last_motion_epoch is None or ev_ep > last_motion_epoch):
                        last_motion_epoch = ev_ep
                        last_motion_utc = ev_utc
                    elif last_motion_utc is None and ev_utc:
                        last_motion_utc = ev_utc
                elif pid == 0x235A0214:
                    bv = _tlv_get(ed, 1)
                    if bv == 1:
                        button_state = "DOWN"
                        button_presses += 1
                    elif bv == 2:
                        button_state = "UP"
                elif pid == 0x235A0501 and int(ev.get("event_type") or 0) == 2:
                    # Power-on / reset boot (e.g. battery swap): discard pre-boot battery telemetry
                    # so stale aging/degraded readings from the previous cell clear immediately.
                    battery_voltage_v = None
                    battery_temp_comp_v = None
                    battery_resistance_ohm = None
                    battery_resistance_raw = None
                    battery_temperature_c = None
                    battery_measured_utc = None
                elif pid == 0x235A0240:
                    sample = _parse_detect_battery_algo_sample(ed)
                    if sample is not None:
                        battery_voltage_v = sample["battery_voltage_v"]
                        battery_temp_comp_v = sample["battery_temp_comp_v"]
                        battery_resistance_ohm = sample["battery_resistance_ohm"]
                        battery_resistance_raw = sample["battery_resistance_raw"]
                        battery_temperature_c = sample["battery_temperature_c"]
                        ev_ts = ev.get("timestamp_ms")
                        if isinstance(ev_ts, int) and ev_ts > 1_000_000_000_000:
                            battery_measured_utc = datetime.fromtimestamp(ev_ts / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        elif pkt.get("ts_utc"):
                            battery_measured_utc = str(pkt.get("ts_utc"))

        if 16 in facts:
            tamper_state = "TAMPERED"
        elif gr.get("tamper_state"):
            tamper_state = gr["tamper_state"]

        if open_close_state == "UNKNOWN" and gr.get("open_close_state"):
            open_close_state = gr["open_close_state"]
        gr_motion_ep = gr.get("last_motion_epoch")
        if isinstance(gr_motion_ep, (int, float)) and (last_motion_epoch is None or gr_motion_ep > last_motion_epoch):
            last_motion_epoch = float(gr_motion_ep)
            last_motion_utc = datetime.fromtimestamp(last_motion_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        motion_detected = bool(
            last_motion_epoch is not None
            and (now_epoch - last_motion_epoch) <= 60.0
        )
        if 32 in facts:
            battery_status = "CRITICAL"
        elif 31 in facts:
            battery_status = "LOW"
        elif gr.get("battery_status"):
            battery_status = gr["battery_status"]

        seen_candidates = [
            (ep, ts)
            for ts in (live.get("last_notify_utc"), live.get("last_keepalive_utc"), live.get("subscribed_at_utc"))
            for ep in (_parse_utc_epoch(ts),)
            if ep is not None
        ]
        if seen_candidates:
            last_epoch, last_seen_utc = max(seen_candidates, key=lambda item: item[0])
        else:
            last_epoch, last_seen_utc = None, None
        timeout_sec = int(live.get("timeout_sec") or 1200)
        fresh = last_epoch is not None and (now_epoch - last_epoch) <= max(timeout_sec + 180, 1500)
        counter_confirmed = bool(live.get("counter_sub_confirmed"))
        online = bool((counter_confirmed and fresh and 10 not in facts) or (gr.get("guard_online") and 10 not in facts))

        battery_health, battery_degraded, battery_health_reason = _classify_detect_battery_health(
            battery_status,
            battery_voltage_v,
            battery_resistance_ohm,
        )

        out.append(
            {
                **cfg_entry,
                "online": online,
                "paired": bool(nid in configured or live or nid in guard_facts),
                "open_close_state": open_close_state,
                "tamper_state": tamper_state,
                "motion_detected": motion_detected,
                "last_motion_utc": last_motion_utc,
                "battery_status": battery_status,
                "battery_health": battery_health,
                "battery_degraded": battery_degraded,
                "battery_health_reason": battery_health_reason,
                "battery_voltage_v": battery_voltage_v,
                "battery_temp_comp_v": battery_temp_comp_v,
                "battery_resistance_ohm": battery_resistance_ohm,
                "battery_resistance_raw": battery_resistance_raw,
                "battery_temperature_c": battery_temperature_c,
                "battery_measured_utc": battery_measured_utc,
                "button_state": button_state,
                "button_presses": button_presses,
                "serial_number": serial_number,
                "sw_version": sw_version,
                "hw_revision": hw_revision,
                "last_seen_utc": last_seen_utc,
                "counter_sub_confirmed": counter_confirmed,
                "settings_ack_code": live.get("settings_ack_code"),
            }
        )
    return out


def build_normalized_status(
    state_file: Path,
    settings_file: Path,
    *,
    history_store: GuardHistoryStore | None = None,
    remote_control_supported: bool = False,
    detects_state_file: Path | None = None,
) -> dict[str, Any]:
    raw_status = guard_alarm.read_status(state_file, include_raw=True, allow_stale=True)
    settings_data = load_settings_raw(settings_file)
    guard_options = normalize_guard_options(settings_data)
    users = _normalize_users_from_settings(settings_data)
    det_path = detects_state_file or (state_file.parent / "detects-wdm-state.json")
    detects = decode_detects_state(det_path, settings_data, raw_status)
    if history_store is not None:
        history_store.ingest_from_state(
            raw_status,
            users,
            detects=detects,
            guard_options=guard_options,
            detects_state_file=det_path,
        )

    sec = raw_status.get("security") or {}
    raw_traits = raw_status.get("raw_traits") or {}
    t0301 = (sec.get("0x235a0301") or {}).get("fields") or {}
    t0303 = (sec.get("0x235a0303") or {}).get("fields") or {}
    t0305 = (sec.get("0x235a0305") or {}).get("fields") or {}
    t0306 = sec.get("0x235a0306") or {}
    t0307 = (sec.get("0x235a0307") or {}).get("fields") or {}
    t0201_data = (raw_traits.get("0x235a0201") or {}).get("data") or {}
    t0801_data = (raw_traits.get("0x235a0801") or {}).get("data") or {}
    tamper_ev = sec.get("tamper_from_event") or {}
    power = raw_status.get("power") or {}
    sub = raw_status.get("subscription") or {}
    ident = raw_status.get("device_identity") or {}
    cell = raw_status.get("cellular_summary") or {}

    arm_mode_code = t0303.get("field_1")
    arm_state_code = t0303.get("field_3")
    alarm_state_code = t0301.get("field_1")
    installation_mode_code = t0305.get("field_1")
    installation_mode = INSTALLATION_MODE_WIRE_TO_NAME.get(installation_mode_code, "IDLE")
    panic_state_code = t0307.get("field_1")
    # 0x235a0801 is GoogleAssistantSetupTrait (field 1 = is_setup), NOT Guard ambient motion.
    google_assistant_setup = bool(t0801_data.get(1) if 1 in t0801_data else t0801_data.get("1", False))
    # 0x235a0201 is AmbientMotionTrait (event-driven motion; treat events within 30s as active motion).
    ambient_motion_detected = bool(t0201_data.get(1) if 1 in t0201_data else t0201_data.get("1", False))
    if not ambient_motion_detected:
        now_ms = int(time.time() * 1000)
        for ev in reversed(raw_status.get("events") or []):
            if str(ev.get("profile_id") or "").lower() == "0x235a0201":
                ev_ts = ev.get("timestamp_ms")
                if ev_ts is None:
                    ed = ev.get("data") or {}
                    start_s = ed.get(1) if 1 in ed else ed.get("1")
                    if isinstance(start_s, (int, float)) and start_s > 1_000_000_000:
                        ev_ts = int(start_s * 1000)
                if isinstance(ev_ts, (int, float)) and abs(now_ms - int(ev_ts)) <= 30000:
                    ambient_motion_detected = True
                break
    battery_mv = power.get("battery_mv")
    ac_present = power.get("ac_field_5") == 1
    battery_health = _classify_battery_health(battery_mv if isinstance(battery_mv, int) else None)

    alarm_state = ALARM_STATE_WIRE_TO_NAME.get(alarm_state_code, "NOT_ALARMING")
    panic_state = ALARM_STATE_WIRE_TO_NAME.get(panic_state_code, "NOT_ALARMING")
    combined_alarm_state = (
        panic_state
        if ALARM_URGENCY_ORDER.get(panic_state, 0) > ALARM_URGENCY_ORDER.get(alarm_state, 0)
        else alarm_state
    )

    blocking_entries = t0306.get("entries") if isinstance(t0306.get("entries"), list) else []
    blocking = [
        {
            "code": e.get("field_1"),
            "label": BLOCKING_ISSUE_LABELS.get(e.get("field_1"), f"Guard fault {e.get('field_1')}"),
            "timestamp_ms": e.get("timestamp_ms"),
        }
        for e in blocking_entries
        if isinstance(e, dict)
    ]

    active_disturbances = _parse_active_disturbances(t0301.get("field_2"))
    trigger_summary = active_disturbances[0]["label"] if active_disturbances else None
    if not trigger_summary and panic_state != "NOT_ALARMING":
        trigger_summary = "Panic alarm triggered at Nest Guard"

    online = bool(raw_status.get("controller_recognized") and sub.get("fresh") and sub.get("counter_sub_confirmed"))
    tamper_state = tamper_ev.get("tamper_state") or "CLEAR"

    health_alerts: list[dict[str, str]] = []
    if not online:
        health_alerts.append(
            {
                "id": "offline",
                "kind": "OFFLINE",
                "severity": "critical",
                "title": "Nest Guard offline",
                "body": "Waiting for Nest Guard to check in with the Wyse local tunnel.",
            }
        )
    if not ac_present:
        health_alerts.append(
            {
                "id": "power_out",
                "kind": "POWER_OUT",
                "severity": "warning",
                "title": "Mains power disconnected",
                "body": "Nest Guard is running on its backup battery.",
            }
        )
    if battery_health in ("LOW", "VERY_LOW"):
        health_alerts.append(
            {
                "id": "low_battery",
                "kind": "BATTERY_LOW",
                "severity": "critical" if battery_health == "VERY_LOW" else "warning",
                "title": "Guard backup battery low",
                "body": f"Battery voltage is {battery_mv} mV. Restore wall power soon.",
            }
        )
    if tamper_state == "TAMPERED":
        health_alerts.append(
            {
                "id": "tamper",
                "kind": "TAMPER",
                "severity": "critical",
                "title": "Tamper alert",
                "body": "Nest Guard cover or base tamper switch was triggered.",
            }
        )
    for b in blocking:
        health_alerts.append(
            {
                "id": f"issue_{b.get('code')}",
                "kind": "ISSUE",
                "severity": "warning",
                "title": str(b.get("label") or "Guard issue"),
                "body": "Check passcodes and Guard connection on your Wyse controller.",
            }
        )
    detect_battery_issue = False
    for det in detects:
        b_health = str(det.get("battery_health") or "OK").upper()
        if b_health in ("DEGRADED", "LOW", "CRITICAL"):
            detect_battery_issue = True
            det_name = str(det.get("fixture_label") or det.get("where_label") or "Nest Detect").strip()
            title_suffix = {
                "CRITICAL": "battery critically low",
                "LOW": "battery low",
                "DEGRADED": "battery aging",
            }.get(b_health, "battery issue")
            health_alerts.append(
                {
                    "id": f"detect_battery_{det.get('node_id', '')}",
                    "kind": "BATTERY_DEGRADED" if b_health == "DEGRADED" else "BATTERY_LOW",
                    "severity": "critical" if b_health == "CRITICAL" else "warning",
                    "title": f"{det_name} {title_suffix}",
                    "body": str(det.get("battery_health_reason") or "Replace CR123A battery soon."),
                }
            )

    if not online:
        health_badge = "OFFLINE"
    elif combined_alarm_state == "ALARMING":
        health_badge = "ALARM"
    elif combined_alarm_state == "PREALARMING":
        health_badge = "PREALARM"
    elif not ac_present:
        health_badge = "POWER_OUT"
    elif blocking or tamper_state == "TAMPERED" or battery_health in ("LOW", "VERY_LOW") or detect_battery_issue:
        health_badge = "ISSUE"
    else:
        health_badge = ""

    hw_rev = ident.get("hw_revision")
    prod_id = ident.get("product_id")
    if prod_id == 12:
        model_label = f"Nest Guard-1 (Rev {hw_rev})" if hw_rev is not None else "Nest Guard-1"
    else:
        model_label = f"0x{prod_id:04x}" if isinstance(prod_id, int) else "Nest Guard"

    return {
        "online": online,
        "arm_mode": ARM_MODE_WIRE_TO_NAME.get(arm_mode_code, "DISARMED"),
        "arm_mode_code": arm_mode_code,
        "arm_state": ARM_STATE_WIRE_TO_NAME.get(arm_state_code, "DISARMED"),
        "arm_state_code": arm_state_code,
        "alarm_state": alarm_state,
        "alarm_state_code": alarm_state_code,
        "panic_state": panic_state,
        "installation_mode": installation_mode,
        "combined_alarm_state": combined_alarm_state,
        "active_disturbances": active_disturbances,
        "exit_allowance_sec": t0303.get("field_5") if t0303.get("field_5") is not None else guard_options["exit_allowance_sec"],
        "expected_arm_time_ms": t0303.get("field_4"),
        "prealarm_duration_sec": t0301.get("field_4") if t0301.get("field_4") is not None else guard_options["prealarm_away_sec"],
        "prealarm_end_time_ms": t0301.get("field_3"),
        "trigger_summary": trigger_summary,
        "tamper_state": tamper_state,
        "ambient_motion_detected": ambient_motion_detected,
        "google_assistant_setup": google_assistant_setup,
        "blocking_issues": blocking,
        "health_alerts": health_alerts,
        "health_badge": health_badge,
        "remote_control_supported": remote_control_supported,
        "power": {
            "ac_present": ac_present,
            "battery_mv": battery_mv,
            "battery_pct": _estimate_battery_pct(battery_mv if isinstance(battery_mv, int) else None),
            "battery_health": battery_health,
            "charging": bool(power.get("battery_charging")),
        },
        "device": {
            "node_id": ident.get("node_id") or raw_status.get("node_id"),
            "product": ident.get("product") or "Nest Guard (1st Generation)",
            "model_label": model_label,
            "serial_number": ident.get("serial_number"),
            "sw_version": ident.get("sw_version"),
            "hw_revision": hw_rev,
            "mfg_date": ident.get("mfg_date"),
            "fabric_id": ident.get("fabric_id"),
            "guard_room": guard_options["guard_room"],
            "guard_label": guard_options["guard_label"],
            "where_id": guard_options["where_id"],
            "cellular": cell,
        },
        "subscription": sub,
        "settings": {
            "timezone_name": str(settings_data.get("timezone_name", "UTC")),
            "utc_offset_minutes": int(settings_data.get("utc_offset_minutes", 180)),
            "guard_room": guard_options["guard_room"],
            "guard_label": guard_options["guard_label"],
            "user_count": len(users),
        },
        "guard_options": guard_options,
        "detects": detects,
        "server_ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def dispatch_guard_command(
    command_file: Path,
    result_file: Path,
    *,
    profile_id: str,
    command_type: int,
    schema_version: int,
    args_tlv_hex: str,
    target_node_id: str | None = None,
    timeout_s: float = 9.0,
) -> dict[str, Any]:
    cmd_id = secrets.token_hex(8)
    payload: dict[str, Any] = {
        "id": cmd_id,
        "profile_id": profile_id,
        "command_type": int(command_type),
        "schema_version": int(schema_version),
        "args_tlv_hex": args_tlv_hex,
    }
    if target_node_id:
        payload["target_node_id"] = target_node_id
    _atomic_write_json(command_file, payload, 0o644)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if result_file.exists():
            try:
                res = json.loads(result_file.read_text(encoding="utf-8"))
                if isinstance(res, dict) and res.get("id") == cmd_id:
                    return res
            except Exception:
                pass
        time.sleep(0.15)
    return {"id": cmd_id, "ok": False, "detail": "gateway_command_timeout"}


def _build_detect_pair_command(
    script_path: Path,
    gateway_container: str | None = DEFAULT_GATEWAY_CONTAINER,
) -> list[str]:
    base_cmd = [sys.executable, str(script_path), "--mode", "pair", "--stdin", "--rendezvous-timeout", "60"]
    if gateway_container and shutil.which("docker") and shutil.which("nsenter"):
        insp = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Pid}}", gateway_container],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
        pid = (insp.stdout or "").strip()
        if insp.returncode != 0 or not pid.isdigit() or int(pid) <= 0:
            raise RuntimeError(f"Nest Guard gateway container '{gateway_container}' is not running")
        return ["nsenter", "-t", pid, "-n", *base_cmd]
    return base_cmd


class GuardApiContext:
    def __init__(
        self,
        *,
        state_file: Path = DEFAULT_STATE_FILE,
        detects_state_file: Path | None = None,
        settings_file: Path = DEFAULT_SETTINGS_FILE,
        accounts_db: Path = DEFAULT_ACCOUNTS_DB,
        detect_enroll_script: Path = DEFAULT_DETECT_ENROLL_SCRIPT,
        gateway_container: str | None = DEFAULT_GATEWAY_CONTAINER,
        token_file: Path = DEFAULT_TOKEN_FILE,
        ghome_config_file: Path | None = None,
        ghome_service_account_file: Path | None = None,
        homekit_config_file: Path | None = None,
        homekit_state_file: Path | None = None,
        history_db: Path = DEFAULT_HISTORY_DB,
        command_file: Path = DEFAULT_COMMAND_FILE,
        command_result_file: Path = DEFAULT_COMMAND_RESULT_FILE,
        remote_control_supported: bool = True,
        ghome_enabled: bool | None = None,
        homekit_enabled: bool | None = None,
    ):
        self.state_file = state_file
        self.detects_state_file = detects_state_file or (state_file.parent / "detects-wdm-state.json")
        self.settings_file = settings_file
        self.accounts_db = accounts_db
        self.detect_enroll_script = detect_enroll_script
        self.gateway_container = gateway_container
        self.log_buffer = nsr_setup.DiagnosticLogBuffer()
        self.setup = nsr_setup.SetupManager.for_accounts_db(accounts_db, log_buffer=self.log_buffer)
        self.token = ensure_api_token(token_file)
        self.ghome_config_file = ghome_config_file or (token_file.parent / "ghome-config.json")
        self.ghome_service_account_file = ghome_service_account_file or (
            self.ghome_config_file.parent / "ghome-service-account.json"
        )
        self.homekit_config_file = homekit_config_file or (token_file.parent / "homekit-config.json")
        self.homekit_state_file = homekit_state_file or (token_file.parent / "homekit-state.json")
        self.history = GuardHistoryStore(history_db)
        self.command_file = command_file
        self.command_result_file = command_result_file
        self.remote_control_supported = remote_control_supported
        self._sse_lock = threading.Lock()
        self._sse_queues: list[tuple[queue.Queue[tuple[str, dict[str, Any]]], str]] = []
        try:
            self._sse_keepalive_sec = max(15.0, min(float(os.environ.get("NSR_SSE_KEEPALIVE_SEC", "50")), 120.0))
        except ValueError:
            self._sse_keepalive_sec = 50.0
        self._stop_event = threading.Event()
        self._cmd_lock = threading.Lock()
        self._settings_lock = threading.RLock()
        self._status_lock = threading.Lock()
        self._status_cache_sig: Any = None
        self._status_cache_data: dict[str, Any] | None = None
        self._status_cache_mono: float = 0.0
        self._pin_rate_lock = threading.Lock()
        self._pin_fail_times: list[float] = []
        self._pin_lockout_until: float = 0.0
        self._pin_max_fails: int = 5
        self._pin_window_sec: float = 900.0
        self._pin_lockout_sec: float = 900.0
        self.ghome = wyse_ghome.GoogleHomeBridge(
            self,
            sys.modules[__name__],
            self.ghome_config_file,
            self.ghome_service_account_file,
            enabled=ghome_enabled,
        )
        self.homekit = wyse_homekit.HomeKitBridge(
            self,
            sys.modules[__name__],
            self.homekit_config_file,
            self.homekit_state_file,
            enabled=homekit_enabled,
        )
        self.record_diag("info", "api", "Guard API server initialized")
        hk_err = getattr(self.homekit, "_last_error", None)
        if hk_err:
            self.record_diag("warn", "homekit", f"HomeKit bridge: {hk_err}")
        self._poller = threading.Thread(target=self._watch_state_loop, daemon=True)
        self._poller.start()

    def _diagnostic_secrets(self) -> tuple[str, ...]:
        items: list[str] = []
        tok = str(getattr(self, "token", "") or "").strip()
        if tok:
            items.append(tok)
        try:
            raw = load_settings_raw(self.settings_file)
            for key in ("fabric_secret_hex", "api_token"):
                val = str(raw.get(key) or "").strip()
                if val:
                    items.append(val)
        except Exception:
            pass
        return tuple(items)

    def record_diag(self, level: str, source: str, message: str, *, code: str = "") -> None:
        self.log_buffer.record(level, source, message, code=code, extra_secrets=self._diagnostic_secrets())

    def notify_homegraph_sync(self) -> bool:
        return self.ghome.notify_sync()

    def _acquire_pin_attempt(self) -> tuple[bool, int, float]:
        """Atomically check lockout and reserve a PIN attempt slot before verifying."""
        now = time.monotonic()
        cutoff = now - self._pin_window_sec
        with self._pin_rate_lock:
            if self._pin_lockout_until > now:
                return True, max(1, int(self._pin_lockout_until - now)), now
            self._pin_fail_times = [t for t in self._pin_fail_times if t >= cutoff]
            if len(self._pin_fail_times) >= self._pin_max_fails:
                self._pin_lockout_until = now + self._pin_lockout_sec
                return True, max(1, int(self._pin_lockout_until - now)), now
            self._pin_fail_times.append(now)
            return False, 0, now

    def _finalize_pin_failure(self) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._pin_window_sec
        with self._pin_rate_lock:
            self._pin_fail_times = [t for t in self._pin_fail_times if t >= cutoff]
            if len(self._pin_fail_times) >= self._pin_max_fails:
                self._pin_lockout_until = now + self._pin_lockout_sec
                return True, max(1, int(self._pin_lockout_until - now))
            return False, 0

    def _release_pin_attempt_on_success(self, attempt_ts: float) -> None:
        with self._pin_rate_lock:
            try:
                self._pin_fail_times.remove(attempt_ts)
            except ValueError:
                pass
            self._pin_fail_times.clear()
            self._pin_lockout_until = 0.0

    def verify_master_pin(self, supplied_pin: str, users: list[dict[str, Any]]) -> tuple[bool, HTTPStatus, dict[str, Any]]:
        """Verify the current Master Passcode before allowing user/PIN mutations.

        When no users exist yet (initial bootstrap), returns authorized=True.
        Uses atomic pre-verification rate limiting so a stolen Bearer token cannot
        mutate PINs or brute-force the Master Passcode.
        """
        if not users:
            return True, HTTPStatus.OK, {}
        pin = str(supplied_pin or "").strip()
        if not pin:
            return (
                False,
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "outcome": "MASTER_PIN_REQUIRED",
                    "error": "Current Master Passcode is required to modify passcodes",
                },
            )
        locked, retry_after, attempt_ts = self._acquire_pin_attempt()
        if locked:
            return (
                False,
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "ok": False,
                    "outcome": "PIN_LOCKED_OUT",
                    "retry_after": retry_after,
                    "error": f"Too many incorrect passcode attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                },
            )
        # Master Passcode belongs to owner (dict_key == 1 or role == owner), falling back to first active user.
        masters = [
            u
            for u in users
            if u.get("user_enabled", True)
            and (int(u.get("dict_key", 0)) == 1 or str(u.get("role", "")).strip().lower() == "owner")
        ]
        if not masters:
            masters = [u for u in users if u.get("user_enabled", True)] or users[:1]
        matched = any(hmac.compare_digest(pin, str(u.get("pin", ""))) for u in masters)
        if matched:
            self._release_pin_attempt_on_success(attempt_ts)
            return True, HTTPStatus.OK, {}
        now_locked, retry_after = self._finalize_pin_failure()
        if now_locked:
            return (
                False,
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "ok": False,
                    "outcome": "PIN_LOCKED_OUT",
                    "retry_after": retry_after,
                    "error": f"Too many incorrect passcode attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                },
            )
        return (
            False,
            HTTPStatus.FORBIDDEN,
            {
                "ok": False,
                "outcome": "INVALID_MASTER_PIN",
                "error": "Incorrect Master Passcode",
            },
        )

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self.homekit.stop()
        except Exception:
            pass

    def _current_state_sig(self) -> tuple[Any, Any, Any] | None:
        if not self.state_file.exists():
            return None
        st = self.state_file.stat()
        det_sig = (
            (self.detects_state_file.stat().st_mtime_ns, self.detects_state_file.stat().st_size)
            if self.detects_state_file.exists()
            else None
        )
        cfg_sig = (
            (self.settings_file.stat().st_mtime_ns, self.settings_file.stat().st_size)
            if self.settings_file.exists()
            else None
        )
        return (st.st_mtime_ns, st.st_size, det_sig, cfg_sig)

    def get_normalized_status(self, *, ingest_history: bool = False) -> dict[str, Any]:
        sig = self._current_state_sig()
        now_mono = time.monotonic()
        with self._status_lock:
            if (
                not ingest_history
                and sig is not None
                and self._status_cache_data is not None
                and self._status_cache_sig == sig
                and (now_mono - self._status_cache_mono) < 10.0
            ):
                cached = dict(self._status_cache_data)
                elapsed = max(0.0, now_mono - self._status_cache_mono)
                sub = cached.get("subscription")
                if isinstance(sub, dict):
                    sub_copy = dict(sub)
                    base_age = sub_copy.get("age_seconds")
                    if isinstance(base_age, (int, float)):
                        sub_copy["age_seconds"] = round(float(base_age) + elapsed, 1)
                    cached["subscription"] = sub_copy
                cached["server_ts_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                return cached
        fresh = build_normalized_status(
            self.state_file,
            self.settings_file,
            history_store=self.history if ingest_history else None,
            remote_control_supported=self.remote_control_supported,
            detects_state_file=self.detects_state_file,
        )
        with self._status_lock:
            self._status_cache_sig = sig
            self._status_cache_data = fresh
            self._status_cache_mono = time.monotonic()
        return dict(fresh)

    def register_sse(self, mode: str = "full") -> queue.Queue[tuple[str, dict[str, Any]]]:
        clean_mode = "monitor" if str(mode).strip().lower() == "monitor" else "full"
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=64)
        with self._sse_lock:
            self._sse_queues.append((q, clean_mode))
        return q

    def unregister_sse(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._sse_lock:
            self._sse_queues = [(qq, m) for (qq, m) in self._sse_queues if qq is not q]

    def broadcast(self, event_name: str, data: dict[str, Any], *, target_mode: str | None = None) -> None:
        with self._sse_lock:
            entries = list(self._sse_queues)
        for q, mode in entries:
            if target_mode is not None and mode != target_mode:
                continue
            try:
                q.put_nowait((event_name, data))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((event_name, data))
                except queue.Empty:
                    pass

    @staticmethod
    def _monitor_state_sig(normalized: dict[str, Any]) -> tuple[Any, ...]:
        """Fields that warrant waking a standby mobile monitor client."""
        power = normalized.get("power") or {}
        return (
            normalized.get("online"),
            normalized.get("arm_mode"),
            normalized.get("arm_state"),
            normalized.get("alarm_state"),
            normalized.get("panic_state"),
            normalized.get("combined_alarm_state"),
            normalized.get("tamper_state"),
            normalized.get("trigger_summary"),
            bool(power.get("ac_present", True)),
            power.get("battery_health"),
        )

    @staticmethod
    def _ui_state_sig(normalized: dict[str, Any]) -> tuple[Any, ...]:
        """Fields visible in foreground UI (ignores routine keepalive/age_seconds jitter)."""
        power = normalized.get("power") or {}
        detects = normalized.get("detects") or []
        det_sig = tuple(
            (
                d.get("node_id"),
                d.get("online"),
                d.get("open_close_state"),
                d.get("motion_detected"),
                d.get("tamper_state"),
                d.get("battery_health"),
                d.get("battery_voltage_v"),
                d.get("fixture_label"),
                d.get("placement"),
                d.get("pathlight_mode"),
                d.get("chime_mode"),
                d.get("quiet_open_enabled"),
                d.get("motion_enabled"),
                d.get("home_enabled"),
                d.get("away_enabled"),
            )
            for d in detects
            if isinstance(d, dict)
        )
        return (
            GuardApiContext._monitor_state_sig(normalized),
            power.get("battery_pct"),
            power.get("charging"),
            normalized.get("ambient_motion_detected"),
            normalized.get("installation_mode"),
            normalized.get("health_badge"),
            len(normalized.get("health_alerts") or []),
            len(normalized.get("blocking_issues") or []),
            (normalized.get("settings") or {}).get("version"),
            det_sig,
        )

    def _sync_scheduled_users_if_needed(self) -> None:
        with self._settings_lock:
            if not self.settings_file.exists():
                return
            raw = load_settings_raw(self.settings_file)
            raw_users = raw.get("users")
            if not isinstance(raw_users, list) or not raw_users:
                return
            live_tz_off = resolve_utc_offset_minutes(raw)
            tz_changed = "utc_offset_minutes" in raw and int(raw.get("utc_offset_minutes", 0)) != live_tz_off
            normalized = _normalize_users_from_settings(raw)
            changed = tz_changed
            for old_u, new_u in zip(raw_users, normalized):
                if isinstance(old_u, dict) and bool(old_u.get("enabled", True)) != bool(new_u["enabled"]):
                    changed = True
                    break
            if changed:
                save_settings_with_users(self.settings_file, normalized, utc_offset_minutes=live_tz_off)

    def _watch_state_loop(self) -> None:
        last_sig: tuple[int, int] | None = None
        last_ui_sig: tuple[Any, ...] | None = None
        last_monitor_sig: tuple[Any, ...] | None = None
        last_alarm: str | None = None
        last_arm: str | None = None
        last_ac: bool | None = None
        last_online: bool | None = None
        last_sched_check = 0.0
        while not self._stop_event.wait(0.5):
            now_mono = time.monotonic()
            if now_mono - last_sched_check >= 30.0:
                last_sched_check = now_mono
                try:
                    self._sync_scheduled_users_if_needed()
                except Exception:
                    pass
            try:
                sig = self._current_state_sig()
                if sig is None or sig == last_sig:
                    continue
                last_sig = sig
                normalized = self.get_normalized_status(ingest_history=True)
                ui_sig = self._ui_state_sig(normalized)
                mon_sig = self._monitor_state_sig(normalized)
                if ui_sig != last_ui_sig:
                    last_ui_sig = ui_sig
                    self.broadcast("state", normalized, target_mode="full")
                if mon_sig != last_monitor_sig:
                    last_monitor_sig = mon_sig
                    self.broadcast("state", normalized, target_mode="monitor")
                self.ghome.report_state_async(normalized)
                self.ghome.sync_if_topology_changed(normalized)
                self.homekit.update_state(normalized)
                cur_alarm = normalized["combined_alarm_state"]
                cur_arm = f"{normalized['arm_mode']}:{normalized['arm_state']}"
                cur_ac = bool((normalized.get("power") or {}).get("ac_present", True))
                cur_online = bool(normalized.get("online"))
                dev_info = normalized.get("device") or {}
                guard_nid = _normalize_detect_node_id(dev_info.get("node_id")) or ""
                guard_name = str(dev_info.get("guard_label") or "Nest Guard")

                if last_alarm is not None and cur_alarm != last_alarm and cur_alarm in ("PREALARMING", "ALARMING"):
                    if normalized.get("panic_state") == cur_alarm and cur_alarm == "ALARMING":
                        self.history.record_synthetic_event(
                            profile_id="0x235a0305",
                            event_type=1,
                            kind="PANIC",
                            title="Panic alarm triggered",
                            subtitle="Emergency alarm sounded at Nest Guard",
                            severity="critical",
                            device_id=guard_nid,
                            device_name=guard_name,
                        )
                    self.broadcast(
                        "alarm",
                        {
                            "level": cur_alarm,
                            "source": normalized.get("trigger_summary") or "Intrusion detected",
                            "prealarm_duration_sec": normalized.get("prealarm_duration_sec", 30),
                            "arm_mode": normalized["arm_mode"],
                        },
                    )
                if last_arm is not None and cur_arm != last_arm:
                    self.broadcast("arm_change", normalized)
                if last_ac is not None and cur_ac != last_ac:
                    self.record_diag(
                        "info" if cur_ac else "warn",
                        "guard",
                        "Nest Guard mains power restored" if cur_ac else "Nest Guard switched to backup battery",
                    )
                    self.history.record_synthetic_event(
                        profile_id="0x00000019",
                        event_type=1 if cur_ac else 2,
                        kind="POWER_RESTORED" if cur_ac else "POWER_OUT",
                        title="Mains power restored" if cur_ac else "Mains power disconnected",
                        subtitle="Nest Guard on AC power" if cur_ac else "Switched to backup battery",
                        severity="info" if cur_ac else "warning",
                        device_id=guard_nid,
                        device_name=guard_name,
                    )
                if last_online is not None and cur_online != last_online:
                    self.record_diag(
                        "info" if cur_online else "warn",
                        "guard",
                        "Nest Guard online (local tunnel healthy)" if cur_online else "Nest Guard went offline",
                    )
                    self.history.record_synthetic_event(
                        profile_id="0x00000017",
                        event_type=1 if cur_online else 2,
                        kind="ONLINE" if cur_online else "OFFLINE",
                        title="Nest Guard back online" if cur_online else "Nest Guard offline",
                        subtitle="Local tunnel healthy" if cur_online else "Connection lost",
                        severity="info" if cur_online else "critical",
                        device_id=guard_nid,
                        device_name=guard_name,
                    )
                last_alarm = cur_alarm
                last_arm = cur_arm
                last_ac = cur_ac
                last_online = cur_online
            except Exception:
                continue


def make_handler(ctx: GuardApiContext) -> type[BaseHTTPRequestHandler]:
    class GuardApiHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30.0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Never log headers, URLs with query params, or request bodies containing PINs/tokens
            clean_path = self.path.split("?")[0]
            code = str(args[1]) if len(args) >= 2 else ""
            if self.command == "GET" and clean_path in ("/api/v1/events", "/api/v1/health") and code == "200":
                return
            sys.stderr.write(f"[wyse-guard-api] {self.address_string()} {self.command} {clean_path} {code}\n")
            if code.isdigit():
                code_int = int(code)
                if code_int >= 500:
                    ctx.record_diag("error", "api", f"{self.command} {clean_path} -> {code}", code=f"HTTP_{code}")
                elif code_int >= 400:
                    ctx.record_diag("warn", "api", f"{self.command} {clean_path} -> {code}", code=f"HTTP_{code}")

        def _send_json(self, code: int, payload: Any) -> None:
            body = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > 65536:
                raise ValueError("Invalid request body length")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def _require_auth(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer "):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing Bearer token"})
                return False
            supplied = auth[7:].strip()
            if not hmac.compare_digest(supplied, ctx.token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid API token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path.startswith("/ghome/"):
                ctx.ghome.handle_get(self, parsed)
                return

            if path in ("/", "/setup"):
                payload = wyse_setup_ui.SETUP_PORTAL_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if path == "/api/v1/health":
                guard_ok = False
                product = "Nest Guard (1st Generation)"
                try:
                    st = ctx.get_normalized_status()
                    guard_ok = bool(st.get("online"))
                    product = str((st.get("device") or {}).get("product") or product)
                except Exception:
                    pass
                self._send_json(HTTPStatus.OK, {"ok": True, "guard_connected": guard_ok, "product": product})
                return

            if not self._require_auth():
                return

            if path.startswith("/api/v1/setup/"):
                nsr_setup.handle_get(self, ctx, path)
                return

            if path == "/api/v1/status":
                try:
                    st = ctx.get_normalized_status()
                    self._send_json(HTTPStatus.OK, st)
                except Exception as exc:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
                return

            if path == "/api/v1/homekit/status":
                self._send_json(HTTPStatus.OK, ctx.homekit.status_payload())
                return

            if path == "/api/v1/detects":
                raw_cfg = load_settings_raw(ctx.settings_file)
                guard_raw = None
                try:
                    if ctx.state_file.exists():
                        guard_raw = guard_alarm.read_status(ctx.state_file, include_raw=True, allow_stale=True)
                except Exception:
                    pass
                detects = decode_detects_state(ctx.detects_state_file, raw_cfg, guard_raw)
                self._send_json(HTTPStatus.OK, {"detects": detects})
                return

            if path == "/api/v1/history":
                qs = parse_qs(parsed.query)
                try:
                    limit = int((qs.get("limit") or ["150"])[0])
                    days = int((qs.get("days") or ["0"])[0])
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "limit and days must be valid integers"})
                    return
                limit = max(1, min(limit, 1000))
                days = max(0, min(days, 365))
                device_id = (qs.get("device_id") or [None])[0]
                category = (qs.get("category") or [None])[0]
                try:
                    if ctx.state_file.exists():
                        build_normalized_status(
                            ctx.state_file,
                            ctx.settings_file,
                            history_store=ctx.history,
                            remote_control_supported=ctx.remote_control_supported,
                            detects_state_file=ctx.detects_state_file,
                        )
                except Exception:
                    pass
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "events": ctx.history.list_events(
                            limit=limit,
                            days=days,
                            device_id=device_id,
                            category=category,
                        )
                    },
                )
                return

            if path == "/api/v1/users":
                raw = load_settings_raw(ctx.settings_file)
                tz_off = resolve_utc_offset_minutes(raw)
                users = _normalize_users_from_settings(raw)
                self._send_json(HTTPStatus.OK, {"users": [public_user_view(u, tz_off) for u in users]})
                return

            if path == "/api/v1/nfc-tags":
                raw = load_settings_raw(ctx.settings_file)
                users = _normalize_users_from_settings(raw)
                tokens = _reconcile_nfc_tokens(_normalize_nfc_tokens(raw.get("nfc_tokens")), users)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "tags": [public_tag_view(t, users) for t in tokens],
                        "version": int(raw.get("version", 1)),
                    },
                )
                return

            if path == "/api/v1/nfc-tags/usb-readers":
                self._send_json(HTTPStatus.OK, nest_tag_pcsc.list_pcsc_readers())
                return

            if path == "/api/v1/settings":
                raw = load_settings_raw(ctx.settings_file)
                opts = normalize_guard_options(raw)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "timezone_name": str(raw.get("timezone_name", "UTC")),
                        "utc_offset_minutes": resolve_utc_offset_minutes(raw),
                        "guard_room": opts["guard_room"],
                        "guard_label": opts["guard_label"],
                        "version": int(raw.get("version", 1)),
                        "remote_control_supported": ctx.remote_control_supported,
                        "guard_options": opts,
                    },
                )
                return

            if path == "/api/v1/guard-options":
                raw = load_settings_raw(ctx.settings_file)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "guard_options": normalize_guard_options(raw),
                        "predefined_wheres": [{"id": wid, "name": wname} for wid, wname in sorted(PREDEFINED_WHERES.items())],
                        "version": int(raw.get("version", 1)),
                    },
                )
                return

            if path == "/api/v1/events":
                try:
                    self.connection.settimeout(None)
                except OSError:
                    pass
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                self.close_connection = True

                def _write_chunk(data: bytes) -> None:
                    self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                    self.wfile.flush()

                def _peer_closed() -> bool:
                    try:
                        r, _, _ = select.select([self.connection], [], [], 0.0)
                        if r:
                            return self.connection.recv(1, socket.MSG_PEEK) == b""
                    except OSError:
                        return True
                    return False

                sse_mode = (parse_qs(parsed.query).get("mode") or ["full"])[0].strip().lower()
                q = ctx.register_sse(mode=sse_mode)
                try:
                    try:
                        initial = ctx.get_normalized_status()
                        frame = f"event: state\ndata: {json.dumps(initial)}\n\n".encode("utf-8")
                        _write_chunk(frame)
                    except OSError:
                        return
                    except Exception:
                        pass
                    last_keepalive = time.monotonic()
                    while not ctx._stop_event.is_set():
                        try:
                            ev_name, payload = q.get(timeout=0.5)
                            frame = f"event: {ev_name}\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
                            _write_chunk(frame)
                            last_keepalive = time.monotonic()
                        except queue.Empty:
                            if _peer_closed():
                                break
                            now_m = time.monotonic()
                            if now_m - last_keepalive >= ctx._sse_keepalive_sec:
                                _write_chunk(b": keepalive\n\n")
                                last_keepalive = now_m
                    if ctx._stop_event.is_set():
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                except OSError:
                    pass
                finally:
                    ctx.unregister_sse(q)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/ghome/"):
                ctx.ghome.handle_post(self, parsed)
                return
            if not self._require_auth():
                return

            if path.startswith("/api/v1/setup/"):
                nsr_setup.handle_post(self, ctx, path)
                return

            if path == "/api/v1/homekit/reset-pairing":
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                    if 0 < length <= 65536:
                        self.rfile.read(length)
                    elif length > 65536 or length < 0:
                        self.close_connection = True
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request body length"})
                        return
                except ValueError:
                    self.close_connection = True
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                    return
                res = ctx.homekit.reset_pairing()
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/v1/ghome/link-code":
                if not ctx.ghome.enabled:
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {"error": "Google Home bridge is disabled. Set NSR_GHOME_ENABLED=1 to enable."},
                    )
                    return
                try:
                    body_lc = self._read_json_body()
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                try:
                    ttl_sec = int(body_lc.get("ttl_sec") or 300)
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "ttl_sec must be an integer"})
                    return
                res = ctx.ghome.issue_link_code(ttl_sec=ttl_sec)
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/v1/ghome/sync":
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                    if 0 < length <= 65536:
                        self.rfile.read(length)
                    elif length > 65536 or length < 0:
                        self.close_connection = True
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request body length"})
                        return
                except ValueError:
                    self.close_connection = True
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                    return
                res = ctx.ghome.trigger_sync_and_report_now()
                if res.get("ok"):
                    code = HTTPStatus.OK
                elif not res.get("configured"):
                    code = HTTPStatus.SERVICE_UNAVAILABLE
                elif not res.get("linked"):
                    code = HTTPStatus.CONFLICT
                else:
                    code = HTTPStatus.BAD_GATEWAY
                self._send_json(code, res)
                return

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/v1/pairing-qr":
                raw_uri = str(body.get("raw_uri") or "").strip()
                if raw_uri:
                    uri = raw_uri
                else:
                    req_url = str(body.get("url") or "").strip().rstrip("/")
                    if not req_url:
                        host_hdr = (self.headers.get("Host") or "").strip()
                        req_url = f"http://{host_hdr}" if host_hdr else f"http://{nsr_pair_qr.detect_lan_ip()}:8420"
                    home_name = str(body.get("home_name") or "Home").strip() or "Home"
                    uri = nsr_pair_qr.build_pairing_uri(req_url, ctx.token, home_name)
                try:
                    svg = nsr_pair_qr.render_svg_qr(uri)
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "uri": uri, "svg": svg})
                return

            if path == "/api/v1/users":
                try:
                    pin = guard_alarm.validate_pin(str(body.get("pin", "")))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                name = str(body.get("name") or "").strip()[:32]
                if not name:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "User name is required"})
                    return
                role = str(body.get("role") or "Family").strip()[:16]
                auth_pin = str(body.get("auth_pin") or self.headers.get("X-Auth-Pin") or "").strip()
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    tz_off = resolve_utc_offset_minutes(raw)
                    users = _normalize_users_from_settings(raw)
                    ok_pin, pin_code, pin_err = ctx.verify_master_pin(auth_pin, users)
                    if not ok_pin:
                        self._send_json(pin_code, pin_err)
                        return
                    if any(hmac.compare_digest(pin, str(u.get("pin") or "")) for u in users):
                        self._send_json(HTTPStatus.CONFLICT, {"error": "Passcode is already in use by another user"})
                        return
                    used_keys = {u["dict_key"] for u in users}
                    next_key = 1
                    while next_key in used_keys:
                        next_key += 1
                    allow_sched = next_key != 1 and role.lower() != "owner"
                    sch = normalize_schedule(body.get("schedule"), allow_scheduled=allow_sched)
                    user_enabled = bool(body.get("enabled", True))
                    sched_active = is_schedule_active(sch, tz_off)
                    new_user = {
                        "id": f"user_{next_key}",
                        "dict_key": next_key,
                        "user_id": f"18b430000000{next_key:04x}",
                        "name": name,
                        "role": role,
                        "pin": pin,
                        "user_enabled": user_enabled,
                        "enabled": bool(user_enabled and sched_active),
                        "schedule": sch,
                        "schedule_active": sched_active,
                        "schedule_label": format_schedule_label(sch),
                    }
                    users.append(new_user)
                    save_settings_with_users(ctx.settings_file, users)
                self._send_json(HTTPStatus.CREATED, {"user": public_user_view(new_user, tz_off)})
                return

            if path in ("/api/v1/nfc-tags", "/api/v1/nfc-tags/enroll-usb"):
                tag_payload = dict(body)
                reader_used: str | None = None
                if path == "/api/v1/nfc-tags/enroll-usb":
                    reader_idx_raw = body.get("reader_index")
                    reader_idx: int | None = None
                    if reader_idx_raw is not None and str(reader_idx_raw).strip() != "":
                        try:
                            reader_idx = int(reader_idx_raw)
                        except (TypeError, ValueError):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid USB reader index"})
                            return
                    try:
                        scanned = nest_tag_pcsc.read_nest_tag(reader_index=reader_idx)
                    except nest_tag_pcsc.NestTagReadError as exc:
                        self._send_json(HTTPStatus(exc.status_code), {"error": exc.message})
                        return
                    reader_used = str(scanned.get("reader") or "")
                    for k in ("token_id", "serial", "public_key_hex", "challenge_hex", "signature_hex"):
                        tag_payload[k] = scanned[k]

                token_id = str(tag_payload.get("token_id") or "").strip().lower()
                if not _TOKEN_ID_RE.match(token_id) or int(token_id, 16) == 0:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Nest Tag ID"})
                    return
                key_hex = str(tag_payload.get("public_key_hex") or "").strip().lower()
                try:
                    pub_bytes = bytes.fromhex(key_hex)
                except ValueError:
                    pub_bytes = b""
                if not nfc_public_key_valid(pub_bytes):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Nest Tag public key"})
                    return

                chal_hex = str(tag_payload.get("challenge_hex") or "").strip()
                sig_hex = str(tag_payload.get("signature_hex") or "").strip()
                if chal_hex or sig_hex:
                    try:
                        chal_bytes = bytes.fromhex(chal_hex)
                        sig_bytes = bytes.fromhex(sig_hex)
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Nest Tag verification proof"})
                        return
                    if not nfc_verify_tag_proof(pub_bytes, token_id, chal_bytes, sig_bytes):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Nest Tag signature verification failed"})
                        return

                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw)
                    person = _find_person(users, tag_payload.get("user_id"))
                    if person is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Assigned person not found"})
                        return

                    tokens = _normalize_nfc_tokens(raw.get("nfc_tokens"))
                    serial = re.sub(r"[^A-Za-z0-9_-]", "", str(tag_payload.get("serial") or ""))[:32]
                    default_label = f"{person['name']}'s Tag" if person.get("name") else "Nest Tag"
                    existing_tag = next((t for t in tokens if t["token_id"] == token_id), None)
                    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    if existing_tag is not None:
                        existing_tag["public_key_hex"] = key_hex
                        if serial:
                            existing_tag["serial"] = serial
                        if "label" in tag_payload:
                            existing_tag["label"] = _clean_tag_label(tag_payload.get("label"), default=existing_tag["label"])
                        existing_tag["user_id"] = str(person["user_id"]).lower()
                        if "enabled" in tag_payload:
                            existing_tag["tag_on"] = bool(tag_payload.get("enabled"))
                        else:
                            existing_tag["tag_on"] = True
                        updated = True
                    else:
                        if len(tokens) >= MAX_NFC_TAGS:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"error": f"Maximum of {MAX_NFC_TAGS} Nest Tags reached"},
                            )
                            return
                        used_keys = {int(t["dict_key"]) for t in tokens}
                        next_dk = 1
                        while next_dk in used_keys:
                            next_dk += 1
                        tokens.append(
                            {
                                "dict_key": next_dk,
                                "token_id": token_id,
                                "user_id": str(person["user_id"]).lower(),
                                "public_key_hex": key_hex,
                                "serial": serial,
                                "label": _clean_tag_label(tag_payload.get("label"), default=default_label),
                                "tag_on": bool(tag_payload.get("enabled", True)),
                                "enabled": bool(tag_payload.get("enabled", True)),
                                "added_utc": now_utc,
                            }
                        )
                        updated = False

                    saved = save_settings_with_users(ctx.settings_file, users, nfc_tokens=tokens)
                saved_tokens = saved.get("nfc_tokens") or []
                saved_entry = next((t for t in saved_tokens if t["token_id"] == token_id), None)
                resp_payload: dict[str, Any] = {
                    "ok": True,
                    "tag": public_tag_view(saved_entry, users) if saved_entry else None,
                    "tags": [public_tag_view(t, users) for t in saved_tokens],
                    "updated": updated,
                    "version": saved["version"],
                }
                if reader_used:
                    resp_payload["reader"] = reader_used
                self._send_json(HTTPStatus.OK if updated else HTTPStatus.CREATED, resp_payload)
                return

            if path == "/api/v1/command/arm":
                mode = str(body.get("mode") or "").upper()
                if mode not in ("HOME_AND_GUARDING", "AWAY_AND_GUARDING"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "mode must be HOME_AND_GUARDING or AWAY_AND_GUARDING"})
                    return
                raw = load_settings_raw(ctx.settings_file)
                tz_off = resolve_utc_offset_minutes(raw)
                users = _normalize_users_from_settings(raw)
                supplied_pin = str(body.get("pin") or "").strip()
                if supplied_pin:
                    pin_match = next((u for u in users if hmac.compare_digest(supplied_pin, u["pin"])), None)
                    if pin_match is None:
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "INVALID_PIN", "error": "Incorrect passcode"})
                        return
                    if not pin_match.get("user_enabled", True):
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "PASSCODE_DISABLED", "error": "Passcode is paused"})
                        return
                    if not is_schedule_active(pin_match.get("schedule"), tz_off):
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "OUTSIDE_SCHEDULE", "error": "Passcode is outside scheduled hours"})
                        return
                    actor = pin_match
                else:
                    actor = next((u for u in users if u.get("enabled", True)), users[0] if users else None)

                cur_status = None
                try:
                    if ctx.state_file.exists():
                        cur_status = build_normalized_status(
                            ctx.state_file,
                            ctx.settings_file,
                            remote_control_supported=ctx.remote_control_supported,
                        )
                        if cur_status.get("arm_mode") == mode and cur_status.get("arm_state") in ("ARMING", "ARMED"):
                            self._send_json(
                                HTTPStatus.OK,
                                {
                                    "id": "",
                                    "ok": True,
                                    "outcome": "ALREADY_APPLIED",
                                    "detail": "Already in requested guarding mode",
                                    "actor": actor["name"] if actor else None,
                                },
                            )
                            return
                except Exception:
                    pass

                mode_val = ARM_MODE_NAME_TO_WIRE[mode]
                actor_uid = actor["user_id"] if actor else "18b4300000000001"
                args_hex = _build_arm_command_args_hex(mode_val, actor_uid)
                with ctx._cmd_lock:
                    res = dispatch_guard_command(
                        ctx.command_file,
                        ctx.command_result_file,
                        profile_id="0x235a0303",
                        command_type=1,
                        schema_version=5,
                        args_tlv_hex=args_hex,
                    )
                if actor:
                    res["actor"] = actor["name"]
                if res.get("ok"):
                    res["outcome"] = "SUCCESS"
                elif cur_status and cur_status.get("blocking_issues"):
                    res["outcome"] = "BLOCKED_BY_ISSUES"
                    res["blocking_issues"] = cur_status["blocking_issues"]
                else:
                    res["outcome"] = "FAILED"
                code = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY
                self._send_json(code, res)
                return

            if path == "/api/v1/command/disarm":
                pin = str(body.get("pin") or "").strip()
                if not pin:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "PIN is required to disarm"})
                    return
                locked, retry_after, attempt_ts = ctx._acquire_pin_attempt()
                if locked:
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {
                            "ok": False,
                            "outcome": "PIN_LOCKED_OUT",
                            "retry_after": retry_after,
                            "error": f"Too many incorrect passcode attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                        },
                    )
                    return
                raw = load_settings_raw(ctx.settings_file)
                tz_off = resolve_utc_offset_minutes(raw)
                users = _normalize_users_from_settings(raw)
                pin_match = next((u for u in users if hmac.compare_digest(pin, u["pin"])), None)
                if pin_match is None:
                    now_locked, retry_after = ctx._finalize_pin_failure()
                    if now_locked:
                        self._send_json(
                            HTTPStatus.TOO_MANY_REQUESTS,
                            {
                                "ok": False,
                                "outcome": "PIN_LOCKED_OUT",
                                "retry_after": retry_after,
                                "error": f"Too many incorrect passcode attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                            },
                        )
                        return
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "INVALID_PIN", "error": "Incorrect passcode"})
                    return
                ctx._release_pin_attempt_on_success(attempt_ts)
                if not pin_match.get("user_enabled", True):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "PASSCODE_DISABLED", "error": "Passcode is paused"})
                    return
                if not is_schedule_active(pin_match.get("schedule"), tz_off):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "OUTSIDE_SCHEDULE", "error": "Passcode is outside scheduled hours"})
                    return
                try:
                    if ctx.state_file.exists():
                        st = build_normalized_status(
                            ctx.state_file,
                            ctx.settings_file,
                            remote_control_supported=ctx.remote_control_supported,
                        )
                        if st.get("arm_mode") == "DISARMED" and st.get("combined_alarm_state") == "NOT_ALARMING":
                            self._send_json(
                                HTTPStatus.OK,
                                {
                                    "id": "",
                                    "ok": True,
                                    "outcome": "ALREADY_APPLIED",
                                    "detail": "Security is already Off",
                                    "actor": pin_match["name"],
                                },
                            )
                            return
                except Exception:
                    pass
                args_hex = _build_arm_command_args_hex(1, pin_match["user_id"])
                with ctx._cmd_lock:
                    res = dispatch_guard_command(
                        ctx.command_file,
                        ctx.command_result_file,
                        profile_id="0x235a0303",
                        command_type=1,
                        schema_version=5,
                        args_tlv_hex=args_hex,
                    )
                res["actor"] = pin_match["name"]
                res["outcome"] = "SUCCESS" if res.get("ok") else "FAILED"
                code = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY
                self._send_json(code, res)
                return

            if path == "/api/v1/command/panic":
                action = str(body.get("action") or "").upper()
                if action not in ("TRIGGER", "END"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "action must be TRIGGER or END"})
                    return
                raw = load_settings_raw(ctx.settings_file)
                users = _normalize_users_from_settings(raw)
                owner = next((u for u in users if u.get("enabled", True)), users[0] if users else None)
                actor_uid = str(body.get("user_id") or (owner["user_id"] if owner else "18b4300000000001"))
                if action == "END":
                    pin = str(body.get("pin") or "").strip()
                    tz_off = resolve_utc_offset_minutes(raw)
                    if users:
                        if not pin:
                            self._send_json(
                                HTTPStatus.FORBIDDEN,
                                {"ok": False, "outcome": "PIN_REQUIRED", "error": "Passcode required to end panic alarm"},
                            )
                            return
                        locked, retry_after, attempt_ts = ctx._acquire_pin_attempt()
                        if locked:
                            self._send_json(
                                HTTPStatus.TOO_MANY_REQUESTS,
                                {
                                    "ok": False,
                                    "outcome": "PIN_LOCKED_OUT",
                                    "retry_after": retry_after,
                                    "error": f"Too many incorrect passcode attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                                },
                            )
                            return
                        pin_match = next((u for u in users if hmac.compare_digest(pin, u["pin"])), None)
                        if pin_match is None:
                            now_locked, retry_after = ctx._finalize_pin_failure()
                            if now_locked:
                                self._send_json(
                                    HTTPStatus.TOO_MANY_REQUESTS,
                                    {
                                        "ok": False,
                                        "outcome": "PIN_LOCKED_OUT",
                                        "retry_after": retry_after,
                                        "error": f"Too many incorrect passcode attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                                    },
                                )
                                return
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "INVALID_PIN", "error": "Incorrect passcode"})
                            return
                        ctx._release_pin_attempt_on_success(attempt_ts)
                        if not pin_match.get("user_enabled", True) or not is_schedule_active(pin_match.get("schedule"), tz_off):
                            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "outcome": "PASSCODE_DISABLED", "error": "Passcode is inactive"})
                            return
                        actor_uid = pin_match["user_id"]
                args_hex = _build_panic_command_args_hex(trigger=(action == "TRIGGER"), user_id_hex=actor_uid)
                with ctx._cmd_lock:
                    res = dispatch_guard_command(
                        ctx.command_file,
                        ctx.command_result_file,
                        profile_id="0x235a0307",
                        command_type=1,
                        schema_version=3,
                        args_tlv_hex=args_hex,
                    )
                res["outcome"] = "SUCCESS" if res.get("ok") else "FAILED"
                res["action"] = action
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
                return

            if path == "/api/v1/command/motion-test":
                enabled = bool(body.get("enabled", True))
                args_hex = _build_motion_test_args_hex(enabled=enabled)
                with ctx._cmd_lock:
                    res = dispatch_guard_command(
                        ctx.command_file,
                        ctx.command_result_file,
                        profile_id="0x235a0305",
                        command_type=1,
                        schema_version=1,
                        args_tlv_hex=args_hex,
                    )
                res["outcome"] = "SUCCESS" if res.get("ok") else "FAILED"
                res["mode"] = "PIR_TEST" if enabled else "IDLE"
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
                return

            if path == "/api/v1/detects/pair":
                setup_code = str(body.get("setup_code") or "").strip().upper()
                if len(setup_code) != 6 or not setup_code.isalnum():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "setup_code must be 6 alphanumeric characters"})
                    return
                if not ctx.detect_enroll_script.exists():
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "detect_enroll.py not installed on server"})
                    return
                try:
                    pair_cmd = _build_detect_pair_command(ctx.detect_enroll_script, ctx.gateway_container)
                    proc = subprocess.run(
                        pair_cmd,
                        input=setup_code + "\n",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=85,
                        check=False,
                    )
                    raw_out = (proc.stdout or "").strip()
                    idx = raw_out.find("{")
                    parsed_pair = json.loads(raw_out[idx:]) if idx >= 0 else {}
                except subprocess.TimeoutExpired:
                    self._send_json(HTTPStatus.GATEWAY_TIMEOUT, {"ok": False, "error": "Pairing timed out waiting for Nest Detect"})
                    return
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
                    return

                if proc.returncode != 0 or not parsed_pair.get("paired"):
                    stderr_lines = [ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()]
                    err_msg = str(
                        parsed_pair.get("error")
                        or (stderr_lines[-1] if stderr_lines else "")
                        or "Nest Detect pairing failed"
                    ).strip()
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "paired": False, "error": err_msg})
                    return

                det_info = parsed_pair.get("detect") or {}
                paired_nid = _normalize_detect_node_id(det_info.get("node_id"))
                if not paired_nid:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": "Paired device missing node_id"})
                    return
                with ctx._settings_lock:
                    raw_cfg = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw_cfg)
                    detects = _normalize_detects_from_settings(raw_cfg)
                    existing_entry = next((d for d in detects if d["node_id"] == paired_nid), {})
                    new_entry = normalize_detect_entry(
                        {
                            **existing_entry,
                            "node_id": paired_nid,
                            **{
                                k: body[k]
                                for k in ("placement", "where_id", "where_label", "fixture_label")
                                if k in body and body[k] is not None
                            },
                        }
                    )
                    updated_detects = [d for d in detects if d["node_id"] != paired_nid] + [new_entry]
                    saved = save_settings_with_users(ctx.settings_file, users, detects=updated_detects)
                ctx.notify_homegraph_sync()
                live_list = decode_detects_state(ctx.detects_state_file, saved)
                matched = next((d for d in live_list if d["node_id"] == paired_nid), {**new_entry, "online": False, "paired": True})
                self._send_json(HTTPStatus.OK, {"ok": True, "paired": True, "detect": matched})
                return

            m_det_test = re.match(r"^/api/v1/detects/([0-9a-fA-F]{16})/test-mode$", path)
            if m_det_test:
                nid = m_det_test.group(1).lower()
                mode_name = str(body.get("mode") or "IDLE").strip().upper()
                mode_map = {"IDLE": 1, "PLACEMENT_GUIDANCE": 2, "OPEN_CLOSE_TEST": 3, "PIR_TEST": 4}
                if mode_name not in mode_map:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid test mode"})
                    return
                args_hex = f"152401{mode_map[mode_name]:02x}18"
                with ctx._cmd_lock:
                    res = dispatch_guard_command(
                        ctx.command_file,
                        ctx.command_result_file,
                        profile_id="0x235a0205",
                        command_type=1,
                        schema_version=1,
                        args_tlv_hex=args_hex,
                        target_node_id=nid,
                        timeout_s=12.0,
                    )
                res["mode"] = mode_name
                res["node_id"] = nid
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
                return

            if path == "/api/v1/guard-options/reset":
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw)
                    reset_vals = {
                        **DEFAULT_GUARD_OPTIONS,
                        "where_id": raw.get("where_id"),
                        "guard_room": raw.get("guard_room", ""),
                        "guard_label": raw.get("guard_label", "Nest Guard"),
                    }
                    saved = save_settings_with_users(ctx.settings_file, users, guard_options=reset_vals)
                opts = normalize_guard_options(saved)
                self._send_json(HTTPStatus.OK, {"guard_options": opts, "version": saved["version"]})
                return

            if path == "/api/v1/test-alarm":
                level = str(body.get("level") or "ALARMING").upper()
                if level not in ("PREALARMING", "ALARMING"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "level must be PREALARMING or ALARMING"})
                    return
                payload = {
                    "level": level,
                    "source": str(body.get("source") or "Test Intrusion Alert — Living Room"),
                    "prealarm_duration_sec": 30,
                    "arm_mode": "AWAY_AND_GUARDING",
                    "test": True,
                }
                ctx.broadcast("alarm", payload)
                self._send_json(HTTPStatus.OK, {"dispatched": True, "alarm": payload})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_PUT(self) -> None:  # noqa: N802
            if not self._require_auth():
                return
            path = urlparse(self.path).path

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/v1/guard-options":
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    old_opts = normalize_guard_options(raw)
                    users = _normalize_users_from_settings(raw)
                    saved = save_settings_with_users(ctx.settings_file, users, guard_options=body)
                opts = normalize_guard_options(saved)
                if (
                    opts["guard_room"] != old_opts["guard_room"]
                    or opts["guard_label"] != old_opts["guard_label"]
                ):
                    ctx.notify_homegraph_sync()
                self._send_json(HTTPStatus.OK, {"guard_options": opts, "version": saved["version"]})
                return

            if path == "/api/v1/settings":
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    old_opts = normalize_guard_options(raw)
                    tz = str(body.get("timezone_name") or raw.get("timezone_name") or "UTC").strip()
                    if "utc_offset_minutes" in body and body.get("utc_offset_minutes") is not None:
                        off = body.get("utc_offset_minutes")
                    else:
                        off = resolve_utc_offset_minutes({**raw, "timezone_name": tz})
                    if not tz or not isinstance(off, int) or isinstance(off, bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "timezone_name and utc_offset_minutes must be valid"})
                        return
                    guard_room = body.get("guard_room")
                    guard_label = body.get("guard_label")
                    users = _normalize_users_from_settings(raw)
                    saved = save_settings_with_users(
                        ctx.settings_file,
                        users,
                        timezone_name=tz,
                        utc_offset_minutes=off,
                        guard_room=str(guard_room) if guard_room is not None else None,
                        guard_label=str(guard_label) if guard_label is not None else None,
                    )
                opts = normalize_guard_options(saved)
                if (
                    opts["guard_room"] != old_opts["guard_room"]
                    or opts["guard_label"] != old_opts["guard_label"]
                ):
                    ctx.notify_homegraph_sync()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "timezone_name": saved["timezone_name"],
                        "utc_offset_minutes": saved["utc_offset_minutes"],
                        "guard_room": opts["guard_room"],
                        "guard_label": opts["guard_label"],
                        "version": saved["version"],
                        "guard_options": opts,
                    },
                )
                return

            if path.startswith("/api/v1/users/"):
                uid = path.rsplit("/", 1)[-1]
                auth_pin = str(body.get("auth_pin") or self.headers.get("X-Auth-Pin") or "").strip()
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    tz_off = resolve_utc_offset_minutes(raw)
                    users = _normalize_users_from_settings(raw)
                    ok_pin, pin_code, pin_err = ctx.verify_master_pin(auth_pin, users)
                    if not ok_pin:
                        self._send_json(pin_code, pin_err)
                        return
                    target = next((u for u in users if u["id"] == uid), None)
                    if target is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found"})
                        return
                    if "name" in body:
                        nm = str(body["name"]).strip()[:32]
                        if not nm:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "User name cannot be empty"})
                            return
                        target["name"] = nm
                    if "role" in body:
                        target["role"] = str(body["role"]).strip()[:16] or target["role"]
                    if "enabled" in body:
                        target["user_enabled"] = bool(body["enabled"])
                    if "schedule" in body:
                        allow_sched = target["dict_key"] != 1 and target["role"].lower() != "owner"
                        target["schedule"] = normalize_schedule(body.get("schedule"), allow_scheduled=allow_sched)
                    if "pin" in body and body["pin"] is not None:
                        try:
                            new_pin = guard_alarm.validate_pin(str(body["pin"]))
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                            return
                        if any(
                            u["id"] != target["id"] and hmac.compare_digest(new_pin, str(u.get("pin") or ""))
                            for u in users
                        ):
                            self._send_json(HTTPStatus.CONFLICT, {"error": "Passcode is already in use by another user"})
                            return
                        target["pin"] = new_pin
                    save_settings_with_users(ctx.settings_file, users)
                self._send_json(HTTPStatus.OK, {"user": public_user_view(target, tz_off)})
                return

            m_det_set = re.match(r"^/api/v1/detects/([0-9a-fA-F]{16})/settings$", path)
            if m_det_set:
                nid = m_det_set.group(1).lower()
                with ctx._settings_lock:
                    raw_cfg = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw_cfg)
                    detects = _normalize_detects_from_settings(raw_cfg)
                    cur_entry = next((d for d in detects if d["node_id"] == nid), {"node_id": nid})
                    merged_detect = {**cur_entry, **body, "node_id": nid}
                    if "where_label" in body and "where_id" not in body:
                        merged_detect.pop("where_id", None)
                    elif "where_id" in body and "where_label" not in body:
                        merged_detect.pop("where_label", None)
                    try:
                        updated_entry = normalize_detect_entry(merged_detect)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                    updated_list = [d for d in detects if d["node_id"] != nid] + [updated_entry]
                    saved = save_settings_with_users(ctx.settings_file, users, detects=updated_list)
                if (
                    updated_entry.get("fixture_label") != cur_entry.get("fixture_label")
                    or updated_entry.get("where_label") != cur_entry.get("where_label")
                ):
                    ctx.notify_homegraph_sync()
                guard_raw = None
                try:
                    if ctx.state_file.exists():
                        guard_raw = guard_alarm.read_status(ctx.state_file, include_raw=True, allow_stale=True)
                except Exception:
                    pass
                full_list = decode_detects_state(ctx.detects_state_file, saved, guard_raw)
                res_detect = next((d for d in full_list if d["node_id"] == nid), updated_entry)
                self._send_json(HTTPStatus.OK, {"detect": res_detect, "version": saved["version"]})
                return

            m_tag_put = re.match(r"^/api/v1/nfc-tags/([0-9a-fA-F]{16})$", path)
            if m_tag_put:
                token_id = m_tag_put.group(1).lower()
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw)
                    tokens = _normalize_nfc_tokens(raw.get("nfc_tokens"))
                    target = next((t for t in tokens if t["token_id"] == token_id), None)
                    if target is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Nest Tag not found"})
                        return
                    if "label" in body:
                        target["label"] = _clean_tag_label(body.get("label"), default=target["label"])
                    if "user_id" in body and body["user_id"] is not None:
                        person = _find_person(users, body.get("user_id"))
                        if person is None:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Assigned person not found"})
                            return
                        target["user_id"] = str(person["user_id"]).lower()
                    if "enabled" in body and body["enabled"] is not None:
                        target["tag_on"] = bool(body["enabled"])
                    saved = save_settings_with_users(ctx.settings_file, users, nfc_tokens=tokens)
                saved_tokens = saved.get("nfc_tokens") or []
                saved_entry = next((t for t in saved_tokens if t["token_id"] == token_id), None)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "tag": public_tag_view(saved_entry, users) if saved_entry else None,
                        "tags": [public_tag_view(t, users) for t in saved_tokens],
                        "version": saved["version"],
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._require_auth():
                return
            path = urlparse(self.path).path
            if path.startswith("/api/v1/users/"):
                uid = path.rsplit("/", 1)[-1]
                auth_pin = str(self.headers.get("X-Auth-Pin") or "").strip()
                with ctx._settings_lock:
                    users = _normalize_users_from_settings(load_settings_raw(ctx.settings_file))
                    ok_pin, pin_code, pin_err = ctx.verify_master_pin(auth_pin, users)
                    if not ok_pin:
                        self._send_json(pin_code, pin_err)
                        return
                    if len(users) <= 1:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Cannot delete the last passcode user"})
                        return
                    filtered = [u for u in users if u["id"] != uid]
                    if len(filtered) == len(users):
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found"})
                        return
                    save_settings_with_users(ctx.settings_file, filtered)
                self._send_json(HTTPStatus.OK, {"deleted": uid})
                return
            m_tag_del = re.match(r"^/api/v1/nfc-tags/([0-9a-fA-F]{16})$", path)
            if m_tag_del:
                token_id = m_tag_del.group(1).lower()
                with ctx._settings_lock:
                    raw = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw)
                    tokens = _normalize_nfc_tokens(raw.get("nfc_tokens"))
                    filtered = [t for t in tokens if t["token_id"] != token_id]
                    if len(filtered) == len(tokens):
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Nest Tag not found"})
                        return
                    saved = save_settings_with_users(ctx.settings_file, users, nfc_tokens=filtered)
                saved_tokens = saved.get("nfc_tokens") or []
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "deleted": token_id,
                        "tags": [public_tag_view(t, users) for t in saved_tokens],
                        "version": saved["version"],
                    },
                )
                return
            m_det_del = re.match(r"^/api/v1/detects/([0-9a-fA-F]{16})$", path)
            if m_det_del:
                nid = m_det_del.group(1).lower()
                try:
                    if ctx.state_file.exists():
                        st = build_normalized_status(
                            ctx.state_file,
                            ctx.settings_file,
                            detects_state_file=ctx.detects_state_file,
                        )
                        if st.get("arm_mode") != "DISARMED" or st.get("arm_state") != "DISARMED":
                            self._send_json(
                                HTTPStatus.CONFLICT,
                                {"error": "Disarm Nest Guard before removing a sensor"},
                            )
                            return
                except Exception:
                    pass
                with ctx._settings_lock:
                    raw_cfg = load_settings_raw(ctx.settings_file)
                    users = _normalize_users_from_settings(raw_cfg)
                    detects = _normalize_detects_from_settings(raw_cfg)
                    filtered = [d for d in detects if d["node_id"] != nid]
                    save_settings_with_users(ctx.settings_file, users, detects=filtered)
                ctx.notify_homegraph_sync()
                if ctx.detects_state_file.exists():
                    try:
                        loaded_det = json.loads(ctx.detects_state_file.read_text(encoding="utf-8"))
                        if isinstance(loaded_det, dict) and isinstance(loaded_det.get("detects"), dict):
                            loaded_det["detects"] = {
                                k: v
                                for k, v in loaded_det["detects"].items()
                                if str(k).strip().lower() != nid
                            }
                            _atomic_write_json(ctx.detects_state_file, loaded_det, 0o644)
                    except Exception:
                        pass
                if ctx.accounts_db.exists():
                    try:
                        with closing(sqlite3.connect(ctx.accounts_db)) as conn:
                            conn.execute("DELETE FROM enrollment WHERE lower(node) = ?", (nid,))
                            conn.commit()
                    except Exception:
                        pass
                try:
                    if ctx.state_file.exists():
                        updated_status = build_normalized_status(
                            ctx.state_file,
                            ctx.settings_file,
                            history_store=ctx.history,
                            remote_control_supported=ctx.remote_control_supported,
                            detects_state_file=ctx.detects_state_file,
                        )
                        ctx.broadcast("state", updated_status)
                except Exception:
                    pass
                self._send_json(HTTPStatus.OK, {"deleted": nid})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return GuardApiHandler


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8420)
    p.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE)
    p.add_argument("--settings-file", type=Path, default=DEFAULT_SETTINGS_FILE)
    p.add_argument("--token-file", type=Path, default=DEFAULT_TOKEN_FILE)
    p.add_argument("--ghome-config-file", type=Path, default=wyse_ghome.DEFAULT_GHOME_CONFIG_FILE)
    p.add_argument(
        "--ghome-service-account-file",
        type=Path,
        default=wyse_ghome.DEFAULT_SERVICE_ACCOUNT_FILE,
    )
    p.add_argument("--homekit-config-file", type=Path, default=wyse_homekit.DEFAULT_HOMEKIT_CONFIG_FILE)
    p.add_argument("--homekit-state-file", type=Path, default=wyse_homekit.DEFAULT_HOMEKIT_STATE_FILE)
    p.add_argument("--history-db", type=Path, default=DEFAULT_HISTORY_DB)
    p.add_argument("--command-file", type=Path, default=DEFAULT_COMMAND_FILE)
    p.add_argument("--command-result-file", type=Path, default=DEFAULT_COMMAND_RESULT_FILE)
    return p.parse_args(argv)


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that suppresses benign client-disconnect BrokenPipe/ConnectionReset noise."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    ctx = GuardApiContext(
        state_file=args.state_file,
        settings_file=args.settings_file,
        token_file=args.token_file,
        ghome_config_file=args.ghome_config_file,
        ghome_service_account_file=args.ghome_service_account_file,
        homekit_config_file=args.homekit_config_file,
        homekit_state_file=args.homekit_state_file,
        history_db=args.history_db,
        command_file=args.command_file,
        command_result_file=args.command_result_file,
    )
    server = QuietThreadingHTTPServer((args.host, args.port), make_handler(ctx))
    sys.stderr.write(f"[wyse-guard-api] Listening on http://{args.host}:{args.port}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ctx.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
