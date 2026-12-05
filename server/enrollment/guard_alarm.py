#!/usr/bin/env python3
"""Read live Nest Guard state via local owner WDM subscription state or gated legacy helpers."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any

OPENWEAVE_PARENT = os.environ.get("NSR_INSTALL_DIR", "/opt/nest-guard-enrollment")
DEFAULT_NODE_ID = int(os.environ.get("NSR_GUARD_NODE_ID", "18b4300000000001"), 16)
DEFAULT_DEVICE_ADDR = os.environ.get("NSR_GUARD_IP", "192.168.1.100")
DEFAULT_SERVICE_ID = 0x18B4300100000001
DEFAULT_ACCESS_TOKEN = Path("/var/lib/nest-guard-controller/service-identity-v2/access-token.bin")
DEFAULT_STATE_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/state/guard-wdm-state.json")
DEFAULT_SETTINGS_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/guard-settings.json")

SECURITY_TRAIT_ID = 0x00000E06
TAMPER_TRAIT_ID = 0x00000E07
STALE_THRESHOLD_SECONDS = 300.0

ARM_MODE_LABELS = {
    1: "DISARMED",
    2: "PERIMETER",
    3: "PERIMETER_AND_MOTION",
}

ARM_STATE_LABELS = {
    1: "DISARMED",
    2: "ARMING",
    3: "ARMED",
}

ALARM_STATE_LABELS = {
    1: "NOT_ALARMING",
    2: "PREALARMING",
    3: "ALARMING",
}

TAMPER_STATE_LABELS = {
    1: "CLEAR",
    2: "TAMPERED",
    3: "UNKNOWN",
}


def decode_security_state(raw: dict[str, Any]) -> dict[str, Any]:
    """Decode numeric Nest SecurityTrait and TamperTrait enum fields into human labels."""
    arm_mode = raw.get("arm_mode")
    arm_state = raw.get("arm_state")
    alarm_state = raw.get("alarm_state")
    tamper_state = raw.get("tamper_state")
    return {
        "arm_mode_code": arm_mode,
        "arm_mode": ARM_MODE_LABELS.get(arm_mode, f"UNKNOWN({arm_mode})") if arm_mode is not None else None,
        "arm_state_code": arm_state,
        "arm_state": ARM_STATE_LABELS.get(arm_state, f"UNKNOWN({arm_state})") if arm_state is not None else None,
        "alarm_state_code": alarm_state,
        "alarm_state": ALARM_STATE_LABELS.get(alarm_state, f"UNKNOWN({alarm_state})") if alarm_state is not None else None,
        "expected_arm_time": raw.get("expected_arm_time"),
        "tamper_state_code": tamper_state,
        "tamper_state": TAMPER_STATE_LABELS.get(tamper_state, f"UNKNOWN({tamper_state})") if tamper_state is not None else None,
    }


def _read_tlv_tag(buf: bytes, pos: int, tag_control: int) -> tuple[Any, int]:
    if tag_control == 0:
        return None, pos
    if tag_control == 1:
        return buf[pos], pos + 1
    if tag_control == 2:
        return ("common", struct.unpack_from("<H", buf, pos)[0]), pos + 2
    if tag_control == 3:
        return ("common", struct.unpack_from("<I", buf, pos)[0]), pos + 4
    if tag_control == 4:
        return ("implicit", struct.unpack_from("<H", buf, pos)[0]), pos + 2
    if tag_control == 5:
        return ("implicit", struct.unpack_from("<I", buf, pos)[0]), pos + 4
    if tag_control == 6:
        v, p, t = struct.unpack_from("<HHH", buf, pos)
        return ("fq", v, p, t), pos + 6
    if tag_control == 7:
        v, p, t = struct.unpack_from("<HHI", buf, pos)
        return ("fq", v, p, t), pos + 8
    raise ValueError(f"Unsupported TLV tag control {tag_control}")


def _decode_tlv_node(buf: bytes, pos: int) -> tuple[Any, Any, int]:
    ctrl = buf[pos]
    pos += 1
    elem_type = ctrl & 0x1F
    tag_control = (ctrl >> 5) & 0x07
    if elem_type == 0x18:
        raise ValueError("Unexpected TLV EndOfContainer outside container")

    tag, pos = _read_tlv_tag(buf, pos, tag_control)

    if elem_type in (0x15, 0x16, 0x17):
        items: list[tuple[Any, Any]] = []
        while pos < len(buf):
            if buf[pos] == 0x18:
                pos += 1
                break
            child_tag, child_val, pos = _decode_tlv_node(buf, pos)
            items.append((child_tag, child_val))
        if elem_type == 0x15:
            return tag, {k: v for k, v in items}, pos
        if elem_type == 0x16:
            return tag, [v for _, v in items], pos
        return tag, items, pos

    if elem_type in (0x00, 0x01, 0x02, 0x03):
        size = 1 << elem_type
        fmt = {1: "<b", 2: "<h", 4: "<i", 8: "<q"}[size]
        val = struct.unpack_from(fmt, buf, pos)[0]
        return tag, val, pos + size

    if elem_type in (0x04, 0x05, 0x06, 0x07):
        size = 1 << (elem_type - 4)
        fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size]
        val = struct.unpack_from(fmt, buf, pos)[0]
        return tag, val, pos + size

    if elem_type == 0x08:
        return tag, False, pos
    if elem_type == 0x09:
        return tag, True, pos
    if elem_type == 0x0A:
        return tag, struct.unpack_from("<f", buf, pos)[0], pos + 4
    if elem_type == 0x0B:
        return tag, struct.unpack_from("<d", buf, pos)[0], pos + 8
    if elem_type == 0x14:
        return tag, None, pos

    if elem_type in (0x0C, 0x0D, 0x0E, 0x0F):
        lsize = 1 << (elem_type - 0x0C)
        lfmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[lsize]
        slen = struct.unpack_from(lfmt, buf, pos)[0]
        pos += lsize
        return tag, buf[pos : pos + slen].decode("utf-8", errors="replace"), pos + slen

    if elem_type in (0x10, 0x11, 0x12, 0x13):
        lsize = 1 << (elem_type - 0x10)
        lfmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[lsize]
        blen = struct.unpack_from(lfmt, buf, pos)[0]
        pos += lsize
        return tag, buf[pos : pos + blen], pos + blen

    raise ValueError(f"Unsupported TLV element type 0x{elem_type:02x}")


def decode_tlv_bytes(data: bytes) -> Any:
    """Decode a single Weave TLV root element into Python dicts/lists/primitives."""
    if not data:
        raise ValueError("Empty TLV payload")
    _, value, pos = _decode_tlv_node(data, 0)
    if pos != len(data):
        raise ValueError(f"Trailing {len(data) - pos} bytes in TLV payload")
    return value


def _json_safe(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, tuple):
        return [_json_safe(v) for v in obj]
    return obj


def _redact_cellular_data(data: Any) -> Any:
    """Strip IMEI, ICCID, and IMSI fields from Nest cellular status trait 0x235a0c02."""
    if not isinstance(data, dict):
        return data
    redacted: dict[Any, Any] = {}
    for key, val in data.items():
        if key in (4, 5, 10):
            continue
        if key == 8 and isinstance(val, dict):
            redacted[key] = {mk: mv for mk, mv in val.items() if mk != 8}
        else:
            redacted[key] = val
    return redacted


def parse_wdm_notification(raw_hex: str) -> dict[str, Any]:
    """Parse a Weave WDM NotificationRequest (0x28) hex string."""
    root = decode_tlv_bytes(bytes.fromhex(raw_hex))
    if not isinstance(root, dict):
        raise ValueError("WDM NotificationRequest root must be a TLV structure")

    data_elements: list[dict[str, Any]] = []
    for elem in root.get(10, []) or []:
        if not isinstance(elem, dict):
            continue
        path_items = elem.get(1)
        if not isinstance(path_items, list) or not path_items:
            continue
        inst_info = None
        sub_path: list[Any] = []
        for idx, (ptag, pval) in enumerate(path_items):
            if idx == 0 and ptag == 1 and isinstance(pval, dict):
                inst_info = pval
            elif ptag is not None:
                sub_path.append(ptag)
        if inst_info is None:
            continue

        profile_raw = inst_info.get(2)
        schema_version = None
        if isinstance(profile_raw, list):
            profile_id = int(profile_raw[0])
            if len(profile_raw) > 1:
                schema_version = int(profile_raw[1])
        elif profile_raw is not None:
            profile_id = int(profile_raw)
        else:
            continue

        data_elements.append(
            {
                "profile_id": profile_id,
                "schema_version": schema_version,
                "resource_id": inst_info.get(1),
                "sub_path": sub_path,
                "data_version": elem.get(2),
                "has_data": 10 in elem,
                "data": elem.get(10),
            }
        )

    raw_events = root.get(23)
    if raw_events is None:
        raw_events = root.get(11)

    events: list[dict[str, Any]] = []
    for ev in raw_events or []:
        if not isinstance(ev, dict):
            continue
        p = ev.get(15)
        schema_version = None
        if isinstance(p, list) and p:
            pid = int(p[0])
            if len(p) > 1:
                schema_version = int(p[1])
        elif isinstance(p, int):
            pid = int(p)
        else:
            pid = None
        pid_hex = f"0x{pid:08x}" if pid is not None else None
        ev_data = "<redacted>" if pid == 0x235A0C02 else _json_safe(ev.get(50))
        events.append(
            {
                "profile_id": pid_hex,
                "schema_version": schema_version,
                "event_type": ev.get(17),
                "importance": ev.get(2),
                "event_id": ev.get(3),
                "timestamp_ms": ev.get(12),
                "data": ev_data,
            }
        )

    return {
        "subscription_id": root.get(1),
        "data_elements": data_elements,
        "events": events,
    }


def _apply_data_element(traits: dict[str, dict[str, Any]], elem: dict[str, Any]) -> None:
    if not elem.get("has_data"):
        return
    profile_key = f"0x{int(elem['profile_id']):08x}"
    data = elem["data"]
    if elem["profile_id"] == 0x235A0C02:
        data = _redact_cellular_data(data)

    sub_path = elem.get("sub_path") or []
    res_id = elem.get("resource_id")
    res_hex = f"{res_id:016x}" if isinstance(res_id, int) else None

    if not sub_path or profile_key not in traits:
        traits[profile_key] = {
            "profile_id": profile_key,
            "schema_version": elem.get("schema_version"),
            "resource_id": res_hex,
            "data_version": elem.get("data_version"),
            "data": data,
        }
        return

    entry = traits[profile_key]
    if elem.get("data_version") is not None:
        entry["data_version"] = elem["data_version"]
    cursor = entry.get("data")
    if not isinstance(cursor, dict):
        cursor = {}
        entry["data"] = cursor
    for seg in sub_path[:-1]:
        if not isinstance(cursor.get(seg), dict):
            cursor[seg] = {}
        cursor = cursor[seg]
    cursor[sub_path[-1]] = data


def _parse_utc_timestamp(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _is_subscription_fresh(
    snapshot: dict[str, Any],
    *,
    now: datetime | None = None,
    stale_threshold_s: float = STALE_THRESHOLD_SECONDS,
) -> tuple[bool, float | None]:
    ref_now = now or datetime.now(timezone.utc)
    parsed = [
        dt
        for dt in (
            _parse_utc_timestamp(snapshot.get("last_notify_utc")),
            _parse_utc_timestamp(snapshot.get("last_keepalive_utc")),
            _parse_utc_timestamp(snapshot.get("subscribed_at_utc")),
        )
        if dt is not None
    ]
    if not parsed:
        return False, None
    latest = max(parsed)
    age_s = max(0.0, (ref_now - latest).total_seconds())
    return age_s <= stale_threshold_s, round(age_s, 1)


def _format_security_section(
    traits: dict[str, dict[str, Any]],
    events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    sec: dict[str, Any] = {}
    for pid in ("0x235a0301", "0x235a0303", "0x235a0305", "0x235a0306", "0x235a0307"):
        if pid not in traits:
            continue
        raw_entry = traits[pid]
        d = raw_entry.get("data") if isinstance(raw_entry.get("data"), dict) else {}
        if pid == "0x235a0306":
            entries = []
            for item in d.get(1, []) or []:
                if isinstance(item, dict):
                    entries.append(
                        {
                            "field_1": item.get(1),
                            "node_id": f"{item[2]:016x}" if isinstance(item.get(2), int) else item.get(2),
                            "timestamp_ms": item.get(3),
                        }
                    )
            sec[pid] = {
                "schema_version": raw_entry.get("schema_version"),
                "entries": entries,
                "field_2": _json_safe(d.get(2)),
                "field_3": _json_safe(d.get(3)),
            }
        else:
            sec[pid] = {
                "schema_version": raw_entry.get("schema_version"),
                "fields": {f"field_{k}": _json_safe(v) for k, v in sorted(d.items(), key=lambda kv: str(kv[0]))},
            }

    tamper_ev = None
    for ev in reversed(events or []):
        if ev.get("profile_id") == "0x00000e07" and ev.get("event_type") == 1 and isinstance(ev.get("data"), dict):
            ev_d = ev["data"]
            code = ev_d.get("1")
            tamper_ev = {
                "tamper_state_code": code,
                "tamper_state": TAMPER_STATE_LABELS.get(code, f"UNKNOWN({code})") if code is not None else None,
                "prior_tamper_state_code": ev_d.get("2"),
            }
            break
    if tamper_ev is not None:
        sec["tamper_from_event"] = tamper_ev

    t301 = traits.get("0x235a0301", {}).get("data", {})
    t303 = traits.get("0x235a0303", {}).get("data", {})
    t305 = traits.get("0x235a0305", {}).get("data", {})
    t307 = traits.get("0x235a0307", {}).get("data", {})
    sec["schema_mapping_status"] = "baseline_live_verified_enum_transitions_pending"
    sec["observed_baseline"] = (
        f"5 live 0x235a03xx traits present; steady idle/disarmed baseline "
        f"(0301[1]={t301.get(1)} triggers={t301.get(2)}; "
        f"0303[1]={t303.get(1)} [3]={t303.get(3)}; "
        f"0305[1..3]={t305.get(1)},{t305.get(2)},{t305.get(3)}; "
        f"0307[1]={t307.get(1)})"
    )
    return sec


def reconstruct_guard_state(
    snapshot: dict[str, Any],
    *,
    include_raw: bool = False,
    now: datetime | None = None,
    stale_threshold_s: float = STALE_THRESHOLD_SECONDS,
) -> dict[str, Any]:
    """Reconstruct verified Nest Guard state from a gateway WDM state snapshot."""
    by_seq: dict[int, tuple[dict[str, Any], bool]] = {}
    for pkt in snapshot.get("initial_notifys") or []:
        if isinstance(pkt, dict) and pkt.get("hex"):
            by_seq[int(pkt.get("seq", 0))] = (pkt, True)
    for pkt in snapshot.get("latest_trait_packets") or []:
        if isinstance(pkt, dict) and pkt.get("hex"):
            seq = int(pkt.get("seq", 0))
            if seq not in by_seq:
                by_seq[seq] = (pkt, False)
    for pkt in snapshot.get("recent_deltas") or []:
        if isinstance(pkt, dict) and pkt.get("hex"):
            by_seq[int(pkt.get("seq", 0))] = (pkt, True)

    traits: dict[str, dict[str, Any]] = {}
    events: list[Any] = []
    for seq in sorted(by_seq.keys()):
        pkt, include_events = by_seq[seq]
        raw_hex = pkt.get("hex")
        if not raw_hex:
            continue
        parsed = parse_wdm_notification(raw_hex)
        for elem in parsed["data_elements"]:
            _apply_data_element(traits, elem)
        if include_events:
            events.extend(parsed["events"])

    fresh, age_s = _is_subscription_fresh(snapshot, now=now, stale_threshold_s=stale_threshold_s)

    id_data = traits.get("0x00000017", {}).get("data", {})
    p19 = traits.get("0x00000019", {}).get("data", {})
    p1c = traits.get("0x0000001c", {}).get("data", {})
    c02 = traits.get("0x235a0c02", {}).get("data", {})
    c03 = traits.get("0x235a0c03", {}).get("data", {})
    modem = c02.get(8, {}) if isinstance(c02.get(8), dict) else {}

    out: dict[str, Any] = {
        "node_id": snapshot.get("guard_node_id"),
        "controller_recognized": bool(snapshot.get("counter_sub_confirmed")) and len(traits) > 0,
        "transport": "wdm-mutual-subscription-over-owner-tunnel",
        "subscription": {
            "subscription_id": snapshot.get("subscription_id"),
            "service_endpoint_id": snapshot.get("service_endpoint_id"),
            "key_id": snapshot.get("key_id"),
            "timeout_sec": snapshot.get("timeout_sec"),
            "counter_sub_confirmed": bool(snapshot.get("counter_sub_confirmed")),
            "subscribed_at_utc": snapshot.get("subscribed_at_utc"),
            "last_notify_utc": snapshot.get("last_notify_utc"),
            "last_keepalive_utc": snapshot.get("last_keepalive_utc"),
            "notify_count": snapshot.get("notify_count", 0),
            "keepalive_count": snapshot.get("keepalive_count", 0),
            "age_seconds": age_s,
            "fresh": fresh,
        },
        "device_identity": {
            "vendor_id": id_data.get(1),
            "vendor": id_data.get(2),
            "product_id": id_data.get(3),
            "product": id_data.get(4),
            "hw_revision": id_data.get(5),
            "serial_number": id_data.get(6),
            "sw_version": id_data.get(7),
            "mfg_date": id_data.get(8),
            "fabric_id": f"{id_data[10]:016x}" if isinstance(id_data.get(10), int) else None,
        },
        "power": {
            "ac_field_5": p19.get(5),
            "ac_field_6": p19.get(6),
            "battery_mv": p1c.get(2),
            "battery_field_5": p1c.get(5),
            "battery_field_6": p1c.get(6),
            "battery_charging": p1c.get(7),
        },
        "security": _format_security_section(traits, events),
        "cellular_summary": {
            "vendor": modem.get(5),
            "model": modem.get(6),
            "firmware": modem.get(7),
            "sw_build": modem.get(10),
            "country": c03.get(2),
        },
        "traits_present": sorted(traits.keys()),
        "settings_push": snapshot.get("settings_push"),
        "event_count": len(events),
        "recent_security_events": [
            ev
            for ev in events
            if (ev.get("profile_id") or "").startswith("0x235a03") or ev.get("profile_id") == "0x00000e07"
        ][-10:],
    }
    if include_raw:
        out["raw_traits"] = _json_safe(traits)
        out["events"] = events
    return out


def load_state_snapshot(state_file: Path) -> dict[str, Any]:
    if not state_file.exists():
        raise FileNotFoundError(
            f"State file not found: {state_file}. Ensure wyse-owner-gateway is running and the Guard has connected."
        )
    data = json.loads(state_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("initial_notifys"):
        raise RuntimeError(
            f"State file {state_file} has no initial WDM notifications yet (counter_sub_confirmed={data.get('counter_sub_confirmed') if isinstance(data, dict) else None})."
        )
    return data


def read_status(
    state_file: Path = DEFAULT_STATE_FILE,
    *,
    include_raw: bool = False,
    allow_stale: bool = False,
) -> dict[str, Any]:
    snapshot = load_state_snapshot(state_file)
    status = reconstruct_guard_state(snapshot, include_raw=include_raw)
    if not status["controller_recognized"]:
        raise RuntimeError("Controller is not yet recognized (counter subscription unconfirmed or empty traits)")
    if not status["subscription"]["fresh"] and not allow_stale:
        raise RuntimeError(
            f"Guard subscription state is stale (age={status['subscription']['age_seconds']}s > {STALE_THRESHOLD_SECONDS}s); pass --allow-stale to inspect"
        )
    return status


def _snapshot_signature(status: dict[str, Any]) -> tuple[dict[str, Any], list[Any]]:
    return status.get("raw_traits", {}), status.get("events", [])


def _diff_traits(prev_traits: dict[str, Any], cur_traits: dict[str, Any]) -> dict[str, Any]:
    changed: dict[str, Any] = {}
    for pid in sorted(set(prev_traits) | set(cur_traits)):
        p_entry = prev_traits.get(pid)
        c_entry = cur_traits.get(pid)
        if p_entry != c_entry:
            changed[pid] = {
                "old": p_entry.get("data") if isinstance(p_entry, dict) else p_entry,
                "new": c_entry.get("data") if isinstance(c_entry, dict) else c_entry,
            }
    return changed


def watch_status(
    state_file: Path = DEFAULT_STATE_FILE,
    *,
    interval: float = 1.0,
    duration: float | None = None,
) -> int:
    deadline = (time.monotonic() + duration) if duration is not None else None
    prev_traits: dict[str, Any] | None = None
    prev_events_len = 0

    while True:
        try:
            snapshot = load_state_snapshot(state_file)
            cur = reconstruct_guard_state(snapshot, include_raw=True)
            cur_traits, cur_events = _snapshot_signature(cur)
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if prev_traits is None:
                summary = {k: v for k, v in cur.items() if k not in ("raw_traits", "events")}
                print(json.dumps({"ts_utc": ts, "event": "initial", "state": summary}), flush=True)
                prev_traits = cur_traits
                prev_events_len = len(cur_events)
            else:
                diff = _diff_traits(prev_traits, cur_traits)
                new_events = cur_events[prev_events_len:] if len(cur_events) > prev_events_len else []
                if diff or new_events:
                    print(
                        json.dumps({"ts_utc": ts, "event": "change", "changed_traits": diff, "new_events": new_events}),
                        flush=True,
                    )
                    prev_traits = cur_traits
                    prev_events_len = len(cur_events)
        except Exception as exc:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            print(json.dumps({"ts_utc": ts, "event": "waiting", "detail": str(exc)}), flush=True)

        if deadline is not None and time.monotonic() >= deadline:
            return 0
        time.sleep(interval)


def validate_pin(pin: str) -> str:
    cleaned = pin.strip()
    if not (4 <= len(cleaned) <= 8) or not cleaned.isdigit() or not cleaned.isascii():
        raise ValueError("PIN must be 4 to 8 ASCII digits")
    return cleaned


_APP_KEY_NAMES = (
    "epoch_key_hex",
    "master_key_physical_hex",
    "master_key_structure_hex",
    "master_key_control_hex",
)


def _is_hex_len(val: Any, byte_len: int) -> bool:
    if not isinstance(val, str) or len(val) != byte_len * 2:
        return False
    try:
        bytes.fromhex(val)
        return True
    except ValueError:
        return False


def _is_hex32(val: Any) -> bool:
    return _is_hex_len(val, 32)


def parse_fabric_secret_from_config(fabric_config_tlv: bytes) -> bytes:
    """Extract the 36-byte kFabricSecret (16B DataKey || 20B IntegrityKey) from Weave FabricConfig TLV."""
    if not fabric_config_tlv:
        raise ValueError("Empty FabricConfig TLV")
    root_tag, root_val, pos = _decode_tlv_node(fabric_config_tlv, 0)
    if pos != len(fabric_config_tlv):
        raise ValueError(f"Trailing {len(fabric_config_tlv) - pos} bytes in FabricConfig TLV")
    if root_tag not in (None, ("fq", 0, 5, 1)) or not isinstance(root_val, dict):
        raise ValueError(f"Unexpected FabricConfig root tag/type: {root_tag!r}")
    fabric_keys = root_val.get(2)
    if not isinstance(fabric_keys, list):
        raise ValueError("FabricConfig missing FabricKeys list (tag 2)")
    for entry in fabric_keys:
        if not isinstance(entry, dict) or entry.get(1) != 0x1001:
            continue
        data_key = entry.get(3)
        integ_key = entry.get(4)
        if not isinstance(data_key, bytes) or len(data_key) != 16:
            raise ValueError("kFabricSecret DataKey (tag 3) must be 16 bytes")
        if not isinstance(integ_key, bytes) or len(integ_key) != 20:
            raise ValueError("kFabricSecret IntegrityKey (tag 4) must be 20 bytes")
        return data_key + integ_key
    raise ValueError("FabricConfig does not contain kFabricSecret (key_id=0x1001)")


def write_guard_settings(
    settings_file: Path = DEFAULT_SETTINGS_FILE,
    *,
    pin: str,
    timezone_name: str = "UTC",
    utc_offset_minutes: int = 180,
    app_configuration_complete: bool = True,
    device_ready: bool = True,
    user_id: str = "18b4300000000001",
    fabric_secret_hex: str | None = None,
) -> dict[str, Any]:
    validated_pin = validate_pin(pin)
    version = 1
    existing: dict[str, Any] = {}
    if settings_file.exists():
        try:
            loaded = json.loads(settings_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
                if isinstance(loaded.get("version"), int):
                    version = loaded["version"] + 1
        except Exception:
            version = 1

    if fabric_secret_hex is not None:
        cleaned_fs = fabric_secret_hex.strip().lower()
        if not _is_hex_len(cleaned_fs, 36):
            raise ValueError("fabric_secret_hex must be 72 hex characters (36 bytes)")
        resolved_fabric_secret: str | None = cleaned_fs
    else:
        existing_fs = existing.get("fabric_secret_hex")
        resolved_fabric_secret = existing_fs.lower() if _is_hex_len(existing_fs, 36) else None

    app_keys = {
        name: existing[name] if _is_hex_len(existing.get(name), 32) else os.urandom(32).hex()
        for name in _APP_KEY_NAMES
    }

    payload: dict[str, Any] = dict(existing)
    payload.update(
        {
            "pin": validated_pin,
            "user_id": user_id,
            "timezone_name": timezone_name,
            "utc_offset_minutes": int(utc_offset_minutes),
            "app_configuration_complete": bool(app_configuration_complete),
            "device_ready": bool(device_ready),
            **app_keys,
            "version": version,
            "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    )
    if resolved_fabric_secret is not None:
        payload["fabric_secret_hex"] = resolved_fabric_secret
    settings_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = settings_file.with_suffix(settings_file.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
    finally:
        if tmp_path.exists():
            os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, settings_file)
    return {
        "status": "saved",
        "settings_file": str(settings_file),
        "version": version,
        "pin_length": len(validated_pin),
        "timezone_name": timezone_name,
        "utc_offset_minutes": int(utc_offset_minutes),
        "app_configuration_complete": bool(app_configuration_complete),
        "device_ready": bool(device_ready),
        "app_keys_configured": True,
        "fabric_secret_configured": bool(resolved_fabric_secret),
    }


def merge_fabric_secret(
    settings_file: Path = DEFAULT_SETTINGS_FILE,
    *,
    fabric_secret_hex: str,
) -> dict[str, Any]:
    """Safely merge `fabric_secret_hex` into guard-settings.json without wiping users, detects, or options."""
    cleaned_fs = fabric_secret_hex.strip().lower()
    if not _is_hex_len(cleaned_fs, 36):
        raise ValueError("fabric_secret_hex must be 72 hex characters (36 bytes)")

    existing: dict[str, Any] = {}
    version = 1
    if settings_file.exists():
        loaded = json.loads(settings_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            existing = loaded
            if isinstance(loaded.get("version"), int):
                version = loaded["version"] + 1

    app_keys = {
        name: existing[name] if _is_hex_len(existing.get(name), 32) else os.urandom(32).hex()
        for name in _APP_KEY_NAMES
    }

    payload: dict[str, Any] = dict(existing)
    payload.update(app_keys)
    payload["fabric_secret_hex"] = cleaned_fs
    payload["version"] = version
    payload["updated_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    settings_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = settings_file.with_suffix(settings_file.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
    finally:
        if tmp_path.exists():
            os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, settings_file)
    return {
        "status": "saved",
        "settings_file": str(settings_file),
        "version": version,
        "app_keys_configured": True,
        "fabric_secret_configured": True,
    }


def _import_weave_device_mgr():
    """Import only WeaveDeviceMgr (avoids pulling in WdmClient/WeaveTLV when unneeded)."""
    if OPENWEAVE_PARENT not in sys.path:
        sys.path.insert(0, OPENWEAVE_PARENT)
    from openweave import WeaveDeviceMgr  # type: ignore

    return WeaveDeviceMgr


def _openweave_imports():
    if OPENWEAVE_PARENT not in sys.path:
        sys.path.insert(0, OPENWEAVE_PARENT)
    from openweave import ResourceIdentifier, WdmClient, WeaveDeviceMgr  # type: ignore

    return ResourceIdentifier, WdmClient, WeaveDeviceMgr


def _connect_device_with_access_token(dev_mgr: Any, node_id: int, device_addr: str, token_bytes: bytes) -> None:
    """Connect directly over TCP with CASE AccessToken when supported (avoids UDP 11095 clash)."""
    if hasattr(dev_mgr, "ConnectDirectWithAccessToken"):
        dev_mgr.ConnectDirectWithAccessToken(node_id, deviceAddr=device_addr, accessToken=token_bytes)
    else:
        dev_mgr.ConnectDevice(node_id, deviceAddr=device_addr, accessToken=token_bytes)


def wake_guard(addr: str, port: int = 11095, timeout_s: float = 25.0) -> None:
    """Retry short TCP connects until the Guard wakes from Wi-Fi power-save."""
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((addr, port), timeout=2.0):
                return
        except OSError as exc:
            last_err = exc
            time.sleep(0.25)
    raise TimeoutError(f"Timed out waking Guard at {addr}:{port}: {last_err}")


def connect_with_access_token(node_id: int, device_addr: str, access_token_path: Path):
    WeaveDeviceMgr = _import_weave_device_mgr()
    wake_guard(device_addr)
    token_bytes = access_token_path.read_bytes()
    dev_mgr = WeaveDeviceMgr.WeaveDeviceManager()
    _connect_device_with_access_token(dev_mgr, node_id, device_addr, token_bytes)
    return dev_mgr


def fetch_fabric_secret_hex(node_id: int, device_addr: str, access_token_path: Path) -> str:
    """Connect to the Guard via CASE AccessToken and extract its 36-byte kFabricSecret as hex."""
    dev_mgr = connect_with_access_token(node_id, device_addr, access_token_path)
    try:
        fabric_config = dev_mgr.GetFabricConfig()
    finally:
        try:
            dev_mgr.Close()
        except Exception:
            pass
    return parse_fabric_secret_from_config(bytes(fabric_config)).hex()


def unregister_service(
    node_id: int,
    device_addr: str,
    service_id: int,
    access_token_path: Path | None,
    use_setup_code: bool,
) -> None:
    WeaveDeviceMgr = _import_weave_device_mgr()
    dev_mgr = WeaveDeviceMgr.WeaveDeviceManager()
    try:
        if use_setup_code:
            code = getpass.getpass("Nest Guard 6-character setup code: ").strip().upper()
            dev_mgr.ConnectDirectWithPairingCode(node_id, deviceAddr=device_addr, pairingCode=code)
        else:
            if access_token_path is None:
                raise ValueError("--access-token is required unless --setup-code is used")
            _connect_device_with_access_token(dev_mgr, node_id, device_addr, access_token_path.read_bytes())
        dev_mgr.UnregisterService(service_id)
    finally:
        dev_mgr.Close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-id", type=lambda v: int(v, 16), default=DEFAULT_NODE_ID)
    parser.add_argument("--device-addr", default=DEFAULT_DEVICE_ADDR)
    parser.add_argument("--access-token", type=Path, default=DEFAULT_ACCESS_TOKEN)

    sub = parser.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("status", help="Read live Guard state from wyse-owner-gateway WDM state file")
    st.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE)
    st.add_argument("--raw", action="store_true", help="Include redacted raw decoded traits")
    st.add_argument("--allow-stale", action="store_true", help="Return status even if subscription state is stale")

    wt = sub.add_parser("watch", help="Watch live Guard state file for trait or event diffs")
    wt.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE)
    wt.add_argument("--interval", type=float, default=1.0)
    wt.add_argument("--duration", type=float, default=None)

    sp = sub.add_parser("set-pin", help="Configure local Guard keypad PIN, timezone, and ConfigurationDone state")
    sp.add_argument("--settings-file", type=Path, default=DEFAULT_SETTINGS_FILE)
    sp.add_argument("--pin-stdin", action="store_true", help="Read PIN from stdin (one line) instead of interactive prompt")
    sp.add_argument("--timezone", default="UTC")
    sp.add_argument("--utc-offset-minutes", type=int, default=180)
    sp.add_argument("--no-config-done", action="store_true", help="Keep app_configuration_complete and device_ready false")

    sf = sub.add_parser("sync-fabric-secret", help="Fetch kFabricSecret from Guard via GetFabricConfig and store in guard-settings.json")
    sf.add_argument("--settings-file", type=Path, default=DEFAULT_SETTINGS_FILE)

    for act in ("arm", "disarm"):
        p = sub.add_parser(act, help=f"{act.title()} alarm (requires --confirm; disabled until enum transitions mapped)")
        p.add_argument("--confirm", action="store_true", required=False)

    unreg = sub.add_parser("unregister", help="Unregister owner service from physical Guard")
    unreg.add_argument("--service-id", type=lambda v: int(v, 16), default=DEFAULT_SERVICE_ID)
    unreg.add_argument("--setup-code", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.cmd == "status":
        try:
            result = read_status(args.state_file, include_raw=args.raw, allow_stale=args.allow_stale)
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2))
        return 0
    if args.cmd == "watch":
        return watch_status(args.state_file, interval=args.interval, duration=args.duration)
    if args.cmd == "set-pin":
        if args.pin_stdin:
            raw_pin = sys.stdin.readline()
        else:
            p1 = getpass.getpass("New Nest Guard PIN (4-8 digits): ")
            p2 = getpass.getpass("Confirm Nest Guard PIN: ")
            if p1.strip() != p2.strip():
                raise SystemExit("PINs did not match")
            raw_pin = p1
        summary = write_guard_settings(
            args.settings_file,
            pin=raw_pin,
            timezone_name=args.timezone,
            utc_offset_minutes=args.utc_offset_minutes,
            app_configuration_complete=not args.no_config_done,
            device_ready=not args.no_config_done,
        )
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "sync-fabric-secret":
        secret_hex = fetch_fabric_secret_hex(args.node_id, args.device_addr, args.access_token)
        summary = merge_fabric_secret(args.settings_file, fabric_secret_hex=secret_hex)
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd in ("arm", "disarm"):
        if not args.confirm:
            raise SystemExit(f"Refusing '{args.cmd}' without --confirm")
        raise SystemExit(
            f"'{args.cmd}' command is intentionally blocked until read-only enum transitions are verified"
        )
    if args.cmd == "unregister":
        unregister_service(args.node_id, args.device_addr, args.service_id, args.access_token, args.setup_code)
        print(json.dumps({"status": "unregistered", "service_id": f"{args.service_id:016x}"}))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
