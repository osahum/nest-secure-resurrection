#!/usr/bin/env python3
"""Local Apple HomeKit (HAP) bridge for Nest Guard and Nest Detect sensors.

Exposes Nest Guard as a HomeKit SecuritySystem + MotionSensor + BatteryService +
Home Motion / Glass Break switches, and each paired Nest Detect as a ContactSensor
(for DOOR/WINDOW) + MotionSensor + Pathlight Lightbulb (with brightness dimmer) +
Quiet Open / Open Chime / Motion Sensor switches + BatteryService over LAN mDNS
(`_hap._tcp`) using HAP-python.

Zero cloud dependencies, zero Apple Developer account required, opt-in via
`NSR_HOMEKIT_ENABLED=1`.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import threading
from typing import Any

DEFAULT_HOMEKIT_CONFIG_FILE = Path(
    "/var/lib/nest-guard-controller/owner-service-v2/accounts/homekit-config.json"
)
DEFAULT_HOMEKIT_STATE_FILE = Path(
    "/var/lib/nest-guard-controller/owner-service-v2/accounts/homekit-state.json"
)
DEFAULT_HOMEKIT_PORT = 51826
DEFAULT_BRIDGE_NAME = "Nest Secure Bridge"

# HAP SecuritySystem characteristic values (Apple HAP Specification R2)
HAP_SEC_STAY_ARM = 0
HAP_SEC_AWAY_ARM = 1
HAP_SEC_NIGHT_ARM = 2
HAP_SEC_DISARMED = 3
HAP_SEC_ALARM_TRIGGERED = 4

# HAP Battery ChargingState values
HAP_BATTERY_NOT_CHARGING = 0
HAP_BATTERY_CHARGING = 1
HAP_BATTERY_NOT_CHARGEABLE = 2

_PATHLIGHT_MODE_TO_PCT = {"OFF": 0, "LOW": 33, "MEDIUM": 66, "HIGH": 100}

# Invalid HomeKit setup codes banned by Apple HAP spec §5.6.2
_BANNED_SETUP_CODES = frozenset(
    {
        "000-00-000",
        "111-11-111",
        "222-22-222",
        "333-33-333",
        "444-44-444",
        "555-55-555",
        "666-66-666",
        "777-77-777",
        "888-88-888",
        "999-99-999",
        "123-45-678",
        "876-54-321",
    }
)
_SETUP_CODE_RE = re.compile(r"^\d{3}-\d{2}-\d{3}$")
_SETUP_ID_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_BASE36_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

try:
    from pyhap.accessory import Accessory, Bridge  # type: ignore
    from pyhap.accessory_driver import AccessoryDriver  # type: ignore
    from pyhap.const import (  # type: ignore
        CATEGORY_ALARM_SYSTEM,
        CATEGORY_BRIDGE,
        CATEGORY_SENSOR,
    )

    HAP_AVAILABLE = True
except Exception:
    Accessory = object  # type: ignore
    Bridge = object  # type: ignore
    AccessoryDriver = None  # type: ignore
    CATEGORY_BRIDGE = 2
    CATEGORY_ALARM_SYSTEM = 11
    CATEGORY_SENSOR = 10
    HAP_AVAILABLE = False


def is_valid_setup_code(code: str) -> bool:
    """Validate an Apple HomeKit XXX-XX-XXX pairing PIN."""
    c = (code or "").strip()
    return bool(_SETUP_CODE_RE.match(c)) and c not in _BANNED_SETUP_CODES


def generate_setup_code() -> str:
    """Generate a cryptographically random valid Apple HomeKit XXX-XX-XXX PIN."""
    while True:
        digits = "".join(str(secrets.randbelow(10)) for _ in range(8))
        code = f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"
        if is_valid_setup_code(code):
            return code


def generate_setup_id() -> str:
    """Generate a 4-character alphanumeric HomeKit Setup ID (0-9, A-Z)."""
    return "".join(secrets.choice(_SETUP_ID_ALPHABET) for _ in range(4))


def _encode_base36(value: int, width: int = 9) -> str:
    chars: list[str] = []
    n = max(0, int(value))
    while n > 0:
        n, rem = divmod(n, 36)
        chars.append(_BASE36_ALPHABET[rem])
    encoded = "".join(reversed(chars)) or "0"
    return encoded.rjust(width, "0")


def build_homekit_setup_uri(
    setup_code: str,
    setup_id: str,
    *,
    category: int = CATEGORY_BRIDGE,
    flags: int = 2,
) -> str:
    """Build an Apple HomeKit `X-HM://` QR setup URI per HAP R2 §4.2."""
    if not is_valid_setup_code(setup_code):
        raise ValueError(f"Invalid HomeKit setup code: {setup_code!r}")
    clean_id = re.sub(r"[^0-9A-Za-z]", "", (setup_id or "")).upper()
    if len(clean_id) != 4:
        raise ValueError(f"Invalid HomeKit setup ID (expected 4 alnum chars): {setup_id!r}")
    pin_int = int(setup_code.replace("-", ""))
    payload = ((category & 0xFF) << 31) | ((flags & 0x0F) << 27) | (pin_int & 0x7FFFFFF)
    return f"X-HM://{_encode_base36(payload, width=9)}{clean_id}"


def pathlight_pct_to_mode(pct: int) -> tuple[str, int]:
    """Convert HomeKit Lightbulb Brightness (0..100) to Detect Pathlight (mode, wire_val)."""
    val = max(0, min(100, int(pct)))
    if val <= 0:
        return ("OFF", 1)
    if val <= 40:
        return ("LOW", 2)
    if val <= 75:
        return ("MEDIUM", 3)
    return ("HIGH", 4)


def _env_truthy(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _detect_lan_ip() -> str | None:
    """Best-effort LAN IPv4 address for mDNS advertisement (never 0.0.0.0)."""
    for target in ("192.168.0.1", "10.0.0.1", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 80))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    return None


def _atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def map_guard_status_to_homekit(status: dict[str, Any]) -> dict[str, Any]:
    """Map normalized `wyse_guard_api` status JSON into HomeKit SecuritySystem fields."""
    arm_mode = str(status.get("arm_mode") or "DISARMED").upper()
    combined_alarm = str(
        status.get("combined_alarm_state") or status.get("alarm_state") or "NOT_ALARMING"
    ).upper()

    if arm_mode == "HOME_AND_GUARDING":
        target_state = HAP_SEC_STAY_ARM
    elif arm_mode == "AWAY_AND_GUARDING":
        target_state = HAP_SEC_AWAY_ARM
    else:
        target_state = HAP_SEC_DISARMED

    if combined_alarm == "ALARMING":
        current_state = HAP_SEC_ALARM_TRIGGERED
    else:
        current_state = target_state

    online = bool(status.get("online"))
    blocking = status.get("blocking_issues") or []
    tampered = str(status.get("tamper_state") or "CLEAR").upper() == "TAMPERED"
    power = status.get("power") or {}
    ac_present = bool(power.get("ac_present", True))
    charging = bool(power.get("charging", False))
    bat_pct_raw = power.get("battery_pct")
    bat_pct = max(0, min(100, int(bat_pct_raw))) if isinstance(bat_pct_raw, (int, float)) else 100
    bat_health = str(power.get("battery_health") or "OK").upper()
    low_battery = 1 if (bat_health in ("LOW", "VERY_LOW", "CRITICAL") or bat_pct <= 20) else 0
    charging_state = HAP_BATTERY_CHARGING if (ac_present or charging) else HAP_BATTERY_NOT_CHARGING

    opts = status.get("guard_options") or {}
    dev = status.get("device") or {}
    label = str(dev.get("guard_label") or "Nest Guard").strip() or "Nest Guard"
    serial = str(dev.get("serial_number") or dev.get("node_id") or "NEST-GUARD").strip()
    fw = str(dev.get("sw_version") or "1.0").strip()

    return {
        "name": label,
        "serial": serial,
        "firmware": fw,
        "current_state": current_state,
        "target_state": target_state,
        "status_fault": 0 if (online and not blocking) else 1,
        "status_tampered": 1 if tampered else 0,
        "motion_detected": bool(status.get("ambient_motion_detected")),
        "home_motion_enabled": bool(opts.get("home_motion_enabled", False)),
        "glass_break_enabled": bool(opts.get("away_glass_break_enabled", True)),
        "battery_level": bat_pct,
        "charging_state": charging_state,
        "status_low_battery": low_battery,
    }


def _estimate_detect_battery_pct(detect: dict[str, Any]) -> int:
    health = str(detect.get("battery_health") or detect.get("battery_status") or "OK").upper()
    degraded = bool(detect.get("battery_degraded"))
    if health in ("CRITICAL", "VERY_LOW"):
        return 10
    if health in ("LOW", "DEGRADED") or degraded:
        return 25
    volt = detect.get("battery_voltage_v")
    if isinstance(volt, (int, float)) and volt > 0:
        pct = int(round(((float(volt) - 2.4) / 0.7) * 100.0))
        return max(15, min(100, pct))
    return 100


def map_detect_to_homekit(detect: dict[str, Any]) -> dict[str, Any]:
    """Map one normalized Nest Detect dict into HomeKit sensor & control values."""
    node_id = str(detect.get("node_id") or "").lower().strip()
    placement = str(detect.get("placement") or "DOOR").upper()
    name = str(detect.get("fixture_label") or detect.get("where_label") or f"Nest Detect {node_id[-4:]}").strip()
    serial = str(detect.get("serial_number") or node_id or "NEST-DETECT").strip()
    fw = str(detect.get("sw_version") or "1.3").strip()

    open_state = str(detect.get("open_close_state") or "UNKNOWN").upper()
    contact_state = 1 if open_state == "OPEN" else 0
    tampered = 1 if str(detect.get("tamper_state") or "CLEAR").upper() == "TAMPERED" else 0
    online = bool(detect.get("online"))
    motion_detected = bool(detect.get("motion_detected"))
    health = str(detect.get("battery_health") or detect.get("battery_status") or "OK").upper()
    low_battery = 1 if (health != "OK" or bool(detect.get("battery_degraded"))) else 0

    pl_mode = str(detect.get("pathlight_mode") or "LOW").upper()
    pl_pct = _PATHLIGHT_MODE_TO_PCT.get(pl_mode, 33)
    chime_mode = str(detect.get("chime_mode") or "SINGLE").upper()

    return {
        "node_id": node_id,
        "name": name,
        "serial": serial,
        "firmware": fw,
        "placement": placement,
        "has_contact_sensor": placement in ("DOOR", "WINDOW"),
        "contact_state": contact_state,
        "motion_detected": motion_detected,
        "status_active": online,
        "status_tampered": tampered,
        "pathlight_on": pl_pct > 0,
        "pathlight_brightness": pl_pct,
        "quiet_open_enabled": bool(detect.get("quiet_open_enabled", True)),
        "chime_enabled": chime_mode != "OFF",
        "motion_enabled": bool(detect.get("motion_enabled", True)),
        "battery_level": _estimate_detect_battery_pct(detect),
        "charging_state": HAP_BATTERY_NOT_CHARGEABLE,
        "status_low_battery": low_battery,
    }


def hap_target_state_to_arm_mode(target_state: int) -> int | None:
    """Convert HomeKit SecuritySystemTargetState to Guard wire arm mode (1/2/3)."""
    if target_state == HAP_SEC_DISARMED:
        return 1  # DISARMED
    if target_state in (HAP_SEC_STAY_ARM, HAP_SEC_NIGHT_ARM):
        return 2  # HOME_AND_GUARDING
    if target_state == HAP_SEC_AWAY_ARM:
        return 3  # AWAY_AND_GUARDING
    return None


def deterministic_aid(key: str) -> int:
    """Generate a stable HAP Accessory ID (10..2^31-1) from a device node ID."""
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    val = int.from_bytes(digest[:4], "big") & 0x7FFFFFFF
    return max(10, val)


if HAP_AVAILABLE:

    class NestGuardHomeKitAccessory(Accessory):  # type: ignore[misc]
        """HomeKit SecuritySystem + MotionSensor + Guard option switches + BatteryService."""

        category = CATEGORY_ALARM_SYSTEM

        def __init__(
            self,
            driver: Any,
            display_name: str,
            aid: int,
            on_target_state: Any,
            on_guard_option: Any,
            initial: dict[str, Any],
        ):
            super().__init__(driver, display_name, aid=aid)
            self._on_target_state = on_target_state
            self._on_guard_option = on_guard_option
            self.set_info_service(
                firmware_revision=initial["firmware"],
                manufacturer="Nest",
                model="Nest Guard",
                serial_number=initial["serial"],
            )

            sec = self.add_preload_service(
                "SecuritySystem",
                chars=["SecuritySystemCurrentState", "SecuritySystemTargetState", "StatusFault", "StatusTampered", "Name"],
            )
            sec.configure_char("Name", value=display_name)
            self._cur_state = sec.configure_char("SecuritySystemCurrentState", value=initial["current_state"])
            self._tgt_state = sec.configure_char(
                "SecuritySystemTargetState",
                value=initial["target_state"],
                setter_callback=self._handle_target_state,
            )
            self._fault = sec.configure_char("StatusFault", value=initial["status_fault"])
            self._tampered = sec.configure_char("StatusTampered", value=initial["status_tampered"])

            mot = self.add_preload_service("MotionSensor", chars=["Name"])
            mot.configure_char("Name", value="Guard Motion")
            self._motion = mot.configure_char("MotionDetected", value=initial["motion_detected"])

            sw_home_mot = self.add_preload_service("Switch", chars=["Name"], unique_id="guard_home_motion")
            sw_home_mot.configure_char("Name", value="Home Motion")
            self._home_motion_sw = sw_home_mot.configure_char(
                "On",
                value=initial["home_motion_enabled"],
                setter_callback=lambda val: self._on_guard_option("home_motion_enabled", bool(val)),
            )

            sw_glass = self.add_preload_service("Switch", chars=["Name"], unique_id="guard_glass_break")
            sw_glass.configure_char("Name", value="Glass Break")
            self._glass_break_sw = sw_glass.configure_char(
                "On",
                value=initial["glass_break_enabled"],
                setter_callback=lambda val: self._on_guard_option("away_glass_break_enabled", bool(val)),
            )

            bat = self.add_preload_service("BatteryService")
            self._bat_level = bat.configure_char("BatteryLevel", value=initial["battery_level"])
            self._bat_charging = bat.configure_char("ChargingState", value=initial["charging_state"])
            self._bat_low = bat.configure_char("StatusLowBattery", value=initial["status_low_battery"])

        def _handle_target_state(self, value: int) -> None:
            self._on_target_state(int(value))

        def apply_state(self, mapped: dict[str, Any]) -> None:
            for char, key in (
                (self._cur_state, "current_state"),
                (self._tgt_state, "target_state"),
                (self._fault, "status_fault"),
                (self._tampered, "status_tampered"),
                (self._motion, "motion_detected"),
                (self._home_motion_sw, "home_motion_enabled"),
                (self._glass_break_sw, "glass_break_enabled"),
                (self._bat_level, "battery_level"),
                (self._bat_charging, "charging_state"),
                (self._bat_low, "status_low_battery"),
            ):
                val = mapped[key]
                if char.value != val:
                    char.set_value(val)

    class NestDetectHomeKitAccessory(Accessory):  # type: ignore[misc]
        """HomeKit ContactSensor + MotionSensor + Pathlight dimmer + switches + BatteryService."""

        category = CATEGORY_SENSOR

        def __init__(self, driver: Any, display_name: str, aid: int, on_detect_update: Any, initial: dict[str, Any]):
            super().__init__(driver, display_name, aid=aid)
            self._node_id = initial["node_id"]
            self._on_detect_update = on_detect_update
            self._last_nonzero_pl_pct = max(33, int(initial["pathlight_brightness"] or 33))
            self.set_info_service(
                firmware_revision=initial["firmware"],
                manufacturer="Nest",
                model=f"Nest Detect ({initial['placement'].title()})",
                serial_number=initial["serial"],
            )

            self._contact = None
            self._contact_active = None
            self._contact_tampered = None
            self._contact_low_bat = None
            self._quiet_open_sw = None
            self._chime_sw = None

            if initial["has_contact_sensor"]:
                cs = self.add_preload_service(
                    "ContactSensor",
                    chars=["ContactSensorState", "StatusActive", "StatusTampered", "StatusLowBattery", "Name"],
                )
                cs.configure_char("Name", value=display_name)
                self._contact = cs.configure_char("ContactSensorState", value=initial["contact_state"])
                self._contact_active = cs.configure_char("StatusActive", value=initial["status_active"])
                self._contact_tampered = cs.configure_char("StatusTampered", value=initial["status_tampered"])
                self._contact_low_bat = cs.configure_char("StatusLowBattery", value=initial["status_low_battery"])

            ms = self.add_preload_service(
                "MotionSensor",
                chars=["MotionDetected", "StatusActive", "StatusTampered", "StatusLowBattery", "Name"],
            )
            ms.configure_char("Name", value=f"{display_name} Motion")
            self._motion = ms.configure_char("MotionDetected", value=initial["motion_detected"])
            self._motion_active = ms.configure_char("StatusActive", value=initial["status_active"])
            self._motion_tampered = ms.configure_char("StatusTampered", value=initial["status_tampered"])
            self._motion_low_bat = ms.configure_char("StatusLowBattery", value=initial["status_low_battery"])

            # Pathlight as native HomeKit dimmable Lightbulb (Off / Low / Medium / High)
            pl = self.add_preload_service("Lightbulb", chars=["On", "Brightness", "Name"], unique_id="pathlight")
            pl.configure_char("Name", value=f"{display_name} Pathlight")
            self._pl_on = pl.configure_char(
                "On",
                value=initial["pathlight_on"],
                setter_callback=self._handle_pathlight_on,
            )
            self._pl_brightness = pl.configure_char(
                "Brightness",
                value=initial["pathlight_brightness"],
                setter_callback=self._handle_pathlight_brightness,
            )

            if initial["has_contact_sensor"]:
                sw_qo = self.add_preload_service("Switch", chars=["Name"], unique_id="quiet_open")
                sw_qo.configure_char("Name", value="Quiet Open")
                self._quiet_open_sw = sw_qo.configure_char(
                    "On",
                    value=initial["quiet_open_enabled"],
                    setter_callback=lambda val: self._on_detect_update(self._node_id, {"quiet_open_enabled": bool(val)}),
                )

                sw_chime = self.add_preload_service("Switch", chars=["Name"], unique_id="open_chime")
                sw_chime.configure_char("Name", value="Open Chime")
                self._chime_sw = sw_chime.configure_char(
                    "On",
                    value=initial["chime_enabled"],
                    setter_callback=lambda val: self._on_detect_update(
                        self._node_id,
                        {"chime_mode": "SINGLE" if bool(val) else "OFF", "chime_sound": 1 if bool(val) else 0},
                    ),
                )

            sw_mot = self.add_preload_service("Switch", chars=["Name"], unique_id="motion_enabled")
            sw_mot.configure_char("Name", value="Motion Sensor")
            self._motion_en_sw = sw_mot.configure_char(
                "On",
                value=initial["motion_enabled"],
                setter_callback=lambda val: self._on_detect_update(self._node_id, {"motion_enabled": bool(val)}),
            )

            bat = self.add_preload_service("BatteryService")
            self._bat_level = bat.configure_char("BatteryLevel", value=initial["battery_level"])
            self._bat_charging = bat.configure_char("ChargingState", value=initial["charging_state"])
            self._bat_low = bat.configure_char("StatusLowBattery", value=initial["status_low_battery"])

        def _handle_pathlight_on(self, value: Any) -> None:
            on = bool(value)
            if not on:
                self._on_detect_update(self._node_id, {"pathlight_mode": "OFF", "pathlight_brightness": 1})
            else:
                mode, wire = pathlight_pct_to_mode(self._last_nonzero_pl_pct)
                self._on_detect_update(self._node_id, {"pathlight_mode": mode, "pathlight_brightness": wire})

        def _handle_pathlight_brightness(self, value: Any) -> None:
            pct = int(value)
            if pct > 0:
                self._last_nonzero_pl_pct = pct
            mode, wire = pathlight_pct_to_mode(pct)
            self._on_detect_update(self._node_id, {"pathlight_mode": mode, "pathlight_brightness": wire})

        def apply_state(self, mapped: dict[str, Any]) -> None:
            if mapped["pathlight_brightness"] > 0:
                self._last_nonzero_pl_pct = mapped["pathlight_brightness"]
            pairs: list[tuple[Any, Any]] = [
                (self._motion, mapped["motion_detected"]),
                (self._motion_active, mapped["status_active"]),
                (self._motion_tampered, mapped["status_tampered"]),
                (self._motion_low_bat, mapped["status_low_battery"]),
                (self._pl_on, mapped["pathlight_on"]),
                (self._pl_brightness, mapped["pathlight_brightness"]),
                (self._motion_en_sw, mapped["motion_enabled"]),
                (self._bat_level, mapped["battery_level"]),
                (self._bat_charging, mapped["charging_state"]),
                (self._bat_low, mapped["status_low_battery"]),
            ]
            if self._contact is not None:
                pairs.extend(
                    [
                        (self._contact, mapped["contact_state"]),
                        (self._contact_active, mapped["status_active"]),
                        (self._contact_tampered, mapped["status_tampered"]),
                        (self._contact_low_bat, mapped["status_low_battery"]),
                        (self._quiet_open_sw, mapped["quiet_open_enabled"]),
                        (self._chime_sw, mapped["chime_enabled"]),
                    ]
                )
            for char, val in pairs:
                if char is not None and char.value != val:
                    char.set_value(val)


class HomeKitBridge:
    """Optional local Apple HomeKit (HAP) bridge embedded in `wyse_guard_api.py`."""

    def __init__(
        self,
        ctx: Any,
        api_mod: Any,
        config_file: Path = DEFAULT_HOMEKIT_CONFIG_FILE,
        state_file: Path = DEFAULT_HOMEKIT_STATE_FILE,
        *,
        enabled: bool | None = None,
        port: int | None = None,
        bind_address: str | None = None,
        allow_disarm: bool | None = None,
    ):
        self.ctx = ctx
        self.api = api_mod
        self.config_file = config_file
        self.state_file = state_file
        self.enabled = _env_truthy("NSR_HOMEKIT_ENABLED", False) if enabled is None else bool(enabled)
        self.port = int(port or os.environ.get("NSR_HOMEKIT_PORT") or DEFAULT_HOMEKIT_PORT)
        self.bind_address = (bind_address or os.environ.get("NSR_HOMEKIT_BIND") or "").strip() or None
        self.allow_disarm = (
            _env_truthy("NSR_HOMEKIT_ALLOW_DISARM", True) if allow_disarm is None else bool(allow_disarm)
        )
        self._lock = threading.RLock()
        self._driver: Any = None
        self._bridge: Any = None
        self._guard_acc: Any = None
        self._detect_accs: dict[str, Any] = {}
        self._thread: threading.Thread | None = None
        self._running = False
        self._last_error: str | None = None
        self._config = self._load_or_init_config()

        if self.enabled:
            self.start()

    def _load_or_init_config(self) -> dict[str, Any]:
        env_pin = (os.environ.get("NSR_HOMEKIT_PIN") or "").strip()
        env_name = (os.environ.get("NSR_HOMEKIT_NAME") or "").strip()
        cfg: dict[str, Any] = {}
        if self.config_file.exists():
            try:
                loaded = json.loads(self.config_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cfg = loaded
            except Exception:
                cfg = {}

        changed = False
        if env_pin and is_valid_setup_code(env_pin):
            if cfg.get("setup_code") != env_pin:
                cfg["setup_code"] = env_pin
                changed = True
        elif not is_valid_setup_code(str(cfg.get("setup_code") or "")):
            cfg["setup_code"] = generate_setup_code()
            changed = True

        setup_id = str(cfg.get("setup_id") or "").upper()
        if len(re.sub(r"[^0-9A-Z]", "", setup_id)) != 4:
            cfg["setup_id"] = generate_setup_id()
            changed = True

        bridge_name = env_name or str(cfg.get("bridge_name") or DEFAULT_BRIDGE_NAME).strip() or DEFAULT_BRIDGE_NAME
        if cfg.get("bridge_name") != bridge_name:
            cfg["bridge_name"] = bridge_name
            changed = True

        if changed and self.enabled:
            try:
                _atomic_write_json(self.config_file, cfg, mode=0o600)
            except Exception as exc:
                self._last_error = f"Failed to persist HomeKit config: {exc}"
        return cfg

    @property
    def setup_code(self) -> str:
        return str(self._config["setup_code"])

    @property
    def setup_id(self) -> str:
        return str(self._config["setup_id"])

    @property
    def bridge_name(self) -> str:
        return str(self._config.get("bridge_name") or DEFAULT_BRIDGE_NAME)

    @property
    def setup_uri(self) -> str:
        return build_homekit_setup_uri(self.setup_code, self.setup_id, category=CATEGORY_BRIDGE)

    def _is_paired(self) -> bool:
        if self._driver is not None:
            try:
                return bool(getattr(self._driver.state, "paired", False))
            except Exception:
                pass
        if self.state_file.exists():
            try:
                raw = json.loads(self.state_file.read_text(encoding="utf-8"))
                clients = raw.get("paired_clients")
                return bool(isinstance(clients, dict) and len(clients) > 0)
            except Exception:
                return False
        return False

    def start(self) -> bool:
        """Start the HAP-python AccessoryDriver in a background thread."""
        with self._lock:
            if self._running:
                return True
            if not self.enabled:
                return False
            if not HAP_AVAILABLE:
                self._last_error = (
                    "HAP-python is not installed. Run: pip3 install HAP-python[QRCode]"
                )
                print(f"[wyse-homekit] {self._last_error}", flush=True)
                return False

            try:
                _atomic_write_json(self.config_file, self._config, mode=0o600)
                self.state_file.parent.mkdir(parents=True, exist_ok=True)
                bind_ip = self.bind_address or _detect_lan_ip()
                driver = AccessoryDriver(
                    port=self.port,
                    address=bind_ip,
                    persist_file=str(self.state_file),
                    pincode=self.setup_code.encode("ascii"),
                )
                try:
                    driver.state.setup_id = self.setup_id
                except Exception:
                    pass
                if self.state_file.exists():
                    try:
                        os.chmod(self.state_file, 0o600)
                    except OSError:
                        pass

                bridge = Bridge(driver, self.bridge_name)
                bridge.set_info_service(
                    firmware_revision="1.1.0",
                    manufacturer="Nest Secure Resurrection",
                    model="NSR-HomeKit-Bridge",
                    serial_number=f"NSR-{self.setup_id}",
                )

                initial_status = self.ctx.get_normalized_status(ingest_history=False)
                guard_mapped = map_guard_status_to_homekit(initial_status)
                guard_acc = NestGuardHomeKitAccessory(
                    driver,
                    guard_mapped["name"],
                    aid=2,
                    on_target_state=self._handle_homekit_security_command,
                    on_guard_option=self._handle_homekit_guard_option,
                    initial=guard_mapped,
                )
                bridge.add_accessory(guard_acc)

                detect_accs: dict[str, Any] = {}
                for det in initial_status.get("detects") or []:
                    dm = map_detect_to_homekit(det)
                    nid = dm["node_id"]
                    if not nid:
                        continue
                    acc = NestDetectHomeKitAccessory(
                        driver,
                        dm["name"],
                        aid=deterministic_aid(f"detect:{nid}"),
                        on_detect_update=self._handle_homekit_detect_update,
                        initial=dm,
                    )
                    bridge.add_accessory(acc)
                    detect_accs[nid] = acc

                driver.add_accessory(bridge)
                self._driver = driver
                self._bridge = bridge
                self._guard_acc = guard_acc
                self._detect_accs = detect_accs
                self._last_error = None
                self._running = True

                t = threading.Thread(target=self._run_driver, name="wyse-homekit", daemon=True)
                self._thread = t
                t.start()
                print(
                    f"[wyse-homekit] Apple HomeKit bridge started on "
                    f"{bind_ip or '0.0.0.0'}:{self.port} "
                    f"(setup_code={self.setup_code}, setup_uri={self.setup_uri}, "
                    f"accessories={1 + len(detect_accs)})",
                    flush=True,
                )
                return True
            except Exception as exc:
                self._last_error = f"HomeKit bridge failed to start: {exc}"
                self._running = False
                print(f"[wyse-homekit] {self._last_error}", flush=True)
                return False

    def _run_driver(self) -> None:
        try:
            if self._driver is not None:
                self._driver.start()
        except Exception as exc:
            with self._lock:
                self._last_error = f"HomeKit bridge stopped: {exc}"
                self._running = False
            print(f"[wyse-homekit] {self._last_error}", flush=True)

    def stop(self) -> None:
        with self._lock:
            drv = self._driver
            self._running = False
            self._driver = None
            self._bridge = None
            self._guard_acc = None
            self._detect_accs = {}
        if drv is not None:
            try:
                drv.stop()
            except Exception:
                pass

    def _resolve_owner_user_id(self) -> str:
        """Pick an active owner/resident user_id for HomeKit-authenticated commands."""
        try:
            with self.ctx._settings_lock:
                raw = self.api.load_settings_raw(self.ctx.settings_file)
            users = self.api._normalize_users_from_settings(raw)
            for u in users:
                if u.get("enabled") and u.get("role") == "owner" and u.get("user_id"):
                    return str(u["user_id"])
            for u in users:
                if u.get("enabled") and u.get("user_id"):
                    return str(u["user_id"])
        except Exception:
            pass
        return "0000000000000001"

    def _handle_homekit_security_command(self, target_state: int) -> None:
        """Dispatch arm/disarm from Apple Home / Siri into the Guard command queue."""
        mode_val = hap_target_state_to_arm_mode(target_state)
        if mode_val is None:
            return
        if mode_val == 1 and not self.allow_disarm:
            print("[wyse-homekit] Disarm blocked because NSR_HOMEKIT_ALLOW_DISARM=0", flush=True)
            try:
                self.update_state(self.ctx.get_normalized_status(ingest_history=False))
            except Exception:
                pass
            return

        def _dispatch() -> None:
            try:
                uid = self._resolve_owner_user_id()
                args_hex = self.api._build_arm_command_args_hex(mode_val, uid)
                with self.ctx._cmd_lock:
                    res = self.api.dispatch_guard_command(
                        self.ctx.command_file,
                        self.ctx.command_result_file,
                        profile_id="0x235a0303",
                        command_type=1,
                        schema_version=5,
                        args_tlv_hex=args_hex,
                        timeout_s=12.0,
                    )
                print(
                    f"[wyse-homekit] security command mode={mode_val} ok={res.get('ok')} "
                    f"detail={res.get('detail') or res.get('error') or ''}",
                    flush=True,
                )
                try:
                    self.update_state(self.ctx.get_normalized_status(ingest_history=False))
                except Exception:
                    pass
            except Exception as exc:
                print(f"[wyse-homekit] security command failed: {exc}", flush=True)
                try:
                    self.update_state(self.ctx.get_normalized_status(ingest_history=False))
                except Exception:
                    pass

        threading.Thread(target=_dispatch, name="wyse-homekit-cmd", daemon=True).start()

    def _handle_homekit_guard_option(self, option_key: str, value: bool) -> None:
        """Toggle a Guard hardware option from an Apple Home switch."""
        def _apply() -> None:
            try:
                with self.ctx._settings_lock:
                    raw = self.api.load_settings_raw(self.ctx.settings_file)
                    users = self.api._normalize_users_from_settings(raw)
                    opts = self.api.normalize_guard_options(raw)
                    opts[option_key] = bool(value)
                    self.api.save_settings_with_users(self.ctx.settings_file, users, guard_options=opts)
                print(f"[wyse-homekit] guard option {option_key}={value}", flush=True)
                self.update_state(self.ctx.get_normalized_status(ingest_history=False))
            except Exception as exc:
                print(f"[wyse-homekit] guard option update failed: {exc}", flush=True)

        threading.Thread(target=_apply, name="wyse-homekit-opt", daemon=True).start()

    def _handle_homekit_detect_update(self, node_id: str, patch: dict[str, Any]) -> None:
        """Update a Detect's Pathlight, Quiet Open, Open Chime, or Motion switch from Apple Home."""
        nid = (node_id or "").lower().strip()
        if not nid:
            return

        def _apply() -> None:
            try:
                with self.ctx._settings_lock:
                    raw = self.api.load_settings_raw(self.ctx.settings_file)
                    users = self.api._normalize_users_from_settings(raw)
                    raw_detects = raw.get("detects") if isinstance(raw.get("detects"), list) else []
                    detects = self.api._normalize_detects_from_settings(raw)
                    cur_entry = next((d for d in detects if d["node_id"] == nid), None)
                    if cur_entry is None:
                        return
                    merged = {**cur_entry, **patch, "node_id": nid}
                    normalized = self.api.normalize_detect_entry(merged)
                    # Preserve any extra experimental keys present on the raw JSON entry
                    raw_match = next(
                        (r for r in raw_detects if isinstance(r, dict) and str(r.get("node_id") or "").lower() == nid),
                        None,
                    )
                    if isinstance(raw_match, dict):
                        for k, v in raw_match.items():
                            if k not in normalized:
                                normalized[k] = v
                    updated_list = [normalized if d["node_id"] == nid else d for d in detects]
                    self.api.save_settings_with_users(self.ctx.settings_file, users, detects=updated_list)
                print(f"[wyse-homekit] detect {nid} updated {patch}", flush=True)
                self.update_state(self.ctx.get_normalized_status(ingest_history=False))
            except Exception as exc:
                print(f"[wyse-homekit] detect update failed: {exc}", flush=True)

        threading.Thread(target=_apply, name="wyse-homekit-det", daemon=True).start()

    def update_state(self, status: dict[str, Any]) -> None:
        """Push live Guard & Detect updates to all HomeKit clients immediately."""
        with self._lock:
            if not self._running or self._guard_acc is None:
                return
            try:
                guard_mapped = map_guard_status_to_homekit(status)
                self._guard_acc.apply_state(guard_mapped)
                for det in status.get("detects") or []:
                    dm = map_detect_to_homekit(det)
                    nid = dm["node_id"]
                    acc = self._detect_accs.get(nid)
                    if acc is not None:
                        acc.apply_state(dm)
                    elif nid and self._bridge is not None and self._driver is not None:
                        new_acc = NestDetectHomeKitAccessory(
                            self._driver,
                            dm["name"],
                            aid=deterministic_aid(f"detect:{nid}"),
                            on_detect_update=self._handle_homekit_detect_update,
                            initial=dm,
                        )
                        self._bridge.add_accessory(new_acc)
                        self._detect_accs[nid] = new_acc
                        try:
                            self._driver.config_changed()
                        except Exception:
                            pass
            except Exception as exc:
                print(f"[wyse-homekit] update_state error: {exc}", flush=True)

    def reset_pairing(self) -> dict[str, Any]:
        """Clear saved HomeKit pairings and rotate the setup code so Apple Home can re-pair."""
        with self._lock:
            was_running = self._running
            if was_running:
                self.stop()
            try:
                if self.state_file.exists():
                    self.state_file.unlink()
            except OSError:
                pass
            self._config["setup_code"] = generate_setup_code()
            self._config["setup_id"] = generate_setup_id()
            try:
                _atomic_write_json(self.config_file, self._config, mode=0o600)
            except Exception as exc:
                self._last_error = f"Failed to save rotated HomeKit config: {exc}"
            if self.enabled:
                self.start()
            return self.status_payload()

    def status_payload(self, status: dict[str, Any] | None = None) -> dict[str, Any]:
        """Build JSON response for `GET /api/v1/homekit/status`."""
        cur = status
        if cur is None:
            try:
                cur = self.ctx.get_normalized_status(ingest_history=False)
            except Exception:
                cur = {}
        guard_mapped = map_guard_status_to_homekit(cur)
        accessories: list[dict[str, Any]] = [
            {
                "kind": "guard",
                "name": guard_mapped["name"],
                "services": [
                    "SecuritySystem",
                    "MotionSensor",
                    "Home Motion Switch",
                    "Glass Break Switch",
                    "BatteryService",
                ],
            }
        ]
        for det in cur.get("detects") or []:
            dm = map_detect_to_homekit(det)
            svcs = ["MotionSensor", "Pathlight Lightbulb", "Motion Sensor Switch", "BatteryService"]
            if dm["has_contact_sensor"]:
                svcs = [
                    "ContactSensor",
                    "MotionSensor",
                    "Pathlight Lightbulb",
                    "Quiet Open Switch",
                    "Open Chime Switch",
                    "Motion Sensor Switch",
                    "BatteryService",
                ]
            accessories.append(
                {
                    "kind": "detect",
                    "node_id": dm["node_id"],
                    "name": dm["name"],
                    "placement": dm["placement"],
                    "services": svcs,
                }
            )
        return {
            "enabled": self.enabled,
            "running": self._running,
            "hap_available": HAP_AVAILABLE,
            "paired": self._is_paired(),
            "allow_disarm": self.allow_disarm,
            "bridge_name": self.bridge_name,
            "port": self.port,
            "setup_code": self.setup_code if self.enabled else None,
            "setup_id": self.setup_id if self.enabled else None,
            "setup_uri": self.setup_uri if self.enabled else None,
            "error": self._last_error,
            "accessories": accessories,
        }
