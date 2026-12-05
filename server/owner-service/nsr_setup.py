#!/usr/bin/env python3
"""Backend for the browser Setup Wizard (`/api/v1/setup/*`).

What it lets the Setup Portal do without a terminal:

1. **Find the Guard** — sweep the local /24 for hosts answering on Weave port
   11095 and ask each one to identify itself (an unsecured Weave IdentifyRequest,
   the same one the Nest app sent during pairing). That returns the Guard's
   Node ID and Fabric ID, so nobody has to copy 16-hex strings by hand.
2. **Verify with the Entry Key** — open an authenticated PASE session over Wi-Fi
   and read the Fabric ID from the device itself (creating a local fabric on a
   freshly reset Guard).
3. **Configure** — generate the local PKI, stage certificates, and write the
   `runtime.json` files the role containers are waiting for (see
   `nsr_role_runner.py`).
4. **Enrol** — run `guard_enroll.py` with the Entry Key.
5. **Status chain** — report each link between "installed" and "Guard online"
   with a plain-language fix for whichever one is broken.

Steps 3 and 4 need the Docker Compose install (`NSR_RUNTIME=compose`), where the
service containers are supervised by `nsr_role_runner.py`. On a classic
`setup.sh` install the wizard still offers discovery and the status chain.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from http import HTTPStatus
import importlib.util
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Iterable, Iterator
from urllib.parse import parse_qs, urlparse

WEAVE_PORT = 11095
ANY_NODE_ID = 0xFFFFFFFFFFFFFFFF
PROFILE_DEVICE_DESCRIPTION = 0x0000000E
MSG_IDENTIFY_REQUEST = 1
MSG_IDENTIFY_RESPONSE = 2
NEST_VENDOR_ID = 0x235A
SERVICE_ID = "18b4300100000001"
DEFAULT_DATA_DIR = Path("/var/lib/nest-guard-controller")
DEFAULT_INSTALL_DIR = Path("/opt/nest-guard-enrollment")
SERVICE_BINARY = "/usr/local/bin/owner-service-v2"

ENDPOINTS = {
    "directory": "18b4300200000001",
    "tunnel": "18b4300200000011",
    "router": "18b4300200000012",
    "pairing": "18b4300200000010",
    "wdm": "18b4300200000003",
    "timesync": "18b4300200000005",
}

_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_CODE_RE = re.compile(r"^[A-Za-z0-9]{6}$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")


class SetupError(Exception):
    """A failure the wizard can show to a person: what happened and what to try."""

    def __init__(self, code: str, message: str, *, hint: str = "", status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.status = int(status)

    def payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": False, "code": self.code, "error": self.message}
        if self.hint:
            out["hint"] = self.hint
        return out


# ───────────────────────── Capabilities, redaction & diagnostics ─────────────────────────

_LOG_SEQ = itertools.count(1)

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL), "[REDACTED_KEY]"),
    (re.compile(r"(?i)\b(authorization\s*:\s*(?:(?:bearer|basic|token)\s+)?|bearer\s+)([^\s,;\"']+)"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)([#?&](?:api_token|access_token|refresh_token|pairing_token|token|"
            r"wifi_password|wifi_pass|password|passphrase|psk|master_pin|current_pin|new_pin|pin|"
            r"passcode|entry_key|pairing_code|setup_code|fabric_secret_hex|fabric_secret|secret)=)([^&\s#\"']+)"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(--(?:pairing-code|entry-key|wifi-password|password|master-pin|pin|"
            r"access-token|pairing-token|api-token|token|fabric-secret|secret)(?:=|\s+))([^\s\"']+|\"[^\"]*\"|'[^']*')"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r'(?i)(["\']?(?:api_token|access_token|refresh_token|pairing_token|token|client_secret|'
            r'master_pin|current_pin|new_pin|pin|passcode|wifi_password|wifi_pass|password|passphrase|psk|'
            r'entry_key|pairing_code|setup_code|fabric_secret_hex|fabric_secret|service_secret|'
            r'private_key|secret_key|secret)["\']?\s*[:=]\s*)(?:"[^"]*"|\'[^\']*\'|[^\s,}\]]+)'
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "[REDACTED_HEX]"),
)


def _env_truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def is_homekit_supported() -> bool:
    """Return True when HAP-python (`pyhap`) is importable."""
    try:
        return importlib.util.find_spec("pyhap") is not None
    except (ImportError, ValueError):
        return False


def is_ble_available() -> bool:
    """Return True when `bleak` is importable on this server host/container."""
    try:
        return importlib.util.find_spec("bleak") is not None
    except (ImportError, ValueError):
        return False


def sanitize_log_text(text: Any, *, extra_secrets: Iterable[str] = ()) -> str:
    """Aggressively scrub tokens, PINs, Wi-Fi passwords, Entry Keys, and hex secrets from logs."""
    out = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", str(text or "")).strip()
    if not out:
        return ""
    for secret in extra_secrets:
        s = str(secret or "").strip()
        if len(s) >= 6 and s in out:
            out = out.replace(s, "[REDACTED]")
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    out = re.sub(r"\s+", " ", out).strip()
    if len(out) > 500:
        out = out[:497] + "..."
    return out


class DiagnosticLogBuffer:
    """Thread-safe ring buffer of sanitized diagnostic events for the Setup Portal drawer."""

    def __init__(self, maxlen: int = 200):
        self._lock = threading.Lock()
        self._entries: deque[tuple[int, dict[str, str]]] = deque(maxlen=max(10, int(maxlen)))

    def record(
        self,
        level: str,
        source: str,
        message: str,
        *,
        code: str = "",
        extra_secrets: Iterable[str] = (),
    ) -> dict[str, str]:
        lvl = str(level or "info").strip().lower()
        if lvl not in ("info", "warn", "error"):
            lvl = "info"
        src = str(source or "setup").strip().lower()[:24] or "setup"
        clean_msg = sanitize_log_text(message, extra_secrets=extra_secrets)
        entry = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": lvl,
            "source": src,
            "code": str(code or "").strip()[:48],
            "message": clean_msg,
        }
        seq = next(_LOG_SEQ)
        with self._lock:
            self._entries.append((seq, entry))
        return dict(entry)

    def _raw_items(self) -> list[tuple[int, dict[str, str]]]:
        with self._lock:
            return list(self._entries)

    def entries(
        self,
        *,
        limit: int = 100,
        extra_secrets: Iterable[str] = (),
        extra_buffers: Iterable["DiagnosticLogBuffer"] = (),
    ) -> list[dict[str, str]]:
        lim = max(1, min(int(limit), 200))
        seen_ids: set[int] = {id(self)}
        combined: list[tuple[int, dict[str, str]]] = self._raw_items()
        for buf in extra_buffers:
            if buf is None or id(buf) in seen_ids:
                continue
            seen_ids.add(id(buf))
            combined.extend(buf._raw_items())
        combined.sort(key=lambda item: item[0])
        tail = combined[-lim:]
        secrets_tuple = tuple(s for s in extra_secrets if s)
        out: list[dict[str, str]] = []
        for _seq, item in tail:
            msg = item["message"]
            if secrets_tuple:
                msg = sanitize_log_text(msg, extra_secrets=secrets_tuple)
            out.append({**item, "message": msg})
        return out


def compact_guard_status(
    normalized: dict[str, Any] | None = None,
    settings_data: dict[str, Any] | None = None,
    *,
    guard_online: bool | None = None,
) -> dict[str, Any]:
    """Build the compact Guard & Detect summary embedded in `GET /api/v1/setup/state`."""
    cfg = settings_data if isinstance(settings_data, dict) else {}
    norm = normalized if isinstance(normalized, dict) else None
    if norm is not None:
        power = norm.get("power") if isinstance(norm.get("power"), dict) else {}
        device = norm.get("device") if isinstance(norm.get("device"), dict) else {}
        raw_detects = norm.get("detects") if isinstance(norm.get("detects"), list) else []
        detects = [
            {
                "node_id": str(d.get("node_id") or "").lower(),
                "fixture_label": str(d.get("fixture_label") or "Nest Detect"),
                "where_label": str(d.get("where_label") or ""),
                "placement": str(d.get("placement") or "DOOR"),
                "online": bool(d.get("online", False)),
                "open_close_state": str(d.get("open_close_state") or "UNKNOWN"),
                "battery_health": str(d.get("battery_health") or "OK"),
            }
            for d in raw_detects
            if isinstance(d, dict) and d.get("node_id")
        ]
        ac_val = power.get("ac_present")
        bat_val = power.get("battery_pct")
        return {
            "online": bool(norm.get("online", False)) if guard_online is None else bool(guard_online),
            "arm_mode": str(norm.get("arm_mode") or "DISARMED"),
            "arm_state": str(norm.get("arm_state") or "DISARMED"),
            "guard_label": str(device.get("guard_label") or cfg.get("guard_label") or "Nest Guard").strip() or "Nest Guard",
            "ac_present": ac_val if isinstance(ac_val, bool) else None,
            "battery_pct": bat_val if isinstance(bat_val, int) and not isinstance(bat_val, bool) else None,
            "detects": detects,
        }

    raw_cfg_detects = cfg.get("detects") if isinstance(cfg.get("detects"), list) else []
    detects = [
        {
            "node_id": str(d.get("node_id") or "").lower(),
            "fixture_label": str(d.get("fixture_label") or "Nest Detect"),
            "where_label": str(d.get("where_label") or ""),
            "placement": str(d.get("placement") or "DOOR"),
            "online": False,
            "open_close_state": "UNKNOWN",
            "battery_health": "OK",
        }
        for d in raw_cfg_detects
        if isinstance(d, dict) and d.get("node_id")
    ]
    return {
        "online": bool(guard_online) if guard_online is not None else False,
        "arm_mode": "DISARMED",
        "arm_state": "DISARMED",
        "guard_label": str(cfg.get("guard_label") or "Nest Guard").strip() or "Nest Guard",
        "ac_present": None,
        "battery_pct": None,
        "detects": detects,
    }


def _parse_probe_override(raw: str) -> tuple[str, int] | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.startswith("[") and "]:" in text:
        host, _, port_s = text[1:].partition("]:")
    elif ":" in text:
        host, _, port_s = text.rpartition(":")
    else:
        return None
    host = host.strip()
    if host and port_s.isdigit():
        port = int(port_s)
        if 0 < port < 65536:
            return ("127.0.0.1" if host == "0.0.0.0" else host, port)
    return None


def _host_resolvable(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False


def _load_ble_provision_module(install_dir: Path) -> Any:
    here = Path(__file__).resolve().parent
    candidates = (
        install_dir / "guard_ble_provision.py",
        here.parent / "enrollment" / "guard_ble_provision.py",
        here.parent / "local-enrollment" / "guard_ble_provision.py",
        DEFAULT_INSTALL_DIR / "guard_ble_provision.py",
    )
    for cand in candidates:
        if cand.exists():
            parent = str(cand.parent)
            if parent not in sys.path:
                sys.path.insert(0, parent)
            mod = sys.modules.get("guard_ble_provision")
            if mod is not None:
                return mod
            spec = importlib.util.spec_from_file_location("guard_ble_provision", cand)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                sys.modules["guard_ble_provision"] = mod
                spec.loader.exec_module(mod)
                return mod
    raise SetupError(
        "BLE_UNAVAILABLE",
        "The Bluetooth provisioning helper is not installed on this server.",
        hint="Use Chrome/Edge Web Bluetooth in this browser, or open the Android/iOS Nest Guard app and tap 'Put Guard on Wi-Fi (Bluetooth)'.",
        status=HTTPStatus.SERVICE_UNAVAILABLE,
    )


def _is_ble_adapter_error(exc: BaseException) -> bool:
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if isinstance(exc, (ImportError, FileNotFoundError, PermissionError, OSError)):
        return True
    if name.startswith("bleak"):
        return True
    return any(
        token in msg
        for token in (
            "bleak",
            "bluetooth",
            "adapter",
            "bluez",
            "dbus",
            "hci",
            "powered off",
            "no such file or directory",
            "not supported",
        )
    )


# ───────────────────────── Input validation ─────────────────────────


def normalize_hex_id(value: Any, what: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not _HEX16_RE.match(text) or int(text, 16) == 0:
        raise SetupError("BAD_ID", f"{what} must be 16 hexadecimal characters (for example 18b4300000a1b2c3).")
    return text


def normalize_entry_key(value: Any) -> str:
    text = re.sub(r"[\s-]+", "", str(value or "")).upper()
    if not _CODE_RE.match(text):
        raise SetupError(
            "BAD_ENTRY_KEY",
            "The Entry Key is the 6 letters and numbers printed on the bottom of the Guard.",
        )
    return text


def normalize_ipv4(value: Any, what: str) -> str:
    text = str(value or "").strip()
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        raise SetupError("BAD_ADDRESS", f"{what} must be an IPv4 address such as 192.168.1.100.") from None
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
        raise SetupError("BAD_ADDRESS", f"{what} must be the device's real address on your network.")
    return str(addr)


def normalize_advertise_host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        raise SetupError("BAD_ADDRESS", "Enter this server's address on your network (for example 192.168.1.50).")
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        if not _HOSTNAME_RE.match(text) or text.replace(".", "").isdigit():
            raise SetupError("BAD_ADDRESS", "The server address must be an IPv4 address or a host name.") from None
        return text
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
        raise SetupError(
            "BAD_ADDRESS",
            "Use the address the Guard can reach this server on — not 127.0.0.1 or 0.0.0.0.",
        )
    return str(addr)


def scan_network_for(hint: Any) -> ipaddress.IPv4Network:
    """The private /24 around `hint`. Refuses anything that is not a home/office LAN."""
    try:
        addr = ipaddress.IPv4Address(str(hint or "").strip())
    except ValueError:
        raise SetupError(
            "NO_NETWORK",
            "I could not work out which network to search.",
            hint="Type your Guard's address instead (look for 'Nest' in your router's device list).",
        ) from None
    if not addr.is_private or addr.is_loopback or addr.is_link_local:
        raise SetupError(
            "NO_NETWORK",
            "Automatic search only works on a private home network.",
            hint="Type your Guard's address instead.",
        )
    return ipaddress.IPv4Network(f"{addr}/24", strict=False)


# ───────────────────────── Unsecured Weave Identify ─────────────────────────


def build_identify_request(*, local_node: int = 1, message_id: int = 1, exchange_id: int = 0x4E53) -> bytes:
    """A length-prefixed (Weave-over-TCP) IdentifyRequest addressed to 'any node', all criteria wildcarded."""
    header = struct.pack("<HIQQ", 0x1300, message_id & 0xFFFFFFFF, local_node, ANY_NODE_ID)
    exchange = struct.pack("<BBHI", 0x11, MSG_IDENTIFY_REQUEST, exchange_id & 0xFFFF, PROFILE_DEVICE_DESCRIPTION)
    criteria = struct.pack("<QIHH", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFF, 0xFFFF)
    message = header + exchange + criteria
    return struct.pack("<H", len(message)) + message


def parse_device_descriptor(raw: bytes) -> dict[str, Any]:
    """Pull the integer fields out of a Weave device descriptor (context-tagged TLV structure)."""
    if raw[:7] != bytes.fromhex("d500000e000100"):
        raise ValueError("Not a Weave device descriptor")
    fields: dict[int, int] = {}
    offset = 7
    length_bytes = {0: 1, 1: 2, 2: 4, 3: 8}
    while offset < len(raw):
        control = raw[offset]
        offset += 1
        if control == 0x18:  # end of container
            break
        if (control & 0xE0) != 0x20:  # only context-specific (1-byte) tags are expected here
            raise ValueError(f"Unexpected TLV tag control 0x{control:02x}")
        if offset >= len(raw):
            raise ValueError("Truncated device descriptor")
        tag = raw[offset]
        offset += 1
        elem = control & 0x1F
        if elem <= 0x07:  # signed (0-3) / unsigned (4-7) integers
            size = length_bytes[elem & 0x03]
            if offset + size > len(raw):
                raise ValueError("Truncated device descriptor")
            if elem >= 0x04:
                fields[tag] = int.from_bytes(raw[offset : offset + size], "little")
            offset += size
        elif elem in (0x08, 0x09):  # booleans carry no value bytes
            continue
        elif 0x0C <= elem <= 0x13:  # UTF-8 (0x0C-0x0F) and byte strings (0x10-0x13)
            len_size = length_bytes[elem & 0x03]
            if offset + len_size > len(raw):
                raise ValueError("Truncated device descriptor")
            size = int.from_bytes(raw[offset : offset + len_size], "little")
            offset += len_size + size
            if offset > len(raw):
                raise ValueError("Truncated device descriptor")
        else:
            raise ValueError(f"Unsupported TLV element type 0x{elem:02x}")
    return {
        "vendor_id": fields.get(0),
        "product_id": fields.get(1),
        "device_id": fields.get(10),
        "fabric_id": fields.get(11, 0),
    }


def parse_identify_response(message: bytes) -> dict[str, Any]:
    """Decode an unencrypted IdentifyResponse message (without its TCP length prefix)."""
    if len(message) < 14:
        raise ValueError("Truncated Weave message")
    header_field, _message_id = struct.unpack_from("<HI", message, 0)
    if (header_field >> 12) & 0xF != 1:
        raise ValueError("Unsupported Weave message version")
    if (header_field >> 4) & 0xF:
        raise ValueError("Unexpected encrypted reply")
    offset = 6
    source = None
    if header_field & 0x0200:
        source = struct.unpack_from("<Q", message, offset)[0]
        offset += 8
    if header_field & 0x0100:
        offset += 8
    if len(message) < offset + 8:
        raise ValueError("Truncated Weave message")
    exch_flags, msg_type, _exchange_id, profile = struct.unpack_from("<BBHI", message, offset)
    offset += 8
    if exch_flags & 0x02:  # piggy-backed acknowledgement id
        offset += 4
    if profile != PROFILE_DEVICE_DESCRIPTION or msg_type != MSG_IDENTIFY_RESPONSE:
        raise ValueError("Reply was not an IdentifyResponse")
    desc = parse_device_descriptor(message[offset:])
    node = desc.get("device_id") or source
    if not node or node == ANY_NODE_ID:
        raise ValueError("Device did not report its Node ID")
    return {
        "node_id": f"{int(node):016x}",
        "fabric_id": f"{int(desc.get('fabric_id') or 0):016x}",
        "vendor_id": desc.get("vendor_id"),
        "product_id": desc.get("product_id"),
        "is_nest": desc.get("vendor_id") == NEST_VENDOR_ID,
    }


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by device")
        buf += chunk
    return buf


def identify_unsecured(addr: str, *, timeout: float = 4.0, port: int = WEAVE_PORT) -> dict[str, Any]:
    """Ask the device at `addr` who it is. Raises OSError/ValueError when it does not answer usefully."""
    with socket.create_connection((addr, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(build_identify_request(message_id=int(time.time()) & 0xFFFFFFFF))
        (frame_len,) = struct.unpack("<H", _recv_exact(sock, 2))
        if frame_len < 14 or frame_len > 2048:
            raise ValueError("Implausible reply length")
        return parse_identify_response(_recv_exact(sock, frame_len))


def _port_open(addr: str, timeout: float, port: int = WEAVE_PORT) -> bool:
    try:
        with socket.create_connection((addr, port), timeout=timeout):
            return True
    except OSError:
        return False


def wake_device(addr: str, *, timeout_s: float = 25.0, port: int = WEAVE_PORT) -> bool:
    """The Guard naps between Wi-Fi beacons; keep knocking until it answers."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _port_open(addr, 2.0, port):
            return True
        time.sleep(0.25)
    return False


def scan_for_guards(
    network: ipaddress.IPv4Network,
    *,
    exclude: set[str] | None = None,
    budget_sec: float = 12.0,
    connect_timeout: float = 0.6,
) -> list[dict[str, Any]]:
    """Sweep the /24 (repeating while the time budget lasts, because a sleeping Guard can miss a pass)."""
    skip = set(exclude or ())
    hosts = [str(h) for h in network.hosts() if str(h) not in skip]
    found: dict[str, dict[str, Any]] = {}
    deadline = time.monotonic() + budget_sec
    with ThreadPoolExecutor(max_workers=64) as pool:
        while True:
            pending = [h for h in hosts if h not in found]
            for host, is_open in zip(pending, pool.map(lambda h: _port_open(h, connect_timeout), pending)):
                if is_open:
                    found[host] = {"ip": host, "identified": False}
            if found or time.monotonic() >= deadline:
                break
    for host, entry in found.items():
        try:
            entry.update(identify_unsecured(host, timeout=3.0))
            entry["identified"] = True
        except (OSError, ValueError):
            pass
    ordered = sorted(found.values(), key=lambda e: (not e.get("is_nest"), not e["identified"], ipaddress.IPv4Address(e["ip"])))
    return ordered


# ───────────────────────── Small file helpers ─────────────────────────


def _atomic_write(path: Path, data: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def read_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key:
            out[key] = val.strip().strip('"').strip("'")
    return out


def _last_json_object(text: str) -> dict[str, Any]:
    """Helper scripts print library chatter first and one pretty-printed JSON object last."""
    idx = text.rfind("\n{\n")
    start = idx + 1 if idx >= 0 else (0 if text.startswith("{") else -1)
    if start < 0:
        return {}
    try:
        parsed = json.loads(text[start:])
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


# ───────────────────────── Setup manager ─────────────────────────


class SetupManager:
    def __init__(
        self,
        data_dir: Path = DEFAULT_DATA_DIR,
        install_dir: Path = DEFAULT_INSTALL_DIR,
        *,
        environ: dict[str, str] | None = None,
        log_buffer: DiagnosticLogBuffer | None = None,
    ):
        self.env = dict(os.environ if environ is None else environ)
        self.data_dir = Path(data_dir)
        self.install_dir = Path(install_dir)
        self.owner_root = self.data_dir / "owner-service-v2"
        self.identity_dir = self.data_dir / "service-identity-v2"
        self.accounts_db = self.owner_root / "accounts" / "accounts.sqlite"
        self.settings_file = self.owner_root / "accounts" / "guard-settings.json"
        self.config_file = self.data_dir / "setup-config.json"
        self.env_file = self.data_dir / "nest-secure-resurrection.env"
        self.managed = self.env.get("NSR_RUNTIME", "").strip().lower() == "compose"
        self.log_buffer = log_buffer if log_buffer is not None else DiagnosticLogBuffer()
        self._op_lock = threading.Lock()
        self._busy_with = ""
        self._last_probe_down: tuple[str, ...] | None = None

    @classmethod
    def for_accounts_db(cls, accounts_db: Path, *, log_buffer: DiagnosticLogBuffer | None = None) -> "SetupManager":
        return cls(data_dir=Path(accounts_db).parent.parent.parent, log_buffer=log_buffer)

    def record_log(
        self,
        level: str,
        source: str,
        message: str,
        *,
        code: str = "",
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self.log_buffer.record(level, source, message, code=code, extra_secrets=extra_secrets)

    def _read_settings(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.settings_file.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def has_master_pin(self, settings_data: dict[str, Any] | None = None) -> bool:
        data = self._read_settings() if settings_data is None else (settings_data if isinstance(settings_data, dict) else {})
        users = data.get("users")
        if isinstance(users, list):
            for entry in users:
                if isinstance(entry, dict) and str(entry.get("pin") or "").strip():
                    return True
        return bool(str(data.get("pin") or "").strip())

    def timezone_name(self, settings_data: dict[str, Any] | None = None) -> str:
        data = self._read_settings() if settings_data is None else (settings_data if isinstance(settings_data, dict) else {})
        return str(data.get("timezone_name") or "").strip() or "UTC"

    # ── configuration ──

    def _port(self, name: str, default: int) -> int:
        try:
            port = int(self.env.get(name) or default)
        except ValueError:
            port = default
        return port if 0 < port < 65536 else default

    def ports(self) -> dict[str, int]:
        dir_default, gw_default, pair_default = (
            (11096, WEAVE_PORT, 11097) if self.managed else (WEAVE_PORT, WEAVE_PORT, WEAVE_PORT)
        )
        return {
            "directory": self._port("NSR_DIRECTORY_PORT", dir_default),
            "gateway": self._port("NSR_GATEWAY_PORT", gw_default),
            "pairing": self._port("NSR_PAIRING_PORT", pair_default),
        }

    def load_config(self) -> dict[str, Any]:
        if self.managed:
            try:
                raw = json.loads(self.config_file.read_text(encoding="utf-8"))
                return raw if isinstance(raw, dict) else {}
            except (OSError, ValueError):
                return {}
        # Classic install: the values live in the systemd EnvironmentFile.
        cfg = {
            "advertise_host": (self.env.get("NSR_ADVERTISE_HOST") or self.env.get("NSR_DIRECTORY_IP") or "").strip(),
            "guard_ip": (self.env.get("NSR_GUARD_IP") or "").strip(),
            "node_id": (self.env.get("NSR_GUARD_NODE_ID") or "").strip().lower(),
            "fabric_id": (self.env.get("NSR_FABRIC_ID") or "").strip().lower(),
            "account_id": (self.env.get("NSR_ACCOUNT_ID") or "my-home").strip(),
        }
        return cfg if cfg["node_id"] and cfg["fabric_id"] else {}

    def is_configured(self) -> bool:
        cfg = self.load_config()
        if not (cfg.get("node_id") and cfg.get("fabric_id")):
            return False
        if not self.managed:
            return True
        return all((self.owner_root / role / "runtime.json").exists() for role in ("directory", "pairing", "gateway"))

    def host_hint(self) -> str:
        return (self.env.get("NSR_HOST_IP") or self.env.get("NSR_ADVERTISE_HOST") or "").strip()

    # ── exclusive long operations ──

    @contextmanager
    def _exclusive(self, what: str) -> Iterator[None]:
        if not self._op_lock.acquire(blocking=False):
            raise SetupError(
                "BUSY",
                f"Setup is busy ({self._busy_with or 'another step'}). Wait a moment and try again.",
                status=HTTPStatus.CONFLICT,
            )
        self._busy_with = what
        try:
            yield
        finally:
            self._busy_with = ""
            self._op_lock.release()

    # ── step 1: discovery ──

    def scan(self, hint: Any = None) -> dict[str, Any]:
        cfg = self.load_config()
        # The hint may be a host name; fall through to the next address we know of.
        network = None
        last_error: SetupError | None = None
        for candidate in (hint, cfg.get("guard_ip"), cfg.get("advertise_host"), self.host_hint()):
            if not str(candidate or "").strip():
                continue
            try:
                network = scan_network_for(candidate)
                break
            except SetupError as exc:
                last_error = exc
        if network is None:
            raise last_error or scan_network_for("")
        exclude = {str(x).strip() for x in (cfg.get("advertise_host"), self.host_hint(), hint) if x}
        exclude.discard(str(cfg.get("guard_ip") or ""))
        self.record_log("info", "setup", f"Scanning {network} for Nest Guard devices")
        with self._exclusive("searching for the Guard"):
            devices = scan_for_guards(network, exclude=exclude)
        self.record_log("info", "setup", f"LAN scan on {network} found {len(devices)} device(s)")
        return {"ok": True, "network": str(network), "devices": devices}

    # ── step 2: identify (unsecured, then verified with the Entry Key) ──

    def _helper_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(self.env)
        env["PYTHONPATH"] = str(self.install_dir)
        env["NSR_INSTALL_DIR"] = str(self.install_dir)
        env.setdefault("WEAVE_TOOL", "/usr/local/bin/weave")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra:
            env.update(extra)
        return env

    def _run_pase_worker(self, addr: str, code: str, node_id: str) -> dict[str, Any]:
        request = json.dumps({"addr": addr, "code": code, "node": node_id})
        try:
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--pase-worker"],
                input=request + "\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=70,
                env=self._helper_env(),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"error": "Timeout"}
        stderr_lines = [ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()]
        stderr_tail = sanitize_log_text(stderr_lines[-1], extra_secrets=(code,)) if stderr_lines else ""
        try:
            parsed = json.loads((proc.stdout or "").strip().splitlines()[-1])
        except (ValueError, IndexError):
            out: dict[str, Any] = {"error": "NoReply"}
            if stderr_tail:
                out["detail"] = stderr_tail
            return out
        if not isinstance(parsed, dict):
            return {"error": "NoReply", **({"detail": stderr_tail} if stderr_tail else {})}
        if "error" in parsed and not parsed.get("detail") and stderr_tail:
            parsed["detail"] = stderr_tail
        return parsed

    def identify(self, guard_ip: Any, entry_key: Any, node_id: Any = None) -> dict[str, Any]:
        addr = normalize_ipv4(guard_ip, "The Guard's address")
        code = normalize_entry_key(entry_key)
        node = normalize_hex_id(node_id, "Node ID") if str(node_id or "").strip() else ""
        self.record_log("info", "setup", f"Verifying Guard identity at {addr}")
        with self._exclusive("talking to the Guard"):
            if not wake_device(addr):
                self.record_log("warn", "setup", f"Guard did not answer on {addr}:{WEAVE_PORT}", code="GUARD_UNREACHABLE")
                raise SetupError(
                    "GUARD_UNREACHABLE",
                    f"Nothing answered at {addr} on port {WEAVE_PORT}.",
                    hint="Check the Guard is plugged in and on your Wi-Fi, press its Info button to wake it, "
                    "and confirm the address in your router's device list. A factory-reset Guard must be put "
                    "on Wi-Fi first (see 'My Guard is not on Wi-Fi yet').",
                    status=HTTPStatus.BAD_GATEWAY,
                )
            announced: dict[str, Any] = {}
            if not node:
                try:
                    announced = identify_unsecured(addr)
                    node = announced["node_id"]
                except (OSError, ValueError):
                    self.record_log("warn", "setup", f"Guard at {addr} did not announce its Node ID", code="NODE_ID_NEEDED")
                    raise SetupError(
                        "NODE_ID_NEEDED",
                        "The Guard answered but did not announce its Node ID.",
                        hint="Enter the 16-character Node ID under Advanced. guard_ble_provision.py --scan prints "
                        "it, and it is the EUI-64 on the Guard's label.",
                        status=HTTPStatus.BAD_GATEWAY,
                    ) from None
            result = self._run_pase_worker(addr, code, node)
        if "error" in result:
            kind = str(result["error"])
            detail = ", ".join(f"{k}={result[k]}" for k in ("err", "profileId", "statusCode") if k in result)
            err_detail = sanitize_log_text(result.get("detail", ""), extra_secrets=(code,))
            technical_parts = [p for p in (detail, err_detail) if p]
            technical = f" Technical detail: {kind}" + (f" ({'; '.join(technical_parts)})" if technical_parts else "") + "."
            if kind == "MissingLibrary":
                log_msg = (
                    f"OpenWeave library unavailable during identify: {err_detail}"
                    if err_detail
                    else "OpenWeave library unavailable during identify"
                )
                self.record_log("error", "setup", log_msg, code="NO_OPENWEAVE")
                hint = "Re-run the installer so the server image is rebuilt."
                if err_detail:
                    hint += f" Technical detail: {err_detail}"
                raise SetupError(
                    "NO_OPENWEAVE",
                    "The OpenWeave library is not available on this server.",
                    hint=hint,
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
            if kind in ("Timeout", "NoReply"):
                log_msg = f"Guard at {addr} timed out during PASE ({kind}" + (f": {err_detail})" if err_detail else ")")
                self.record_log("warn", "setup", log_msg, code="GUARD_SILENT", extra_secrets=(code,))
                raise SetupError(
                    "GUARD_SILENT",
                    "The Guard stopped answering before it could be verified.",
                    hint="Press the Guard's Info button to wake it and try again." + technical,
                    status=HTTPStatus.GATEWAY_TIMEOUT,
                )
            if kind == "ValueError":
                self.record_log("warn", "setup", f"Guard Node ID mismatch at {addr}", code="IDENTITY_MISMATCH")
                raise SetupError(
                    "IDENTITY_MISMATCH",
                    "The device at that address is not the Guard this Node ID belongs to.",
                    hint="Clear the Node ID under Advanced so it is detected again, or pick the Guard from the search results.",
                    status=HTTPStatus.BAD_GATEWAY,
                )
            self.record_log(
                "warn",
                "setup",
                f"Guard at {addr} rejected Entry Key ({kind}{': ' + detail if detail else ''})",
                code="ENTRY_KEY_REJECTED",
                extra_secrets=(code,),
            )
            raise SetupError(
                "ENTRY_KEY_REJECTED",
                "The Guard did not accept that Entry Key.",
                hint="Check the 6 characters on the bottom of the Guard (0 vs O, 1 vs I) and try again." + technical,
                status=HTTPStatus.BAD_GATEWAY,
            )
        final_node = str(result.get("node") or node)
        final_fabric = str(result.get("fabric") or "")
        self.record_log("info", "setup", f"Verified Guard {final_node} at {addr} (fabric {final_fabric})")
        return {
            "ok": True,
            "guard_ip": addr,
            "node_id": final_node,
            "fabric_id": final_fabric,
            "created_fabric": bool(result.get("created_fabric")),
            "announced": announced,
        }

    # ── step 3: configure and start the services ──

    def _require_managed(self) -> None:
        if not self.managed:
            raise SetupError(
                "CLASSIC_INSTALL",
                "This server was installed with setup.sh, which configures the services itself.",
                hint="Re-run `sudo ./server/setup.sh` to change the configuration, or switch to the Docker Compose install.",
                status=HTTPStatus.CONFLICT,
            )

    def _env_values(self, cfg: dict[str, Any]) -> dict[str, str]:
        ports = self.ports()
        host = str(cfg["advertise_host"])
        return {
            "NSR_DEPLOY_MODE": "compose",
            "NSR_DIRECTORY_IP": host,
            "NSR_GATEWAY_IP": host,
            "NSR_PAIRING_IP": host,
            "NSR_ADVERTISE_HOST": host,
            "NSR_DIRECTORY_PORT": str(ports["directory"]),
            "NSR_GATEWAY_PORT": str(ports["gateway"]),
            "NSR_PAIRING_PORT": str(ports["pairing"]),
            "NSR_GUARD_IP": str(cfg["guard_ip"]),
            "NSR_GUARD_NODE_ID": str(cfg["node_id"]),
            "NSR_FABRIC_ID": str(cfg["fabric_id"]),
            "NSR_ACCOUNT_ID": str(cfg["account_id"]),
            "NSR_SUBJECT": self.env.get("NSR_SUBJECT", "nest-secure-local") or "nest-secure-local",
        }

    def build_runtime_specs(self, cfg: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """Arguments and environment for each role, mirroring deploy_owner_service_v2.py."""
        ports = self.ports()
        host = str(cfg["advertise_host"])
        root = self.owner_root
        accounts_db = str(root / "accounts" / "accounts.sqlite")
        shared: dict[str, str] = {"WYSE_ALLOWED_GUARD_NODE_ID": str(cfg["node_id"])}
        peers = (self.env.get("NSR_ALLOWED_PEER_IDS") or "").strip()
        if peers:
            shared["WYSE_ALLOWED_PEER_IDS"] = peers

        def argv(role: str, endpoint: str) -> list[str]:
            return [
                SERVICE_BINARY,
                "--role", role,
                "--node-id", ENDPOINTS[endpoint],
                "--fabric-id", str(cfg["fabric_id"]),
                "--node-cert", str(root / role / "cert.weave"),
                "--node-key", str(root / role / "key.weave"),
                "--no-ca-cert",
            ]

        return {
            "directory": {
                "argv": argv("directory", "directory"),
                "env": {
                    **shared,
                    "WYSE_ADVERTISE_HOST": host,
                    "WYSE_GATEWAY_HOST": host,
                    "WYSE_GATEWAY_PORT": str(ports["gateway"]),
                    "WYSE_PAIRING_HOST": host,
                    "WYSE_PAIRING_PORT": str(ports["pairing"]),
                },
            },
            "pairing": {
                "argv": argv("pairing", "pairing"),
                "env": {**shared, "GUARD_ENROLLMENT_DB": accounts_db},
            },
            "gateway": {
                "argv": argv("gateway", "tunnel"),
                "env": {
                    **shared,
                    "WYSE_CERT_DIR": str(root / "gateway" / "certs"),
                    "GUARD_ENROLLMENT_DB": accounts_db,
                    "WYSE_WDM_STATE_PATH": str(root / "state" / "guard-wdm-state.json"),
                    "WYSE_GUARD_SETTINGS_PATH": str(root / "accounts" / "guard-settings.json"),
                },
            },
        }

    def _run_helper(self, argv: list[str], what: str, extra_env: dict[str, str] | None = None, timeout: int = 120) -> str:
        try:
            proc = subprocess.run(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
                env=self._helper_env(extra_env),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SetupError("STEP_FAILED", f"{what} failed: {exc}", status=HTTPStatus.INTERNAL_SERVER_ERROR) from None
        if proc.returncode != 0:
            tail = "\n".join((proc.stdout or "").strip().splitlines()[-6:])
            raise SetupError(
                "STEP_FAILED",
                f"{what} failed.",
                hint=tail[-600:],
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
        return proc.stdout or ""

    def _generate_identity(self, cfg: dict[str, Any]) -> None:
        scripts = self.install_dir / "owner-service-v2"
        self._run_helper(
            [
                sys.executable,
                str(scripts / "create_owner_pki_v2.py"),
                "--identity-dir", str(self.identity_dir),
                "--owner-config", str(self.owner_root / "service-config.weave"),
                "--directory-host", str(cfg["advertise_host"]),
                "--directory-port", str(self.ports()["directory"]),
                "--subject", self._env_values(cfg)["NSR_SUBJECT"],
            ],
            "Creating this server's certificates",
        )

    def _stage_files(self) -> None:
        scripts = self.install_dir / "owner-service-v2"
        snippet = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import deploy_owner_service_v2 as d; d.stage_files()"
        )
        self._run_helper(
            [sys.executable, "-c", snippet, str(scripts)],
            "Preparing the service files",
            {
                "NSR_IDENTITY_DIR": str(self.identity_dir),
                "NSR_OWNER_ROOT": str(self.owner_root),
                "NSR_OWNER_BINARY": str(scripts / "owner-service-v2"),
                "NSR_ENROLLMENT_PY": str(self.install_dir / "enrollment.py"),
            },
        )

    def _write_runtime_files(self, cfg: dict[str, Any]) -> None:
        for role, spec in self.build_runtime_specs(cfg).items():
            path = self.owner_root / role / "runtime.json"
            generation = 0
            try:
                generation = int(json.loads(path.read_text(encoding="utf-8")).get("generation") or 0)
            except (OSError, ValueError, AttributeError, TypeError):
                pass
            body = {"generation": generation + 1, "argv": spec["argv"], "env": spec["env"]}
            # World-readable on purpose: it holds no secrets and the role containers read it.
            _atomic_write(path, json.dumps(body, indent=2) + "\n", 0o644)

    def configure(
        self,
        *,
        advertise_host: Any,
        guard_ip: Any,
        node_id: Any,
        fabric_id: Any,
        account_id: Any = "my-home",
    ) -> dict[str, Any]:
        self._require_managed()
        account = str(account_id or "my-home").strip() or "my-home"
        if not _ACCOUNT_RE.match(account):
            raise SetupError("BAD_ACCOUNT", "The home name may use letters, numbers, spaces, dots, dashes and underscores.")
        cfg = {
            "advertise_host": normalize_advertise_host(advertise_host),
            "guard_ip": normalize_ipv4(guard_ip, "The Guard's address"),
            "node_id": normalize_hex_id(node_id, "Node ID"),
            "fabric_id": normalize_hex_id(fabric_id, "Fabric ID"),
            "account_id": account,
        }
        if cfg["advertise_host"] == cfg["guard_ip"]:
            raise SetupError("BAD_ADDRESS", "The server address and the Guard's address cannot be the same.")
        self.record_log("info", "setup", f"Applying configuration for Guard {cfg['node_id']} at {cfg['guard_ip']} (server {cfg['advertise_host']})")
        with self._exclusive("starting the services"):
            _atomic_write(self.config_file, json.dumps(cfg, indent=2) + "\n")
            merged = read_env_file(self.env_file)
            merged.update(self._env_values(cfg))
            _atomic_write(self.env_file, "".join(f"{k}={v}\n" for k, v in merged.items()))
            self._generate_identity(cfg)
            self._stage_files()
            self._write_runtime_files(cfg)
            services = self.wait_for_services(timeout_s=25.0)
        down = [name for name, up in services.items() if not up]
        if down:
            self.record_log("warn", "setup", f"Configuration saved, waiting on services: {', '.join(down)}", code="SERVICES_DOWN")
        else:
            self.record_log("info", "setup", "Configuration applied and all services (directory, pairing, gateway) are answering")
        return {"ok": True, "config": cfg, "services": services}

    # ── service probes ──

    def _is_host_network_mode(self) -> bool:
        return (
            self.env.get("NSR_NETWORK_MODE", "").strip().lower() == "host"
            or _env_truthy(self.env.get("NSR_HOST_NETWORK"))
        )

    def service_endpoints(self) -> dict[str, tuple[str, int]]:
        ports = self.ports()
        if self.managed:
            if self._is_host_network_mode():
                defaults = {
                    "directory": ("127.0.0.1", ports["directory"]),
                    "pairing": ("127.0.0.1", ports["pairing"]),
                    "gateway": ("127.0.0.1", WEAVE_PORT),
                }
            else:
                defaults = {
                    "directory": ("directory", WEAVE_PORT),
                    "pairing": ("pairing", WEAVE_PORT),
                    "gateway": ("127.0.0.1", WEAVE_PORT),
                }
        else:
            directory_ip = (self.env.get("NSR_DIRECTORY_IP") or "127.0.0.1").strip()
            defaults = {
                "directory": (directory_ip, ports["directory"]),
                "pairing": ((self.env.get("NSR_PAIRING_IP") or directory_ip).strip(), ports["pairing"]),
                "gateway": ((self.env.get("NSR_GATEWAY_IP") or directory_ip).strip(), ports["gateway"]),
            }
        out: dict[str, tuple[str, int]] = {}
        for role, (host, port) in defaults.items():
            parsed = _parse_probe_override(self.env.get(f"NSR_PROBE_{role.upper()}") or "")
            if parsed is not None:
                host, port = parsed
            out[role] = ("127.0.0.1" if host == "0.0.0.0" else host, port)
        return out

    def _probe_one_service(self, role: str, host: str, port: int) -> tuple[str, int, bool]:
        if _port_open(host, 1.0, port):
            return host, port, True
        # When `app` runs with `network_mode: host` (e.g. docker-compose.homekit.yml) without
        # explicit NSR_PROBE_* overrides, bridge hostnames `directory`/`pairing` won't resolve;
        # fall back to the published host loopback port cleanly.
        if (
            self.managed
            and role in ("directory", "pairing")
            and host == role
            and not (self.env.get(f"NSR_PROBE_{role.upper()}") or "").strip()
            and not _host_resolvable(host)
        ):
            fb_port = self.ports()[role]
            return "127.0.0.1", fb_port, _port_open("127.0.0.1", 1.0, fb_port)
        return host, port, False

    def probe_services(self) -> dict[str, bool]:
        endpoints = self.service_endpoints()
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda item: self._probe_one_service(item[0], item[1][0], item[1][1])[2], endpoints.items()))
        status = dict(zip(endpoints.keys(), results))
        down = tuple(sorted(name for name, up in status.items() if not up))
        if down != self._last_probe_down:
            self._last_probe_down = down
            if down:
                self.record_log("warn", "setup", f"Service probe unreachable: {', '.join(down)}", code="SERVICES_DOWN")
            elif self.is_configured():
                self.record_log("info", "setup", "Service probe healthy: directory, pairing, gateway")
        return status

    def probe_service_details(self) -> dict[str, dict[str, Any]]:
        endpoints = self.service_endpoints()
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda item: self._probe_one_service(item[0], item[1][0], item[1][1]), endpoints.items()))
        return {
            role: {"endpoint": f"{eff_host}:{eff_port}", "reachable": ok}
            for role, (eff_host, eff_port, ok) in zip(endpoints.keys(), results)
        }

    def wait_for_services(self, timeout_s: float = 25.0) -> dict[str, bool]:
        deadline = time.monotonic() + timeout_s
        state = self.probe_services()
        while not all(state.values()) and time.monotonic() < deadline:
            time.sleep(1.0)
            state = self.probe_services()
        return state

    # ── step 4: enrol ──

    def binding(self, node_id: str) -> dict[str, Any] | None:
        if not node_id or not self.accounts_db.exists():
            return None
        try:
            conn = sqlite3.connect(self.accounts_db.resolve().as_uri() + "?mode=ro", uri=True, timeout=2.0)
        except sqlite3.Error:
            return None
        try:
            row = conn.execute(
                "SELECT account, expires_at, bound_at FROM enrollment WHERE lower(node)=? AND service=?",
                (node_id.lower(), SERVICE_ID),
            ).fetchone()
        except sqlite3.Error:
            return None
        finally:
            conn.close()
        if row is None:
            return None
        return {"account": row[0], "expires_at": row[1], "bound_at": row[2]}

    def enroll(self, entry_key: Any) -> dict[str, Any]:
        self._require_managed()
        code = normalize_entry_key(entry_key)
        cfg = self.load_config()
        if not self.is_configured():
            raise SetupError("NOT_CONFIGURED", "Start the services first.", status=HTTPStatus.CONFLICT)
        self.record_log("info", "setup", f"Starting Guard enrollment for {cfg.get('node_id')} at {cfg.get('guard_ip')}")
        with self._exclusive("connecting the Guard"):
            services = self.wait_for_services(timeout_s=10.0)
            down = [name for name, up in services.items() if not up]
            if down:
                self.record_log("warn", "setup", f"Enrollment aborted — services down: {', '.join(down)}", code="SERVICES_DOWN")
                raise SetupError(
                    "SERVICES_DOWN",
                    "The " + ", ".join(down) + " service is not running yet.",
                    hint="Give it a few seconds and try again. If it stays down, check `docker compose logs`.",
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(self.install_dir / "guard_enroll.py"),
                        "--stdin",
                        "--device-addr", str(cfg["guard_ip"]),
                        "--service-config", str(self.identity_dir / "service-config.weave"),
                        "--access-token", str(self.identity_dir / "access-token.bin"),
                        "--database", str(self.accounts_db),
                    ],
                    input=code + "\n",
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=180,
                    env=self._helper_env({**self._env_values(cfg), "NSR_SKIP_CONTAINER_CHECK": "1"}),
                    check=False,
                )
            except subprocess.TimeoutExpired:
                self.record_log("error", "setup", "Guard enrollment timed out after 180s", code="ENROLL_TIMEOUT")
                raise SetupError(
                    "ENROLL_TIMEOUT",
                    "The Guard did not finish connecting within 3 minutes.",
                    hint="Keep the Guard awake (press its Info button) and try again.",
                    status=HTTPStatus.GATEWAY_TIMEOUT,
                ) from None
            summary = _last_json_object(proc.stdout or "")
        bound = bool((summary.get("db_row") or {}).get("bound_at")) or bool((self.binding(cfg["node_id"]) or {}).get("bound_at"))
        if proc.returncode == 0 and bound:
            self.record_log("info", "setup", f"Guard {cfg.get('node_id')} enrolled successfully")
            fabric_secret_synced = self._sync_fabric_secret(cfg)
            return {
                "ok": True,
                "paired": True,
                "elapsed_s": summary.get("elapsed_s"),
                "fabric_secret_synced": fabric_secret_synced,
            }
        stderr_lines = [ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()]
        detail = str(summary.get("enroll_error") or (stderr_lines[-1] if stderr_lines else "") or "no detail").strip()
        clean_detail = sanitize_log_text(detail, extra_secrets=(code,))
        self.record_log("error", "setup", f"Guard enrollment failed: {clean_detail}", code="ENROLL_FAILED", extra_secrets=(code,))
        raise SetupError(
            "ENROLL_FAILED",
            "The Guard did not complete pairing with this server.",
            hint="Most often the Guard cannot reach this server's address on ports "
            + "/".join(str(p) for p in sorted(set(self.ports().values())))
            + ", or it is still registered to another service (factory-reset it, then put it back on Wi-Fi). "
            + f"Technical detail: {clean_detail[:300]}",
            status=HTTPStatus.BAD_GATEWAY,
        )

    def _sync_fabric_secret(self, cfg: dict[str, Any]) -> bool:
        """Best-effort fetch & safe merge of Guard's kFabricSecret right after pairing."""
        script = self.install_dir / "guard_alarm.py"
        access_token = self.identity_dir / "access-token.bin"
        node_id = str(cfg.get("node_id") or "").strip()
        guard_ip = str(cfg.get("guard_ip") or "").strip()
        if not script.exists() or not access_token.exists() or not node_id or not guard_ip:
            return False
        argv = [
            sys.executable,
            str(script),
            "--node-id", node_id,
            "--device-addr", guard_ip,
            "--access-token", str(access_token),
            "sync-fabric-secret",
            "--settings-file", str(self.settings_file),
        ]
        last_err = ""
        for attempt in range(2):
            try:
                proc = subprocess.run(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=45,
                    env=self._helper_env(self._env_values(cfg)),
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                last_err = str(exc)
            else:
                if proc.returncode == 0:
                    self.record_log("info", "setup", f"Synced fabric secret for Guard {node_id}")
                    return True
                err_lines = [ln.strip() for ln in ((proc.stderr or "") + "\n" + (proc.stdout or "")).splitlines() if ln.strip()]
                last_err = err_lines[-1] if err_lines else f"exit code {proc.returncode}"
            if attempt == 0:
                time.sleep(2.0)
        self.record_log(
            "warn",
            "setup",
            f"Could not auto-sync fabric secret after pairing (passcode sync may need retry): {sanitize_log_text(last_err)}",
            code="FABRIC_SECRET_SYNC_FAILED",
        )
        return False

    # ── optional server-side BLE helpers ──

    def _require_ble(self) -> Any:
        if not is_ble_available():
            self.record_log("info", "ble", "Server-side BLE requested but bleak is not installed", code="BLE_UNAVAILABLE")
            raise SetupError(
                "BLE_UNAVAILABLE",
                "Server-side Bluetooth is not available on this host.",
                hint="Use Chrome/Edge Web Bluetooth directly in this browser, or open the Nest Guard Android/iOS app and tap 'Put Guard on Wi-Fi (Bluetooth)'.",
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
        return _load_ble_provision_module(self.install_dir)

    def ble_scan(self, *, timeout_sec: Any = 8.0) -> dict[str, Any]:
        mod = self._require_ble()
        try:
            dur = float(timeout_sec if timeout_sec is not None else 8.0)
        except (TypeError, ValueError):
            dur = 8.0
        dur = max(2.0, min(dur, 20.0))
        self.record_log("info", "ble", f"Scanning server Bluetooth for Nest Guard ({dur:.0f}s)")
        with self._exclusive("scanning Bluetooth for the Guard"):
            try:
                raw_devices = asyncio.run(mod.scan_for_guards(timeout=dur))
            except Exception as exc:
                if _is_ble_adapter_error(exc):
                    self.record_log("warn", "ble", f"Server Bluetooth adapter unavailable: {exc}", code="BLE_UNAVAILABLE")
                    raise SetupError(
                        "BLE_UNAVAILABLE",
                        "No usable Bluetooth adapter was found on this server.",
                        hint="Use Chrome/Edge Web Bluetooth directly in this browser, or open the Nest Guard Android/iOS app and tap 'Put Guard on Wi-Fi (Bluetooth)'.",
                        status=HTTPStatus.SERVICE_UNAVAILABLE,
                    ) from None
                self.record_log("error", "ble", f"Bluetooth scan failed: {exc}", code="BLE_SCAN_FAILED")
                raise SetupError(
                    "BLE_SCAN_FAILED",
                    "Server Bluetooth scan failed.",
                    hint=sanitize_log_text(str(exc)),
                    status=HTTPStatus.BAD_GATEWAY,
                ) from None
        devices = [
            {
                "address": str(d.get("address") or ""),
                "node_id": str(d.get("node_id_hex") or (f"{int(d['node_id']):016x}" if d.get("node_id") else "")).lower(),
                "name": str(d.get("name") or ""),
                "rssi": d.get("rssi"),
                "status_flags": d.get("status_flags"),
            }
            for d in (raw_devices or [])
            if isinstance(d, dict) and d.get("address")
        ]
        self.record_log("info", "ble", f"Server Bluetooth scan found {len(devices)} Guard(s)")
        return {"ok": True, "devices": devices}

    def ble_wifi(
        self,
        *,
        address: Any = None,
        node_id: Any = None,
        entry_key: Any = None,
        ssid: Any = None,
        password: Any = None,
    ) -> dict[str, Any]:
        mod = self._require_ble()
        code = normalize_entry_key(entry_key)
        ssid_str = str(ssid or "").strip()
        pwd_str = str(password or "")
        if not 1 <= len(ssid_str.encode("utf-8")) <= 32:
            raise SetupError("BAD_WIFI", "Wi-Fi name (SSID) must be 1 to 32 bytes.")
        if not 8 <= len(pwd_str.encode("utf-8")) <= 63:
            raise SetupError("BAD_WIFI", "Wi-Fi password must be 8 to 63 characters (WPA2-Personal).")
        addr_str = str(address or "").strip()
        node_hex = normalize_hex_id(node_id, "Node ID") if str(node_id or "").strip() else ""
        if addr_str and not node_hex:
            raise SetupError("BAD_ID", "Node ID is required when specifying a Bluetooth address directly.")

        async def _provision() -> dict[str, Any]:
            target_addr = addr_str
            target_node_hex = node_hex
            if not target_addr:
                found = await mod.scan_for_guards(timeout=8.0)
                if not found:
                    raise SetupError(
                        "BLE_GUARD_NOT_FOUND",
                        "No Nest Guard was found over Bluetooth.",
                        hint="Make sure the Guard is plugged in, pulsing blue (or press its button to wake it), and close to the server.",
                        status=HTTPStatus.NOT_FOUND,
                    )
                chosen = found[0]
                target_addr = str(chosen["address"])
                target_node_hex = target_node_hex or str(chosen.get("node_id_hex") or f"{int(chosen['node_id']):016x}").lower()
            peer_node = int(target_node_hex, 16)
            async with mod.BleakWoBleTransport(target_addr) as transport:
                session = await mod.establish_pase(transport, peer_node, code)
                await mod.execute_request(transport, session, mod.Request("Echo", 0x00000001, 1, b"hello"))
                ident_payload = getattr(
                    mod,
                    "IDENTIFY_REQUEST_PAYLOAD",
                    struct.pack("<QIHH", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFF, 0xFFFF),
                )
                ident = await mod.execute_request(transport, session, mod.Request("Identify", 0x0000000E, 1, ident_payload))
                fabric_id = mod.parse_identify_fabric_id(ident["body"])
                created_fabric = False
                if fabric_id == 0:
                    await mod.execute_request(transport, session, mod.Request("CreateFabric", 0x00000005, 1, b""))
                    ident2 = await mod.execute_request(transport, session, mod.Request("Identify", 0x0000000E, 1, ident_payload))
                    fabric_id = mod.parse_identify_fabric_id(ident2["body"])
                    created_fabric = True
                add_resp = await mod.execute_request(
                    transport,
                    session,
                    mod.Request("AddNetworkV2", 0x00000003, 14, mod.build_wifi_network_info(ssid_str, pwd_str)),
                )
                net_id = mod.parse_add_network_complete(add_resp["body"])
                net_id_le = struct.pack("<I", net_id)
                await mod.execute_request(transport, session, mod.Request("EnableNetwork", 0x00000003, 7, net_id_le))
                await mod.execute_request(transport, session, mod.Request("TestConnectivity", 0x00000003, 9, net_id_le))
            return {
                "ok": True,
                "address": target_addr,
                "node_id": target_node_hex,
                "fabric_id": f"{int(fabric_id):016x}",
                "created_fabric": created_fabric,
                "ssid": ssid_str,
                "wifi_connected": True,
            }

        secrets_to_scrub = (code, pwd_str)
        self.record_log("info", "ble", f"Starting server Bluetooth Wi-Fi setup for SSID '{ssid_str}'")
        with self._exclusive("putting the Guard on Wi-Fi via Bluetooth"):
            try:
                result = asyncio.run(_provision())
            except SetupError:
                raise
            except Exception as exc:
                auth_err = getattr(mod, "AuthenticationError", None)
                status_err = getattr(mod, "StatusReportError", None)
                if auth_err is not None and isinstance(exc, auth_err):
                    self.record_log("warn", "ble", "Bluetooth PASE rejected Entry Key", code="ENTRY_KEY_REJECTED", extra_secrets=secrets_to_scrub)
                    raise SetupError(
                        "ENTRY_KEY_REJECTED",
                        "The Guard did not accept that Entry Key over Bluetooth.",
                        hint="Check the 6 characters printed on the bottom of the Guard and try again.",
                        status=HTTPStatus.BAD_GATEWAY,
                    ) from None
                if status_err is not None and isinstance(exc, status_err):
                    detail = f"profile=0x{getattr(exc, 'profile', 0):08x} code=0x{getattr(exc, 'code', 0):04x}"
                    self.record_log("error", "ble", f"Bluetooth Wi-Fi setup returned Weave error ({detail})", code="BLE_WIFI_FAILED", extra_secrets=secrets_to_scrub)
                    raise SetupError(
                        "BLE_WIFI_FAILED",
                        "The Guard could not connect to that Wi-Fi network.",
                        hint=f"Verify the Wi-Fi name and WPA2-Personal password and try again. ({detail})",
                        status=HTTPStatus.BAD_GATEWAY,
                    ) from None
                if _is_ble_adapter_error(exc):
                    self.record_log("warn", "ble", f"Server Bluetooth adapter unavailable: {exc}", code="BLE_UNAVAILABLE", extra_secrets=secrets_to_scrub)
                    raise SetupError(
                        "BLE_UNAVAILABLE",
                        "No usable Bluetooth adapter was found on this server.",
                        hint="Use Chrome/Edge Web Bluetooth directly in this browser, or open the Nest Guard Android/iOS app and tap 'Put Guard on Wi-Fi (Bluetooth)'.",
                        status=HTTPStatus.SERVICE_UNAVAILABLE,
                    ) from None
                clean_exc = sanitize_log_text(str(exc), extra_secrets=secrets_to_scrub)
                self.record_log("error", "ble", f"Bluetooth Wi-Fi setup failed: {clean_exc}", code="BLE_PROVISION_FAILED", extra_secrets=secrets_to_scrub)
                raise SetupError(
                    "BLE_PROVISION_FAILED",
                    "Could not finish Bluetooth Wi-Fi setup.",
                    hint=clean_exc,
                    status=HTTPStatus.BAD_GATEWAY,
                ) from None
        self.record_log("info", "ble", f"Guard {result['node_id']} joined Wi-Fi '{ssid_str}' (fabric {result['fabric_id']})")
        return result

    # ── status chain ──

    def status_chain(self, *, guard_online: bool | None = None) -> list[dict[str, Any]]:
        cfg = self.load_config()
        configured = self.is_configured()
        ports = self.ports()
        chain: list[dict[str, Any]] = []

        def add(key: str, label: str, state: str, detail: str, fix: str = "") -> None:
            chain.append({"key": key, "label": label, "state": state, "detail": detail, "fix": fix})

        add("server", "Server installed", "ok", "The setup portal is running.")

        if configured:
            add("configured", "Guard details saved", "ok", f"Node {cfg.get('node_id')} · fabric {cfg.get('fabric_id')}")
        else:
            add(
                "configured", "Guard details saved", "todo",
                "This server does not know your Guard yet.",
                "Fill in the form below and press Set up my Guard.",
            )

        services = self.probe_services() if configured else {}
        if not configured:
            add("services", "Services running", "idle", "Starts once the Guard details are saved.")
        elif all(services.values()):
            add("services", "Services running", "ok", "Directory, pairing and gateway are all answering.")
        else:
            down = ", ".join(name for name, up in services.items() if not up)
            add(
                "services", "Services running", "fail",
                f"Not answering: {down}.",
                "Wait 10 seconds and refresh. If it stays red, run `docker compose logs` (or `docker ps`) on the "
                "server and look for a port that is already in use.",
            )

        bind = self.binding(str(cfg.get("node_id") or "")) if configured else None
        paired = bool(bind and bind.get("bound_at"))
        if not configured:
            add("paired", "Guard paired with this server", "idle", "Needs the steps above first.")
        elif paired:
            add("paired", "Guard paired with this server", "ok", "The Guard accepted this server as its service.")
        else:
            add(
                "paired", "Guard paired with this server", "todo",
                "The Guard has not registered with this server yet.",
                "Enter the Entry Key below and press Set up my Guard. The Guard must be able to reach "
                f"{cfg.get('advertise_host') or 'this server'} on ports "
                + "/".join(str(p) for p in sorted(set(ports.values()))) + " (TCP and UDP).",
            )

        try:
            just_paired = paired and (time.time() - float(bind["bound_at"])) < 180.0  # type: ignore[index]
        except (TypeError, ValueError):
            just_paired = False
        if not paired:
            add("online", "Guard online", "idle", "Appears a minute or so after pairing.")
        elif guard_online:
            add("online", "Guard online", "ok", "Live status is flowing from the Guard.")
        elif just_paired:
            add("online", "Guard online", "todo", "Just paired — waiting for the Guard's first status. This takes up to a minute.")
        else:
            add(
                "online", "Guard online", "fail",
                "Paired, but no live status is arriving.",
                "Check the Guard has power and Wi-Fi, and that this server's firewall allows ports "
                f"{ports['gateway']} and {ports['pairing']} (TCP and UDP) from the Guard. Then press the "
                "Guard's Info button to make it reconnect.",
            )
        return chain

    def state(
        self,
        *,
        guard_online: bool | None = None,
        has_master_pin: bool | None = None,
        timezone_name: str | None = None,
        guard_status: dict[str, Any] | None = None,
        homekit_supported: bool | None = None,
        homekit_enabled: bool | None = None,
        ble_available: bool | None = None,
    ) -> dict[str, Any]:
        cfg = self.load_config()
        settings_data = self._read_settings() if (has_master_pin is None or timezone_name is None or guard_status is None) else None
        resolved_has_pin = self.has_master_pin(settings_data) if has_master_pin is None else bool(has_master_pin)
        resolved_tz = self.timezone_name(settings_data) if timezone_name is None else (str(timezone_name).strip() or "UTC")
        resolved_guard = (
            guard_status
            if isinstance(guard_status, dict)
            else compact_guard_status(None, settings_data, guard_online=guard_online)
        )
        resolved_hk_supported = is_homekit_supported() if homekit_supported is None else bool(homekit_supported)
        resolved_hk_enabled = (
            _env_truthy(self.env.get("NSR_HOMEKIT_ENABLED"))
            if homekit_enabled is None
            else bool(homekit_enabled)
        )
        resolved_ble = is_ble_available() if ble_available is None else bool(ble_available)
        return {
            "ok": True,
            "install": "compose" if self.managed else "classic",
            "can_configure": self.managed,
            "configured": self.is_configured(),
            "config": {k: cfg.get(k, "") for k in ("advertise_host", "guard_ip", "node_id", "fabric_id", "account_id")},
            "ports": self.ports(),
            "host_hint": self.host_hint(),
            "busy": self._busy_with,
            "chain": self.status_chain(guard_online=guard_online),
            "has_master_pin": resolved_has_pin,
            "timezone_name": resolved_tz,
            "guard_status": resolved_guard,
            "homekit_supported": resolved_hk_supported,
            "homekit_enabled": resolved_hk_enabled,
            "ble_available": resolved_ble,
        }

    def diagnostics(
        self,
        *,
        guard_online: bool | None = None,
        limit: int = 100,
        extra_secrets: Iterable[str] = (),
        extra_buffers: Iterable[DiagnosticLogBuffer] = (),
        homekit_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        secrets_list = list(extra_secrets)
        env_vals = read_env_file(self.env_file)
        for key in ("NSR_FABRIC_SECRET_HEX", "FABRIC_SECRET_HEX", "NSR_API_TOKEN"):
            val = (self.env.get(key) or env_vals.get(key) or "").strip()
            if val:
                secrets_list.append(val)
        settings_data = self._read_settings()
        for key in ("fabric_secret_hex", "api_token"):
            val = str(settings_data.get(key) or "").strip()
            if val:
                secrets_list.append(val)

        configured = self.is_configured()
        services = self.probe_service_details() if configured else {
            role: {"endpoint": f"{host}:{port}", "reachable": False}
            for role, (host, port) in self.service_endpoints().items()
        }
        hk_raw = homekit_summary if isinstance(homekit_summary, dict) else {}
        hk_err = hk_raw.get("error")
        homekit_out = {
            "supported": bool(hk_raw.get("supported", is_homekit_supported())),
            "enabled": bool(hk_raw.get("enabled", _env_truthy(self.env.get("NSR_HOMEKIT_ENABLED")))),
            "running": bool(hk_raw.get("running", False)),
            "paired": bool(hk_raw.get("paired", False)),
            "error": sanitize_log_text(hk_err, extra_secrets=secrets_list) if hk_err else None,
        }
        return {
            "ok": True,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "install": "compose" if self.managed else "classic",
            "configured": configured,
            "ports": self.ports(),
            "services": services,
            "chain": self.status_chain(guard_online=guard_online),
            "homekit": homekit_out,
            "ble_available": is_ble_available(),
            "entries": self.log_buffer.entries(
                limit=limit,
                extra_secrets=secrets_list,
                extra_buffers=extra_buffers,
            ),
        }


# ───────────────────────── HTTP glue (called from wyse_guard_api.py) ─────────────────────────


def _ctx_settings(ctx: Any) -> dict[str, Any]:
    settings_path = getattr(ctx, "settings_file", None)
    if settings_path is None:
        return {}
    try:
        raw = json.loads(Path(settings_path).read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _ctx_normalized_status(ctx: Any) -> dict[str, Any] | None:
    try:
        st = ctx.get_normalized_status()
        return st if isinstance(st, dict) else None
    except Exception:
        return None


def _guard_online(ctx: Any) -> bool | None:
    st = _ctx_normalized_status(ctx)
    return bool(st.get("online")) if st is not None else None


def _ctx_homekit_info(ctx: Any) -> dict[str, Any]:
    hk = getattr(ctx, "homekit", None)
    if hk is None:
        return {
            "supported": is_homekit_supported(),
            "enabled": False,
            "running": False,
            "paired": False,
            "error": None,
        }
    try:
        payload = hk.status_payload()
    except Exception:
        payload = {}
    supported = payload.get("hap_available")
    return {
        "supported": is_homekit_supported() if supported is None else bool(supported),
        "enabled": bool(getattr(hk, "enabled", payload.get("enabled", False))),
        "running": bool(payload.get("running", False)),
        "paired": bool(payload.get("paired", False)),
        "error": payload.get("error"),
    }


def _ctx_extra_secrets(ctx: Any, settings_data: dict[str, Any]) -> list[str]:
    secrets_out: list[str] = []
    tok = str(getattr(ctx, "token", "") or "").strip()
    if tok:
        secrets_out.append(tok)
    if hasattr(ctx, "_diagnostic_secrets"):
        try:
            for item in ctx._diagnostic_secrets():
                if item:
                    secrets_out.append(str(item))
        except Exception:
            pass
    for key in ("fabric_secret_hex", "api_token"):
        val = str(settings_data.get(key) or "").strip()
        if val:
            secrets_out.append(val)
    return secrets_out


def handle_get(handler: Any, ctx: Any, path: str) -> None:
    if path == "/api/v1/setup/state":
        settings_data = _ctx_settings(ctx)
        normalized = _ctx_normalized_status(ctx)
        guard_online = bool(normalized.get("online")) if normalized is not None else None
        hk_info = _ctx_homekit_info(ctx)
        payload = ctx.setup.state(
            guard_online=guard_online,
            has_master_pin=ctx.setup.has_master_pin(settings_data),
            timezone_name=ctx.setup.timezone_name(settings_data),
            guard_status=compact_guard_status(normalized, settings_data, guard_online=guard_online),
            homekit_supported=hk_info["supported"],
            homekit_enabled=hk_info["enabled"],
            ble_available=is_ble_available(),
        )
        handler._send_json(HTTPStatus.OK, payload)
        return
    if path == "/api/v1/setup/logs":
        settings_data = _ctx_settings(ctx)
        normalized = _ctx_normalized_status(ctx)
        guard_online = bool(normalized.get("online")) if normalized is not None else None
        hk_info = _ctx_homekit_info(ctx)
        qs = parse_qs(urlparse(getattr(handler, "path", path)).query)
        try:
            limit = int((qs.get("limit") or ["100"])[0])
        except (TypeError, ValueError):
            limit = 100
        ctx_buf = getattr(ctx, "log_buffer", None)
        extra_buffers = (ctx_buf,) if isinstance(ctx_buf, DiagnosticLogBuffer) else ()
        payload = ctx.setup.diagnostics(
            guard_online=guard_online,
            limit=limit,
            extra_secrets=_ctx_extra_secrets(ctx, settings_data),
            extra_buffers=extra_buffers,
            homekit_summary=hk_info,
        )
        handler._send_json(HTTPStatus.OK, payload)
        return
    handler._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def handle_post(handler: Any, ctx: Any, path: str) -> None:
    try:
        body = handler._read_json_body()
    except Exception:
        body = {}
    setup: SetupManager = ctx.setup
    try:
        if path == "/api/v1/setup/scan":
            result = setup.scan(body.get("hint"))
        elif path == "/api/v1/setup/identify":
            result = setup.identify(body.get("guard_ip"), body.get("entry_key"), body.get("node_id"))
        elif path == "/api/v1/setup/configure":
            result = setup.configure(
                advertise_host=body.get("advertise_host"),
                guard_ip=body.get("guard_ip"),
                node_id=body.get("node_id"),
                fabric_id=body.get("fabric_id"),
                account_id=body.get("account_id") or "my-home",
            )
        elif path == "/api/v1/setup/enroll":
            result = setup.enroll(body.get("entry_key"))
        elif path == "/api/v1/setup/ble-scan":
            result = setup.ble_scan(timeout_sec=body.get("timeout_sec"))
        elif path == "/api/v1/setup/ble-wifi":
            result = setup.ble_wifi(
                address=body.get("address"),
                node_id=body.get("node_id"),
                entry_key=body.get("entry_key"),
                ssid=body.get("ssid"),
                password=body.get("password"),
            )
        else:
            handler._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
    except SetupError as exc:
        handler._send_json(exc.status, exc.payload())
        return
    except Exception as exc:  # never leak a stack trace to the browser
        setup.record_log("error", "setup", f"Unexpected error on {path}: {type(exc).__name__}", code="INTERNAL")
        handler._send_json(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {"ok": False, "code": "INTERNAL", "error": f"Unexpected error: {type(exc).__name__}"},
        )
        return
    handler._send_json(HTTPStatus.OK, result)


# ───────────────────────── PASE worker (isolated subprocess) ─────────────────────────


def _pase_worker() -> int:
    """Authenticated read of the Guard's identity. Runs in its own process because the legacy
    OpenWeave library writes straight to the process file descriptors."""
    try:
        request = json.loads(sys.stdin.readline())
        addr = str(request["addr"])
        code = str(request["code"])
        node = int(str(request["node"]), 16)
    except (ValueError, KeyError, TypeError):
        return 2
    with os.fdopen(os.dup(1), "w", encoding="utf-8") as result, open(os.devnull, "w") as quiet:
        os.dup2(quiet.fileno(), 1)
        os.dup2(quiet.fileno(), 2)
        data: dict[str, Any]
        try:
            try:
                from openweave.WeaveDeviceMgr import WeaveDeviceManager  # type: ignore
            except Exception as exc:
                data = {"error": "MissingLibrary", "detail": f"{type(exc).__name__}: {exc}"}
            else:
                manager = WeaveDeviceManager()
                manager.SetLogFilter(0)
                try:
                    manager.ConnectDirectWithPairingCode(node, addr, code)
                    desc = manager.IdentifyDevice()
                    if manager.DeviceId() != node or desc.DeviceId not in (None, node):
                        raise ValueError("IdentityMismatch")
                    fabric = int(desc.FabricId or 0)
                    created = False
                    if fabric == 0:
                        manager.CreateFabric()
                        fabric = int(manager.IdentifyDevice().FabricId or 0)
                        created = True
                    if fabric == 0:
                        raise ValueError("NoFabric")
                    data = {"node": f"{node:016x}", "fabric": f"{fabric:016x}", "created_fabric": created}
                finally:
                    manager.Close()
        except Exception as exc:
            # Only numeric error fields are forwarded; device descriptors can contain secrets.
            data = {"error": type(exc).__name__}
            for field in ("err", "profileId", "statusCode"):
                value = getattr(exc, field, None)
                if isinstance(value, int):
                    data[field] = value
        print(json.dumps(data), file=result, flush=True)
    return 1 if "error" in data else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pase-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--scan", metavar="ADDRESS", help="Search the /24 around ADDRESS for Nest devices and print them")
    args = parser.parse_args(argv)
    if args.pase_worker:
        return _pase_worker()
    if args.scan:
        try:
            print(json.dumps(scan_for_guards(scan_network_for(args.scan)), indent=2))
        except SetupError as exc:
            print(exc.message, file=sys.stderr)
            return 1
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
