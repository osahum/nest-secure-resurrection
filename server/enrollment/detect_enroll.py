#!/usr/bin/env python3
"""Thread-assisted Nest Detect (Pinna) discovery and owner-service pairing via Nest Guard.

Note: To factory-reset a previously paired Nest Detect, hold its button for ~15s until
the light ring turns SOLID YELLOW, then release and wait for it to pulse blue (holding
for ~10s until a blue pulse only restarts the Detect without erasing its pairing).
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import time
from typing import Any


def _load_default_env(env_path: Path = Path("/etc/nest-secure-resurrection.env")) -> None:
    if not env_path.exists():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except OSError:
        pass


_load_default_env()

OPENWEAVE_PARENT = os.environ.get("NSR_INSTALL_DIR", "/opt/nest-guard-enrollment")
WEAVE_TOOL = os.environ.get("WEAVE_TOOL", "/usr/local/bin/weave")
SERVICE_CONFIG_PATH = Path("/var/lib/nest-guard-controller/service-identity-v2/service-config.weave")
ACCESS_TOKEN_PATH = Path("/var/lib/nest-guard-controller/service-identity-v2/access-token.bin")
ACCOUNTS_DB = Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/accounts.sqlite")


def _derive_guard_ula(fabric_id: str, guard_node_id: str) -> str:
    if not fabric_id or not guard_node_id:
        return ""
    fid = int(fabric_id, 16)
    nid = int(guard_node_id, 16)
    g = (fid >> 32) & 0xFF
    b1 = (fid >> 16) & 0xFFFF
    b2 = fid & 0xFFFF
    w1 = ((nid >> 48) & 0xFFFF) ^ 0x0200
    w2 = (nid >> 32) & 0xFFFF
    w3 = (nid >> 16) & 0xFFFF
    w4 = nid & 0xFFFF
    return f"fd{g:02x}:{b1:x}:{b2:x}:6:{w1:x}:{w2:x}:{w3:x}:{w4:x}"


GUARD_NODE_ID = os.environ.get("NSR_GUARD_NODE_ID", "").strip().lower()
FABRIC_ID = os.environ.get("NSR_FABRIC_ID", "").strip().lower()
SERVICE_ID = "18b4300100000001"
ACCOUNT_ID = os.environ.get("NSR_ACCOUNT_ID", "my-home").strip()
GUARD_LAN_IP = os.environ.get("NSR_GUARD_IP", "").strip()
GUARD_ULA = os.environ.get("NSR_GUARD_ULA", "").strip()
GUARD_ADDR = GUARD_ULA or GUARD_LAN_IP or _derive_guard_ula(FABRIC_ID, GUARD_NODE_ID)


def resolve_guard_addresses(
    explicit_addr: str = "",
    *,
    guard_ula: str = "",
    guard_lan_ip: str = "",
    fabric_id: str = "",
    guard_node_id: str = "",
) -> list[str]:
    """Return ordered Guard addresses to try: explicit/ULA override, else LAN IP then tunnel ULA."""
    if explicit_addr.strip():
        return [explicit_addr.strip()]
    ula_env = (guard_ula or GUARD_ULA).strip()
    if ula_env:
        return [ula_env]
    candidates: list[str] = []
    lan = (guard_lan_ip or GUARD_LAN_IP).strip()
    if lan:
        candidates.append(lan)
    derived = _derive_guard_ula(fabric_id or FABRIC_ID, guard_node_id or GUARD_NODE_ID)
    if derived and derived not in candidates:
        candidates.append(derived)
    return candidates

RENDEZVOUS_THREAD_ONLY = 0x0002
RENDEZVOUS_THREAD_AND_WIFI = 0x0003
NETWORK_TYPE_NAMES = {1: "Wi-Fi", 2: "Thread"}

ENROLLMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS enrollment (
    node TEXT PRIMARY KEY NOT NULL, fabric TEXT NOT NULL, service TEXT NOT NULL,
    account TEXT NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32),
    expires_at INTEGER NOT NULL, bound_at INTEGER
)
"""


def validate_setup_code(code: str) -> str:
    """Validate and uppercase a 6-character alphanumeric Nest setup key."""
    cleaned = code.strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{6}", cleaned):
        raise ValueError("Setup code must be 6 alphanumeric characters")
    return cleaned


def _norm_hex_id(value: str) -> str:
    cleaned = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{1,16}", cleaned) or int(cleaned, 16) == 0:
        raise ValueError("Expected nonzero hexadecimal node/fabric/service ID")
    return f"{int(cleaned, 16):016x}"


def summarize_networks_redacted(networks: Any) -> list[dict[str, Any]]:
    """Return safe network metadata only (never Thread keys, PSKc, Wi-Fi SSIDs, or keys)."""
    out: list[dict[str, Any]] = []
    for net in networks or []:
        if isinstance(net, dict):
            net_id = net.get("network_id") or net.get("NetworkId")
            net_type = net.get("network_type") or net.get("NetworkType")
            t_name = net.get("thread_name") or net.get("ThreadNetworkName")
            t_pan = net.get("thread_pan_id") or net.get("ThreadPANId")
            t_ch = net.get("thread_channel") or net.get("ThreadChannel")
            has_tkey = bool(net.get("has_thread_key") or net.get("ThreadNetworkKey"))
            has_ssid = bool(net.get("has_wifi_ssid") or net.get("WiFiSSID"))
        else:
            net_id = getattr(net, "NetworkId", None)
            net_type = getattr(net, "NetworkType", None)
            t_name = getattr(net, "ThreadNetworkName", None)
            t_pan = getattr(net, "ThreadPANId", None)
            t_ch = getattr(net, "ThreadChannel", None)
            has_tkey = getattr(net, "ThreadNetworkKey", None) is not None
            has_ssid = bool(getattr(net, "WiFiSSID", None))

        item: dict[str, Any] = {
            "network_id": net_id,
            "network_type": net_type,
            "network_type_name": NETWORK_TYPE_NAMES.get(net_type, str(net_type)),
        }
        if net_type == 1:
            item["has_wifi_ssid"] = has_ssid
        elif net_type == 2:
            item["thread_name"] = t_name
            item["thread_pan_id"] = f"0x{t_pan:04x}" if isinstance(t_pan, int) and t_pan != 0xFFFFFFFF else None
            item["thread_channel"] = t_ch if isinstance(t_ch, int) and t_ch != 0xFF else None
            item["has_thread_key"] = has_tkey
        out.append(item)
    return out


def summarize_device_desc(desc: Any) -> dict[str, Any]:
    """Extract safe identity fields from a Weave DeviceDescriptor without secrets."""
    def _get(attr: str) -> Any:
        return desc.get(attr) if isinstance(desc, dict) else getattr(desc, attr, None)

    dev_id = _get("DeviceId")
    fab_id = _get("FabricId")
    return {
        "node_id": f"{dev_id:016x}" if isinstance(dev_id, int) and dev_id > 0 else None,
        "vendor_id": _get("VendorId"),
        "product_id": _get("ProductId"),
        "product_revision": _get("ProductRevision"),
        "serial_number": _get("SerialNumber"),
        "sw_version": _get("SoftwareVersion"),
        "fabric_id": f"{fab_id:016x}" if isinstance(fab_id, int) and fab_id > 0 else None,
    }


def validate_service_config(sc_path: Path, weave_tool: str = WEAVE_TOOL) -> bytes:
    if not sc_path.exists():
        raise FileNotFoundError(f"Missing service config: {sc_path}")
    raw = sc_path.read_bytes()
    if not raw.startswith(b"\xd5"):
        raise ValueError(f"Service config {sc_path} is not raw Weave TLV")
    if Path(weave_tool).exists():
        proc = subprocess.run(
            [weave_tool, "print-service-config", str(sc_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"weave print-service-config failed:\n{proc.stdout}")
    return raw


def issue_token_for_node(
    db_path: Path,
    node_id_hex: str,
    fabric_id_hex: str = FABRIC_ID,
    service_id_hex: str = SERVICE_ID,
    account_id: str = ACCOUNT_ID,
    ttl_seconds: int = 600,
) -> bytes:
    """Issue a one-time 64-byte hex pairing token bound to a specific node in accounts.sqlite."""
    node_norm = _norm_hex_id(node_id_hex)
    fabric_norm = _norm_hex_id(fabric_id_hex)
    service_norm = _norm_hex_id(service_id_hex)
    if not 1 <= len(account_id.encode("utf-8")) <= 128 or "\x00" in account_id:
        raise ValueError("Invalid account ID")

    token = secrets.token_hex(32)
    digest = hashlib.sha256(token.encode("ascii")).digest()
    now = int(time.time())

    db_path.parent.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.execute(ENROLLMENT_SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM enrollment WHERE node=?", (node_norm,))
            conn.execute(
                "INSERT INTO enrollment VALUES(?,?,?,?,?,?,NULL)",
                (node_norm, fabric_norm, service_norm, account_id, digest, now + ttl_seconds),
            )
    finally:
        conn.close()
    return token.encode("ascii")


def query_db_binding(db_path: Path, node_id_hex: str, service_id_hex: str = SERVICE_ID) -> dict[str, Any] | None:
    if not db_path.exists():
        return None
    node_norm = _norm_hex_id(node_id_hex)
    service_norm = _norm_hex_id(service_id_hex)
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute(
            "SELECT node, fabric, service, account, expires_at, bound_at "
            "FROM enrollment WHERE node=? AND service=?",
            (node_norm, service_norm),
        ).fetchone()
        if row is None:
            return None
        return {
            "node": row[0],
            "fabric": row[1],
            "service": row[2],
            "account": row[3],
            "expires_at": row[4],
            "bound_at": row[5],
        }
    finally:
        conn.close()


def wake_guard(addr: str, port: int = 11095, timeout_s: float = 25.0) -> None:
    """Retry short TCP connects until Nest Guard wakes from Wi-Fi power-save."""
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


def _connect_with_access_token(dev_mgr: Any, guard_node: int, addr: str, tok: bytes) -> None:
    """Connect directly over TCP using CASE AccessToken when supported (avoids UDP 11095 clash)."""
    if hasattr(dev_mgr, "ConnectDirectWithAccessToken"):
        dev_mgr.ConnectDirectWithAccessToken(guard_node, deviceAddr=addr, accessToken=tok)
    else:
        dev_mgr.ConnectDevice(guard_node, deviceAddr=addr, accessToken=tok)


def connect_guard(dev_mgr: Any, addr: str, access_token_path: Path, guard_code: str | None) -> str:
    """Authenticate an already-constructed WeaveDeviceManager to the local Nest Guard."""
    guard_node = int(GUARD_NODE_ID, 16)
    attempts: list[tuple[str, Any]] = []
    if access_token_path.exists():
        tok = access_token_path.read_bytes()
        attempts.append(("access_token", lambda: _connect_with_access_token(dev_mgr, guard_node, addr, tok)))
    if guard_code:
        attempts.append(("pairing_code", lambda: dev_mgr.ConnectDirectWithPairingCode(guard_node, deviceAddr=addr, pairingCode=guard_code)))
    if not attempts:
        raise ValueError("Guard setup code or access-token.bin is required to authenticate to Nest Guard")

    last_exc: Exception | None = None
    for method, fn in attempts:
        try:
            fn()
            return method
        except Exception as exc:
            last_exc = exc
    assert last_exc is not None
    raise last_exc


def run_thread_assisted_detect(
    *,
    mode: str,
    detect_code: str,
    guard_code: str | None,
    device_addr: str,
    rendezvous_timeout: int,
    inactivity_timeout: int,
    service_config_path: Path,
    access_token_path: Path,
    database_path: Path,
) -> dict[str, Any]:
    if OPENWEAVE_PARENT not in sys.path:
        sys.path.insert(0, OPENWEAVE_PARENT)
    from openweave import WeaveDeviceMgr  # type: ignore

    candidates = resolve_guard_addresses(device_addr)
    if not candidates:
        raise ValueError("Guard address is required (set --device-addr, NSR_GUARD_IP, or NSR_GUARD_ULA)")

    active_addr = candidates[0]
    if len(candidates) == 1:
        wake_guard(active_addr)
    else:
        last_wake_err: Exception | None = None
        woke = False
        for idx, cand in enumerate(candidates):
            per_timeout = 8.0 if idx < len(candidates) - 1 else 25.0
            try:
                wake_guard(cand, timeout_s=per_timeout)
                active_addr = cand
                woke = True
                break
            except TimeoutError as exc:
                last_wake_err = exc
        if not woke and last_wake_err is not None:
            raise last_wake_err
    device_addr = active_addr

    summary: dict[str, Any] = {
        "mode": mode,
        "guard_node_id": GUARD_NODE_ID,
        "guard_addr": device_addr,
        "guard_auth_method": None,
        "guard_networks": [],
        "rendezvous_mode_enabled": None,
        "detect": None,
        "detect_networks": [],
        "paired": False,
        "db_binding": None,
        "error": None,
    }

    dev_mgr = WeaveDeviceMgr.WeaveDeviceManager()
    dev_mgr.SetLogFilter(0)
    thread_net = None
    fabric_cfg = None
    rendezvous_started = False

    try:
        summary["guard_auth_method"] = connect_guard(dev_mgr, device_addr, access_token_path, guard_code)
        guard_nets = dev_mgr.GetNetworks(1)
        summary["guard_networks"] = summarize_networks_redacted(guard_nets)
        thread_net = next((n for n in guard_nets if getattr(n, "NetworkType", None) == 2), None)

        try:
            fabric_cfg = dev_mgr.GetFabricConfig()
            summary["fabric_config_len"] = len(fabric_cfg) if fabric_cfg else 0
        except Exception:
            fabric_cfg = None
            summary["fabric_config_len"] = 0

        try:
            dev_mgr.SetRendezvousMode(RENDEZVOUS_THREAD_AND_WIFI)
            summary["rendezvous_mode_enabled"] = RENDEZVOUS_THREAD_AND_WIFI
            rendezvous_started = True
        except Exception as exc1:
            try:
                dev_mgr.SetRendezvousMode(RENDEZVOUS_THREAD_ONLY)
                summary["rendezvous_mode_enabled"] = RENDEZVOUS_THREAD_ONLY
                rendezvous_started = True
            except Exception as exc2:
                summary["rendezvous_mode_note"] = f"0x0003={exc1}; 0x0002={exc2}"

        dev_mgr.RemotePassiveRendezvous(
            rendezvousDeviceAddr=None,
            pairingCode=detect_code,
            rendezvousTimeout=rendezvous_timeout,
            inactivityTimeout=inactivity_timeout,
        )

        detect_desc = dev_mgr.IdentifyDevice()
        detect_info = summarize_device_desc(detect_desc)
        summary["detect"] = detect_info

        try:
            detect_nets = dev_mgr.GetNetworks(0)
            summary["detect_networks"] = summarize_networks_redacted(detect_nets)
        except Exception as exc:
            summary["detect_networks_note"] = str(exc)

        if mode == "pair":
            detect_node = detect_info.get("node_id")
            if not detect_node:
                raise RuntimeError("Detect IdentifyDevice did not return a valid DeviceId")
            service_config_bytes = validate_service_config(service_config_path)

            summary["failsafe_armed"] = False
            summary["failsafe_disarmed"] = False
            try:
                dev_mgr.ArmFailSafe(1, 1)
                summary["failsafe_armed"] = True
            except Exception as exc:
                summary["failsafe_arm_note"] = str(exc)

            if detect_info.get("fabric_id") != FABRIC_ID:
                if not fabric_cfg:
                    raise RuntimeError("Guard GetFabricConfig failed; cannot join Detect to fabric")
                dev_mgr.JoinExistingFabric(fabric_cfg)

            if thread_net is None:
                raise RuntimeError("Nest Guard did not return a Thread network with credentials")

            tnet = WeaveDeviceMgr.NetworkInfo(
                networkType=2,
                threadNetworkName=thread_net.ThreadNetworkName,
                threadExtendedPANId=thread_net.ThreadExtendedPANId,
                threadNetworkKey=thread_net.ThreadNetworkKey,
                threadPSKc=thread_net.ThreadPSKc,
                threadPANId=thread_net.ThreadPANId,
                threadChannel=thread_net.ThreadChannel,
            )
            net_id = dev_mgr.AddNetwork(tnet)
            dev_mgr.EnableNetwork(net_id)
            try:
                dev_mgr.TestNetworkConnectivity(net_id)
            except Exception:
                pass

            token = issue_token_for_node(database_path, detect_node)
            dev_mgr.RegisterServicePairAccount(
                int(SERVICE_ID, 16),
                ACCOUNT_ID,
                service_config_bytes,
                token,
                b"",
            )
            try:
                dev_mgr.DisarmFailSafe()
                summary["failsafe_disarmed"] = True
            except Exception as exc:
                summary["failsafe_disarm_note"] = str(exc)

            summary["paired"] = True
            summary["db_binding"] = query_db_binding(database_path, detect_node)
    except Exception as exc:
        summary["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            dev_mgr.Close()
        except Exception:
            pass
        if rendezvous_started:
            cleanup_mgr = WeaveDeviceMgr.WeaveDeviceManager()
            cleanup_mgr.SetLogFilter(0)
            try:
                connect_guard(cleanup_mgr, device_addr, access_token_path, guard_code)
                cleanup_mgr.SetRendezvousMode(0)
            except Exception:
                pass
            finally:
                try:
                    cleanup_mgr.Close()
                except Exception:
                    pass

    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("probe", "pair"), default="probe")
    p.add_argument("--stdin", action="store_true", help="Read detect code (line 1) and optional guard code (line 2) from stdin")
    p.add_argument("--device-addr", default="")
    p.add_argument("--rendezvous-timeout", type=int, default=90)
    p.add_argument("--inactivity-timeout", type=int, default=30)
    p.add_argument("--service-config", type=Path, default=SERVICE_CONFIG_PATH)
    p.add_argument("--access-token", type=Path, default=ACCESS_TOKEN_PATH)
    p.add_argument("--database", type=Path, default=ACCOUNTS_DB)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.stdin:
        detect_raw = sys.stdin.readline()
        guard_raw = sys.stdin.readline()
    else:
        detect_raw = getpass.getpass("Nest Detect 6-character setup code: ")
        guard_raw = getpass.getpass("Nest Guard 6-character setup code (optional if access token works): ")

    detect_code = validate_setup_code(detect_raw)
    if not guard_raw.strip():
        guard_raw = os.environ.get("NSR_GUARD_ENTRY_KEY", "")
    guard_code = validate_setup_code(guard_raw) if guard_raw.strip() else None

    res = run_thread_assisted_detect(
        mode=args.mode,
        detect_code=detect_code,
        guard_code=guard_code,
        device_addr=args.device_addr,
        rendezvous_timeout=args.rendezvous_timeout,
        inactivity_timeout=args.inactivity_timeout,
        service_config_path=args.service_config,
        access_token_path=args.access_token,
        database_path=args.database,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("error") is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
