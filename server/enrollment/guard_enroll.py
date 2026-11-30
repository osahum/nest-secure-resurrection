#!/usr/bin/env python3
"""Safely enroll the physical Nest Guard once against the Wyse v2 owner service."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path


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
OWNER_V2_DIR = Path("/var/lib/nest-guard-controller/owner-service-v2")
ENROLLMENT_PY = Path("/opt/nest-guard-enrollment/enrollment.py")

GUARD_NODE_ID = os.environ.get("NSR_GUARD_NODE_ID", "").strip().lower()
FABRIC_ID = os.environ.get("NSR_FABRIC_ID", "").strip().lower()
SERVICE_ID = "18b4300100000001"
ACCOUNT_ID = os.environ.get("NSR_ACCOUNT_ID", "my-home").strip()
GUARD_ADDR = os.environ.get("NSR_GUARD_IP", "").strip()
DIRECTORY_IP = os.environ.get("NSR_DIRECTORY_IP", "").strip()
REQUIRED_CONTAINERS = ("wyse-owner-directory", "wyse-owner-pairing", "wyse-owner-gateway")


def validate_setup_code(code: str) -> str:
    cleaned = code.strip().upper()
    if len(cleaned) != 6 or not cleaned.isalnum():
        raise ValueError("Setup code must be 6 alphanumeric characters")
    return cleaned


def validate_service_config(sc_path: Path, weave_tool: str = WEAVE_TOOL) -> bytes:
    if not sc_path.exists():
        raise FileNotFoundError(f"Missing service config: {sc_path}")
    raw = sc_path.read_bytes()
    if not raw.startswith(b"\xd5"):
        raise ValueError(f"Service config {sc_path} is not raw Weave TLV")
    proc = subprocess.run(
        [weave_tool, "print-service-config", str(sc_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"weave print-service-config failed:\n{proc.stdout}")
    lowered = proc.stdout.lower()
    expected_tokens = ["18b4300200000001"]
    if DIRECTORY_IP:
        expected_tokens.append(DIRECTORY_IP.lower())
    for expected in expected_tokens:
        if expected not in lowered:
            raise RuntimeError(f"service-config missing {expected!r}:\n{proc.stdout}")
    expected_dir_port = os.environ.get("NSR_DIRECTORY_PORT", "").strip()
    if expected_dir_port and expected_dir_port != "11095":
        if expected_dir_port not in lowered:
            raise RuntimeError(f"service-config missing expected directory port {expected_dir_port}:\n{proc.stdout}")
    elif "11096" in lowered:
        raise RuntimeError(f"service-config still references legacy port 11096:\n{proc.stdout}")
    return raw


def containers_managed_by_docker() -> bool:
    """False inside the Docker Compose install, where this script runs in the gateway container itself."""
    if os.environ.get("NSR_SKIP_CONTAINER_CHECK", "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    return shutil.which("docker") is not None


def check_containers() -> str:
    if not containers_managed_by_docker():
        return ""
    for name in REQUIRED_CONTAINERS:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or proc.stdout.strip() != "true":
            raise RuntimeError(f"Container {name} is not running: {proc.stdout.strip()}")
    pid_proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Pid}}", "wyse-owner-gateway"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    return pid_proc.stdout.strip()


def issue_token(db_path: Path) -> bytes:
    # Remove any prior unused/unbound token row for this node before issuing a fresh one.
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.execute("DELETE FROM enrollment WHERE node=? AND bound_at IS NULL", (GUARD_NODE_ID,))
    finally:
        conn.close()

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="guard-tok-") as td:
        os.chmod(td, 0o700)
        tok_path = Path(td) / "token.txt"
        env = dict(os.environ)
        env["PYTHONPATH"] = OPENWEAVE_PARENT
        proc = subprocess.run(
            [
                sys.executable,
                str(ENROLLMENT_PY),
                "--database",
                str(db_path),
                "issue",
                "--node",
                GUARD_NODE_ID,
                "--fabric",
                FABRIC_ID,
                "--service",
                SERVICE_ID,
                "--account",
                ACCOUNT_ID,
                "--token-file",
                str(tok_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"enrollment.py issue failed:\n{proc.stdout}")
        token = tok_path.read_text().strip()
        if len(token) != 64:
            raise RuntimeError(f"Unexpected pairing token length {len(token)}")
        return token.encode("ascii")


def query_db_binding(db_path: Path) -> dict[str, object] | None:
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute(
            "SELECT node, fabric, service, account, expires_at, bound_at "
            "FROM enrollment WHERE node=? AND service=?",
            (GUARD_NODE_ID, SERVICE_ID),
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true", help="Read 6-character setup code from stdin without prompting")
    parser.add_argument("--device-addr", default=GUARD_ADDR)
    parser.add_argument("--service-config", type=Path, default=SERVICE_CONFIG_PATH)
    parser.add_argument("--access-token", type=Path, default=ACCESS_TOKEN_PATH)
    parser.add_argument("--database", type=Path, default=ACCOUNTS_DB)
    parser.add_argument("--capture-pcap", action="store_true", help="Optionally capture LAN/tunnel pcaps if tcpdump is installed")
    args = parser.parse_args(argv)

    missing = [n for n, v in (("NSR_GUARD_NODE_ID", GUARD_NODE_ID), ("NSR_FABRIC_ID", FABRIC_ID), ("NSR_GUARD_IP", args.device_addr)) if not v]
    if missing:
        raise SystemExit("Missing required configuration: " + ", ".join(missing) + " (check /etc/nest-secure-resurrection.env)")

    service_config_bytes = validate_service_config(args.service_config)
    gw_pid = check_containers()

    if args.stdin:
        raw_code = sys.stdin.readline()
    else:
        raw_code = getpass.getpass("Nest Guard 6-character setup code: ")
    setup_code = validate_setup_code(raw_code)

    pairing_token = issue_token(args.database)

    lan_pcap = OWNER_V2_DIR / "last-enroll-lan.pcap"
    tun_pcap = OWNER_V2_DIR / "last-enroll-tun.pcap"
    cap_procs: list[subprocess.Popen] = []
    if args.capture_pcap and gw_pid and shutil.which("tcpdump"):
        for p in (lan_pcap, tun_pcap):
            p.unlink(missing_ok=True)
        cap_procs.append(
            subprocess.Popen(
                [
                    "tcpdump", "-n", "--immediate-mode", "-U", "-i", "any", "-w", str(lan_pcap),
                    f"host {args.device_addr} or port 11095",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        cap_procs.append(
            subprocess.Popen(
                ["nsenter", "-t", gw_pid, "-n", "tcpdump", "-n", "--immediate-mode", "-U", "-i", "service-tun0", "-w", str(tun_pcap)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        time.sleep(0.6)

    enroll_error: str | None = None
    elapsed_s: float | None = None
    try:
        wake_guard(args.device_addr)
        if OPENWEAVE_PARENT not in sys.path:
            sys.path.insert(0, OPENWEAVE_PARENT)
        from openweave import WeaveDeviceMgr  # type: ignore

        dev_mgr = WeaveDeviceMgr.WeaveDeviceManager()
        try:
            dev_mgr.ConnectDirectWithPairingCode(
                int(GUARD_NODE_ID, 16),
                deviceAddr=args.device_addr,
                pairingCode=setup_code,
            )
            t0 = time.monotonic()
            try:
                dev_mgr.RegisterServicePairAccount(
                    int(SERVICE_ID, 16),
                    ACCOUNT_ID,
                    service_config_bytes,
                    pairing_token,
                    b"",
                )
            finally:
                elapsed_s = time.monotonic() - t0
        finally:
            dev_mgr.Close()
    except Exception as exc:
        enroll_error = str(exc)
    finally:
        if cap_procs:
            time.sleep(1.2)
            for proc in cap_procs:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            for p in (lan_pcap, tun_pcap):
                if p.exists():
                    os.chmod(p, 0o600)

    db_row = query_db_binding(args.database)
    logs: dict[str, str] = {}
    for name in REQUIRED_CONTAINERS if containers_managed_by_docker() else ():
        logs[name] = subprocess.run(
            ["docker", "logs", "--tail", "40", name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        ).stdout

    alarm_status = None
    alarm_error = None
    if enroll_error is None and db_row and db_row.get("bound_at") is not None:
        try:
            import guard_alarm  # type: ignore

            alarm_status = guard_alarm.read_status(int(GUARD_NODE_ID, 16), args.device_addr, args.access_token)
        except Exception as exc:
            alarm_error = str(exc)

    summary = {
        "enroll_ok": enroll_error is None,
        "enroll_error": enroll_error,
        "elapsed_s": round(elapsed_s, 3) if elapsed_s is not None else None,
        "db_row": db_row,
        "alarm_status": alarm_status,
        "alarm_error": alarm_error,
        "pcaps": [str(lan_pcap), str(tun_pcap)],
        "logs": logs,
    }
    print(json.dumps(summary, indent=2))
    return 0 if (enroll_error is None and db_row and db_row.get("bound_at") is not None) else 1


if __name__ == "__main__":
    raise SystemExit(main())
