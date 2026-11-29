#!/usr/bin/env python3
"""Deploy the owner-operated OpenWeave v2 stack (directory, pairing, gateway) on the Wyse."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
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

IDENTITY_DIR = Path(os.environ.get("NSR_IDENTITY_DIR", "/var/lib/nest-guard-controller/service-identity-v2"))
OWNER_ROOT = Path(os.environ.get("NSR_OWNER_ROOT", "/var/lib/nest-guard-controller/owner-service-v2"))
BINARY_PATH = Path(os.environ.get("NSR_OWNER_BINARY", "/opt/nest-guard-enrollment/owner-service-v2/owner-service-v2"))
ENROLLMENT_PY = Path(os.environ.get("NSR_ENROLLMENT_PY", "/opt/nest-guard-enrollment/enrollment.py"))
IMAGE = os.environ.get("NSR_DOCKER_IMAGE", "nest-secure-resurrection:latest")
FABRIC_ID = os.environ.get("NSR_FABRIC_ID", "").strip().lower()
GUARD_NODE_ID = os.environ.get("NSR_GUARD_NODE_ID", "").strip().lower()
DIRECTORY_IP = os.environ.get("NSR_DIRECTORY_IP", "").strip()
GATEWAY_IP = os.environ.get("NSR_GATEWAY_IP", "").strip() or DIRECTORY_IP
PAIRING_IP = os.environ.get("NSR_PAIRING_IP", "").strip() or DIRECTORY_IP
ADVERTISE_HOST = os.environ.get("NSR_ADVERTISE_HOST", "").strip() or DIRECTORY_IP
ADVERTISE_GATEWAY_HOST = os.environ.get("NSR_ADVERTISE_GATEWAY_HOST", "").strip() or (
    ADVERTISE_HOST if GATEWAY_IP in ("0.0.0.0", DIRECTORY_IP) else GATEWAY_IP
)
ADVERTISE_PAIRING_HOST = os.environ.get("NSR_ADVERTISE_PAIRING_HOST", "").strip() or (
    ADVERTISE_HOST if PAIRING_IP in ("0.0.0.0", DIRECTORY_IP) else PAIRING_IP
)
ALLOWED_PEER_IDS = os.environ.get("NSR_ALLOWED_PEER_IDS", "").strip()
WEAVE_PORT = int(os.environ.get("NSR_WEAVE_PORT", "11095"))
DIRECTORY_PORT = int(os.environ.get("NSR_DIRECTORY_PORT", str(WEAVE_PORT)))
GATEWAY_PORT = int(os.environ.get("NSR_GATEWAY_PORT", str(WEAVE_PORT)))
PAIRING_PORT = int(os.environ.get("NSR_PAIRING_PORT", str(WEAVE_PORT)))


def ula_prefix_for_fabric(fabric_id: str) -> str:
    fid = int(fabric_id, 16)
    g = (fid >> 32) & 0xFF
    b1 = (fid >> 16) & 0xFFFF
    b2 = fid & 0xFFFF
    return f"fd{g:02x}:{b1:04x}:{b2:04x}"

ENDPOINTS = {
    "directory": "18b4300200000001",
    "tunnel": "18b4300200000011",
    "router": "18b4300200000012",
    "pairing": "18b4300200000010",
    "wdm": "18b4300200000003",
    "timesync": "18b4300200000005",
}


def run_cmd(*args: str, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Command {args!r} failed ({proc.returncode}):\n{proc.stdout}")
    return proc.stdout


def docker(*args: str) -> str:
    return run_cmd("docker", *args)


def stage_files() -> Path:
    if not BINARY_PATH.exists():
        raise FileNotFoundError(f"Missing binary: {BINARY_PATH}")
    if not (IDENTITY_DIR / "service-config.weave").exists():
        raise FileNotFoundError(f"Missing v2 identity in {IDENTITY_DIR}")

    OWNER_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(OWNER_ROOT, 0o755)
    shutil.copyfile(IDENTITY_DIR / "service-config.weave", OWNER_ROOT / "service-config.weave")

    accounts_dir = OWNER_ROOT / "accounts"
    accounts_dir.mkdir(exist_ok=True)
    os.chmod(accounts_dir, 0o700)
    state_dir = OWNER_ROOT / "state"
    state_dir.mkdir(exist_ok=True)
    os.chmod(state_dir, 0o755)
    db_path = accounts_dir / "accounts.sqlite"
    if not db_path.exists():
        env = dict(os.environ)
        env["PYTHONPATH"] = "/opt/nest-guard-enrollment"
        run_cmd(sys.executable, str(ENROLLMENT_PY), "--database", str(db_path), "init", env=env)
    os.chmod(db_path, 0o600)

    role_source = {"directory": "directory", "pairing": "pairing", "gateway": "tunnel"}
    for role, ep_name in role_source.items():
        role_dir = OWNER_ROOT / role
        role_dir.mkdir(exist_ok=True)
        os.chmod(role_dir, 0o755)
        dst_bin = role_dir / "owner-service-v2"
        tmp_bin = role_dir / "owner-service-v2.tmp"
        shutil.copy2(BINARY_PATH, tmp_bin)
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, dst_bin)

        shutil.copyfile(IDENTITY_DIR / f"{ep_name}.weave", role_dir / "cert.weave")
        shutil.copyfile(IDENTITY_DIR / f"{ep_name}.key.weave", role_dir / "key.weave")
        os.chmod(role_dir / "cert.weave", 0o644)
        os.chmod(role_dir / "key.weave", 0o600)

    certs_dir = OWNER_ROOT / "gateway" / "certs"
    certs_dir.mkdir(exist_ok=True)
    os.chmod(certs_dir, 0o755)
    for role in ("tunnel", "router", "pairing", "wdm", "timesync"):
        ep_id = ENDPOINTS[role]
        shutil.copyfile(IDENTITY_DIR / f"{role}.weave", certs_dir / f"{ep_id}.weave")
        shutil.copyfile(IDENTITY_DIR / f"{role}.key.weave", certs_dir / f"{ep_id}.key.weave")
        os.chmod(certs_dir / f"{ep_id}.weave", 0o644)
        os.chmod(certs_dir / f"{ep_id}.key.weave", 0o600)

    return accounts_dir


def stop_and_preserve_legacy() -> None:
    existing = set(docker("ps", "-a", "--format", "{{.Names}}").splitlines())
    for legacy in ("nest-directory", "nest-router", "nest-pairing"):
        if legacy in existing:
            docker("stop", legacy)

    for v1_name in ("wyse-owner-directory", "wyse-owner-pairing"):
        if v1_name in existing:
            backup = f"{v1_name}-v1"
            cmd_line = docker("inspect", "--format", "{{.Config.Entrypoint}}", v1_name).strip()
            if "owner-service-v2" in cmd_line:
                docker("rm", "-f", v1_name)
            else:
                docker("stop", v1_name)
                if backup not in existing:
                    docker("rename", v1_name, backup)
                else:
                    docker("rm", "-f", v1_name)

    if "wyse-owner-gateway" in existing:
        docker("rm", "-f", "wyse-owner-gateway")


def start_v2_containers(accounts_dir: Path) -> None:
    missing = [
        name
        for name, val in (
            ("NSR_FABRIC_ID", FABRIC_ID),
            ("NSR_DIRECTORY_IP", DIRECTORY_IP),
            ("NSR_GATEWAY_IP", GATEWAY_IP),
            ("NSR_PAIRING_IP", PAIRING_IP),
        )
        if not val
    ]
    if missing:
        raise RuntimeError(
            "Missing required environment variables: "
            + ", ".join(missing)
            + ". Set them in /etc/nest-secure-resurrection.env or run server/setup.sh."
        )
    binds = {(DIRECTORY_IP, DIRECTORY_PORT), (GATEWAY_IP, GATEWAY_PORT), (PAIRING_IP, PAIRING_PORT)}
    if len(binds) < 3:
        raise RuntimeError(
            "Directory, Gateway, and Pairing must have distinct (IP, port) bindings. "
            "Use either 3 IPs on port 11095 (LAN mode) or 1 IP on 3 ports e.g. 11095/11096/11097 (VPS mode)."
        )
    peer_env = ["-e", f"WYSE_ALLOWED_PEER_IDS={ALLOWED_PEER_IDS}"] if ALLOWED_PEER_IDS else []
    guard_env = ["-e", f"WYSE_ALLOWED_GUARD_NODE_ID={GUARD_NODE_ID}"] if GUARD_NODE_ID else []
    specs = [
        {
            "name": "wyse-owner-directory",
            "role": "directory",
            "host": DIRECTORY_IP,
            "port": DIRECTORY_PORT,
            "node_id": ENDPOINTS["directory"],
            "extra_docker": ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"],
            "extra_env": [
                "-e", f"WYSE_ADVERTISE_HOST={ADVERTISE_HOST}",
                "-e", f"WYSE_GATEWAY_HOST={ADVERTISE_GATEWAY_HOST}",
                "-e", f"WYSE_GATEWAY_PORT={GATEWAY_PORT}",
                "-e", f"WYSE_PAIRING_HOST={ADVERTISE_PAIRING_HOST}",
                "-e", f"WYSE_PAIRING_PORT={PAIRING_PORT}",
                *guard_env,
                *peer_env,
            ],
            "extra_args": [],
            "mount_accounts": False,
        },
        {
            "name": "wyse-owner-pairing",
            "role": "pairing",
            "host": PAIRING_IP,
            "port": PAIRING_PORT,
            "node_id": ENDPOINTS["pairing"],
            "extra_docker": ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"],
            "extra_env": [
                "-e", "GUARD_ENROLLMENT_DB=/accounts/accounts.sqlite",
                *guard_env,
                *peer_env,
            ],
            "extra_args": [],
            "mount_accounts": True,
        },
        {
            "name": "wyse-owner-gateway",
            "role": "gateway",
            "host": GATEWAY_IP,
            "port": GATEWAY_PORT,
            "node_id": ENDPOINTS["tunnel"],
            "extra_docker": [
                "--cap-drop", "ALL",
                "--cap-add", "NET_ADMIN",
                "--device", "/dev/net/tun",
                "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                "--sysctl", "net.ipv6.conf.all.accept_dad=0",
                "--sysctl", "net.ipv6.conf.default.accept_dad=0",
            ],
            "extra_env": [
                "-e", "WYSE_CERT_DIR=/service/certs",
                "-e", "GUARD_ENROLLMENT_DB=/accounts/accounts.sqlite",
                "-e", "WYSE_WDM_STATE_PATH=/state/guard-wdm-state.json",
                "-e", "WYSE_GUARD_SETTINGS_PATH=/accounts/guard-settings.json",
                *guard_env,
                *peer_env,
            ],
            "extra_args": [],
            "mount_accounts": True,
            "mount_state": True,
        },
    ]

    state_dir = OWNER_ROOT / "state"
    for spec in specs:
        role_dir = OWNER_ROOT / spec["role"]
        args = [
            "run", "-d",
            "--name", spec["name"],
            "--network", "bridge",
            "--restart", "unless-stopped",
            "--log-opt", "max-size=2m",
            "--log-opt", "max-file=3",
            *spec["extra_docker"],
            *spec["extra_env"],
            "-v", f"{role_dir}:/service:ro,Z",
            "--entrypoint", "/service/owner-service-v2",
            "-p", f"{spec['host']}:{spec['port']}:11095/tcp",
            "-p", f"{spec['host']}:{spec['port']}:11095/udp",
        ]
        if spec["mount_accounts"]:
            args += ["-v", f"{accounts_dir}:/accounts:rw,z"]
        if spec.get("mount_state"):
            args += ["-v", f"{state_dir}:/state:rw,z"]
        args += [
            IMAGE,
            "--role", spec["role"],
            "--node-id", spec["node_id"],
            "--fabric-id", FABRIC_ID,
            "--node-cert", "/service/cert.weave",
            "--node-key", "/service/key.weave",
            "--no-ca-cert",
            *spec["extra_args"],
        ]
        docker(*args)

        marker = f"Owner v2 {spec['role']} ready"
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            logs = docker("logs", spec["name"])
            if marker in logs and (spec["role"] == "directory" or "production device certificate required" in logs):
                probe_host = "127.0.0.1" if spec["host"] == "0.0.0.0" else spec["host"]
                with socket.create_connection((probe_host, spec["port"]), 2.0):
                    pass
                break
            time.sleep(0.25)
        else:
            logs = docker("logs", spec["name"])
            raise RuntimeError(f"{spec['name']} failed readiness check. Logs:\n{logs}")

    # Verify gateway dual-stack listeners and non-tentative service-tun0 ULAs
    gw_logs = docker("logs", "wyse-owner-gateway")
    if "ip4=1 ip6=1 acceptServiceEps=1" not in gw_logs:
        raise RuntimeError(f"wyse-owner-gateway missing dual-stack/acceptServiceEps readiness:\n{gw_logs}")

    gw_pid = docker("inspect", "-f", "{{.State.Pid}}", "wyse-owner-gateway").strip()
    tun_addrs = run_cmd("nsenter", "-t", gw_pid, "-n", "ip", "-6", "addr", "show", "dev", "service-tun0")
    if "tentative" in tun_addrs:
        raise RuntimeError(f"service-tun0 has tentative IPv6 addresses:\n{tun_addrs}")
    ula_prefix = ula_prefix_for_fabric(FABRIC_ID)
    for suffix in (":11/", ":12/", ":10/", ":3/", ":5/"):
        if f"{ula_prefix}:5:1ab4:3002:0{suffix}" not in tun_addrs:
            raise RuntimeError(f"service-tun0 missing ULA suffix {suffix} for prefix {ula_prefix}:\n{tun_addrs}")

    print("Deployed v2 owner stack:")
    for spec in specs:
        print(f"  - {spec['name']} ({spec['host']}:{spec['port']})")
    print("service-tun0 IPv6 addresses verified (non-tentative):")
    print(tun_addrs.strip())


def main() -> int:
    stop_and_preserve_legacy()
    accounts_dir = stage_files()
    start_v2_containers(accounts_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
