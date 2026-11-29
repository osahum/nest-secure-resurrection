"""Read the owner's Nest Guard over authenticated Wi-Fi from the Wyse."""

import argparse
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import pwd
import re
import sqlite3
import subprocess
import sys


NODE = int(os.environ.get("NSR_GUARD_NODE_ID", "18b4300000000001"), 16)
ADDRESS = os.environ.get("NSR_GUARD_IP", "192.168.1.100")
DATABASE = Path("/var/lib/nest-guard-controller/local-controller.sqlite")


def live_read(code):
    from openweave.WeaveDeviceMgr import WeaveDeviceManager

    manager = WeaveDeviceManager()
    manager.SetLogFilter(0)
    try:
        manager.ConnectDirectWithPairingCode(NODE, ADDRESS, code)
        desc = manager.IdentifyDevice()
        if manager.DeviceId() != NODE or desc.DeviceId not in (None, NODE) or not desc.FabricId:
            raise ValueError("The authenticated device did not match its expected identity")
        networks = manager.GetNetworks(0)
        return {"node": f"{NODE:016x}", "fabric": f"{desc.FabricId:016x}", "address": ADDRESS,
                "networks": [{"id": n.NetworkId, "type": {1: "Wi-Fi", 2: "Thread"}.get(n.NetworkType, n.NetworkType)}
                             for n in networks],
                "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    finally:
        manager.Close()


def worker():
    # The legacy library writes directly to the process file descriptors.
    # Keep its diagnostics separate from the allowlisted response.
    code = sys.stdin.readline().strip()
    if not re.fullmatch(r"[a-zA-Z0-9]{6}", code):
        return 2
    with os.fdopen(os.dup(1), "w", encoding="utf-8") as result, open(os.devnull, "w") as quiet:
        os.dup2(quiet.fileno(), 1)
        os.dup2(quiet.fileno(), 2)
        try:
            data = live_read(code)
        except Exception as exc:
            # Only standard numeric errors are forwarded. Device descriptors can contain secrets.
            data = {"error": type(exc).__name__}
            for field in ("err", "profileId", "statusCode"):
                value = getattr(exc, field, None)
                if isinstance(value, int):
                    data[field] = value
        print(json.dumps(data), file=result, flush=True)
        return 1 if "error" in data else 0


def controller_record(database, owner, snapshot=None, link=False):
    if not link and not database.exists():
        return None
    mode = "rwc" if link else ("ro" if snapshot is None else "rw")
    conn = sqlite3.connect(database.resolve().as_uri() + "?mode=" + mode, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            if snapshot is not None:
                conn.execute("BEGIN IMMEDIATE")
            if link:
                conn.execute("""CREATE TABLE IF NOT EXISTS device (
                    node TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, fabric TEXT NOT NULL,
                    linked_at TEXT NOT NULL, last_verified_at TEXT NOT NULL)""")
            node = f"{NODE:016x}"
            record = conn.execute("SELECT * FROM device WHERE node=?", (node,)).fetchone()
            if record is not None and record["owner"] != owner:
                raise ValueError("This device is linked to a different local account")
            if snapshot is None:
                return dict(record) if record else None
            if snapshot["node"] != node:
                raise ValueError("The device identity does not match the local controller")
            now = snapshot["verified_at"]
            if record:
                if record["fabric"] != snapshot["fabric"]:
                    raise ValueError("The device's fabric differs from its saved binding")
                conn.execute("UPDATE device SET last_verified_at=? WHERE node=?", (now, node))
            elif link:
                conn.execute("INSERT INTO device VALUES(?,?,?,?,?)", (node, owner, snapshot["fabric"], now, now))
            else:
                return None
            return dict(conn.execute("SELECT * FROM device WHERE node=?", (node,)).fetchone())
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--link", action="store_true", help="Record the verified Guard for this local Unix account")
    modes.add_argument("--saved", action="store_true", help="Show the persistent local binding without contacting the Guard")
    parser.add_argument("--code-stdin", action="store_true", help="Read the printed code from standard input")
    args = parser.parse_args()
    os.umask(0o077)
    owner = pwd.getpwuid(os.getuid()).pw_name
    if args.saved:
        print(json.dumps({"local_binding": controller_record(DATABASE, owner)}, indent=2))
        return 0
    code = sys.stdin.readline().strip() if args.code_stdin else getpass.getpass("Guard's printed setup code: ").strip()
    if not re.fullmatch(r"[a-zA-Z0-9]{6}", code):
        raise ValueError("Expected the six-character code printed on the Guard")
    try:
        completed = subprocess.run([sys.executable, __file__, "--worker"], input=code + "\n", text=True,
                                   capture_output=True, timeout=24)
    except subprocess.TimeoutExpired:
        raise ValueError("The Guard did not respond over Wi-Fi within 24 seconds") from None
    try:
        snapshot = json.loads(completed.stdout)
    except ValueError:
        raise ValueError("The OpenWeave reader stopped before it returned a status") from None
    if completed.returncode:
        raise ValueError("Authenticated Wi-Fi read failed: " + json.dumps(snapshot))
    record = controller_record(DATABASE, owner, snapshot, args.link)
    print(json.dumps({"transport": "Wi-Fi / PASE", **snapshot, "local_binding": record}, indent=2))
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        sys.exit(worker())
    try:
        sys.exit(main())
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(str(exc))
