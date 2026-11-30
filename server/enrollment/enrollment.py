"""Manage the local account registry on the Wyse. Only a verified device can bind an intent."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time


SCHEMA = """
CREATE TABLE IF NOT EXISTS enrollment (
    node TEXT PRIMARY KEY NOT NULL, fabric TEXT NOT NULL, service TEXT NOT NULL,
    account TEXT NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32),
    expires_at INTEGER NOT NULL, bound_at INTEGER
)
"""


def identifier(value):
    if not re.fullmatch(r"[0-9a-fA-F]{1,16}", value) or int(value, 16) == 0:
        raise argparse.ArgumentTypeError("Expected a nonzero hexadecimal ID of up to 16 digits")
    return f"{int(value, 16):016x}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("status")
    issue = commands.add_parser("issue")
    for field in ("node", "fabric", "service"):
        issue.add_argument("--" + field, type=identifier, required=True)
    issue.add_argument("--account", required=True)
    issue.add_argument("--token-file", "--out", dest="token_file", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    mode = {"init": "rwc", "status": "ro", "issue": "rw"}[args.command]
    conn = sqlite3.connect(args.database.resolve().as_uri() + "?mode=" + mode, uri=True)
    try:
        with conn:
            if args.command == "init":
                conn.execute(SCHEMA)
            elif args.command == "status":
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT node,fabric,service,account,expires_at,bound_at FROM enrollment ORDER BY node")
                print(json.dumps([dict(row) for row in rows], indent=2))
            else:
                if not 1 <= len(args.account.encode()) <= 128 or "\x00" in args.account:
                    parser.error("Account must be 1 to 128 UTF-8 bytes and contain no NUL")
                token = secrets.token_hex(32)
                digest = hashlib.sha256(token.encode("ascii")).digest()
                # Serialize issuance. Only an expired, unbound intent can be replaced.
                conn.execute("BEGIN IMMEDIATE")
                now = int(time.time())
                conn.execute("DELETE FROM enrollment WHERE node=? AND bound_at IS NULL AND expires_at<=?", (args.node, now))
                conn.execute("INSERT INTO enrollment VALUES(?,?,?,?,?,?,NULL)",
                             (args.node, args.fabric, args.service, args.account, digest, now + 600))
                with args.token_file.open("x") as out:
                    try:
                        out.write(token + "\n")
                        out.flush()
                        os.fsync(out.fileno())
                        conn.commit()
                    except BaseException:
                        args.token_file.unlink(missing_ok=True)
                        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
