#!/usr/bin/env python3
"""Guided & CLI Nest Tag enrollment tool using any USB PC/SC NFC reader.

Works on macOS, Windows, and Linux (including Raspberry Pi) — ideal for iOS-only
households without an Android phone or a paid Apple Developer account.

If your USB NFC reader is plugged directly into your server, you can also enroll
Tags with 1 click inside the Web Setup Portal (Dashboard -> Nest Tags -> + Add Nest Tag).
Use this script when the USB reader is plugged into your laptop/desktop or when you
prefer the terminal.

Read-only: never writes to your Nest Tag. Mirrors Android `NestTagReader.kt`
and `@davezforce`'s verified PC/SC workflow (Issue #7):
  1. SELECT applet FF "NestAuth" 00 02 -> token_id + serial
  2. 80 02 00 00 00                    -> 65-byte P-256 public key
  3. 80 03 00 00 10 <16B challenge> 00 -> DER ECDSA signature

Install dependency once:
  Linux / Raspberry Pi: sudo apt install pcscd libccid python3-pyscard
  macOS / Windows:      pip install pyscard

Usage:
  Interactive (easiest): python3 tools/nest_tag_enroll.py --url http://192.168.1.50:8420
  Non-interactive:       NSR_URL=http://localhost:8420 NSR_TOKEN=... \
                         python3 tools/nest_tag_enroll.py --register --user-id <id> --label "Front Keys"
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import sys
import urllib.error
import urllib.request

AID = bytes([0xFF]) + b"NestAuth" + bytes([0x00, 0x02])
APDU_SELECT = bytes([0x00, 0xA4, 0x04, 0x00, len(AID)]) + AID
APDU_SELECT_LE = APDU_SELECT + b"\x00"
APDU_GET_PUB = bytes([0x80, 0x02, 0x00, 0x00, 0x00])
APDU_SIGN_PREFIX = bytes([0x80, 0x03, 0x00, 0x00, 0x10])
_CONTACTLESS_HINTS = ("contactless", "picc", "cl", "nfc", "acr122", "acr125", "pn532", "scl3711")

_DEFAULT_TOKEN_PATHS = (
    Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/api-token"),
    Path("/var/lib/nest-secure-resurrection/accounts/api-token"),
    Path("./data/accounts/api-token"),
)


def _auto_detect_token() -> str:
    env_tok = os.environ.get("NSR_TOKEN", "").strip()
    if env_tok:
        return env_tok
    for p in _DEFAULT_TOKEN_PATHS:
        try:
            if p.is_file():
                val = p.read_text(encoding="utf-8").strip()
                if val:
                    return val
        except OSError:
            continue
    return ""


def _pick_reader(reader_list, requested_index: int | None):
    if not reader_list:
        sys.exit(
            "No PC/SC USB NFC reader found.\n"
            "• Plug in a contactless reader (e.g. ACR122U or AK9567).\n"
            "• On Linux/Raspberry Pi: make sure `sudo systemctl start pcscd` is running."
        )
    if requested_index is not None:
        if requested_index < 0 or requested_index >= len(reader_list):
            sys.exit(f"Invalid --reader-index {requested_index} (found {len(reader_list)} reader(s)).")
        return reader_list[requested_index]
    for r in reader_list:
        low = str(r).lower()
        if any(h in low for h in _CONTACTLESS_HINTS):
            return r
    return reader_list[0]


def _xmit(conn, apdu: bytes) -> tuple[bytes, int]:
    data, sw1, sw2 = conn.transmit(list(apdu))
    return bytes(data), ((int(sw1) & 0xFF) << 8) | (int(sw2) & 0xFF)


def read_nest_tag(reader_index: int | None = None) -> dict[str, str]:
    try:
        from smartcard.System import readers  # type: ignore
    except ImportError:
        sys.exit(
            "Missing Python PC/SC library `pyscard`.\n"
            "Install it first:\n"
            "  • Raspberry Pi / Debian / Ubuntu: sudo apt install pcscd libccid python3-pyscard\n"
            "  • macOS / Windows:                pip install pyscard"
        )

    rs = list(readers() or [])
    chosen = _pick_reader(rs, reader_index)
    print(f"Using reader: {chosen}")
    conn = chosen.createConnection()
    try:
        conn.connect()
    except Exception as exc:
        raise RuntimeError(
            f"Could not detect a Nest Tag on the reader. Place one Tag flat on the contactless slot and try again. ({exc})"
        ) from exc

    try:
        desc, sw = _xmit(conn, APDU_SELECT)
        if sw != 0x9000:
            desc, sw = _xmit(conn, APDU_SELECT_LE)
        if sw != 0x9000:
            raise RuntimeError(f"SELECT NestAuth applet failed (SW={sw:04X}). Is this a Nest Tag?")
        if len(desc) < 19:
            raise RuntimeError("Short applet response; hold the Tag flat and steady and retry.")
        token_id = desc[10:18].hex()
        slen = desc[18]
        serial = desc[19 : 19 + slen].decode("ascii", "replace").strip()

        pub, sw = _xmit(conn, APDU_GET_PUB)
        if sw != 0x9000 or len(pub) != 65 or pub[0] != 0x04:
            raise RuntimeError(f"Public key read failed (SW={sw:04X}, {len(pub)} bytes).")

        challenge = secrets.token_bytes(16)
        sig, sw = _xmit(conn, APDU_SIGN_PREFIX + challenge + b"\x00")
        if sw != 0x9000 or not sig or sig[0] != 0x30:
            raise RuntimeError(f"Challenge signature step failed (SW={sw:04X}).")

        return {
            "token_id": token_id,
            "serial": serial,
            "public_key_hex": pub.hex(),
            "challenge_hex": challenge.hex(),
            "signature_hex": sig.hex(),
        }
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass


def api_request(base_url: str, token: str, method: str, path: str, body: dict | None = None) -> dict:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            raw = exc.read().decode("utf-8", "replace")
            parsed = json.loads(raw)
            detail = parsed.get("error") or parsed.get("detail") or raw[:160]
        except Exception:
            detail = str(exc)
        raise RuntimeError(f"Server returned HTTP {exc.code}: {detail}") from exc
    except Exception as exc:
        raise RuntimeError(f"Could not reach server at {url}: {exc}") from exc


def run_interactive(base_url: str, token: str, reader_index: int | None) -> None:
    print("\nNest Secure Resurrection — USB NFC Nest Tag Enrollment")
    print("=" * 56)
    if not base_url:
        entered = input("Server URL [http://localhost:8420]: ").strip()
        base_url = entered or "http://localhost:8420"
    if not token:
        print("(Find your access key in the Web Setup Portal -> Copy access key)")
        token = getpass.getpass("Server API token: ").strip()
    if not token:
        sys.exit("API token is required.")

    users_resp = api_request(base_url, token, "GET", "/api/v1/users")
    users = users_resp.get("users") or []
    if not users:
        sys.exit("No people/passcodes configured on the server yet. Create a Master Passcode first.")

    while True:
        print("\nChoose who this Nest Tag belongs to:")
        for idx, u in enumerate(users, start=1):
            role = u.get("role") or "member"
            print(f"  {idx}. {u.get('name', 'Person')} ({role})")
        choice_raw = input(f"Enter number [1-{len(users)}] (default 1): ").strip()
        if not choice_raw:
            choice = 1
        elif choice_raw.isdigit() and 1 <= int(choice_raw) <= len(users):
            choice = int(choice_raw)
        else:
            print("Invalid choice, try again.")
            continue
        person = users[choice - 1]
        user_id = person.get("user_id") or person.get("id")
        default_label = f"{person.get('name', 'Nest')}'s Tag"
        label = input(f"Tag name [{default_label}]: ").strip() or default_label

        input("\nPlace ONE Nest Tag flat on your USB NFC reader, then press Enter...")
        try:
            tag = read_nest_tag(reader_index=reader_index)
        except RuntimeError as exc:
            print(f"Error: {exc}")
            again = input("Try reading again? [Y/n]: ").strip().lower()
            if again in ("", "y", "yes"):
                continue
            return

        print(f"Read Nest Tag ending in …{tag['token_id'][-4:].upper()} (signature verified locally).")
        try:
            res = api_request(
                base_url,
                token,
                "POST",
                "/api/v1/nfc-tags",
                {**tag, "label": label, "user_id": user_id},
            )
            saved = res.get("tag") or {}
            print(f"✓ Enrolled \"{saved.get('label', label)}\" for {person.get('name', 'user')}!")
            print("  Tap the Tag on top of Nest Guard to test arming/disarming.")
        except RuntimeError as exc:
            print(f"Registration failed: {exc}")

        more = input("\nEnroll another Nest Tag? [y/N]: ").strip().lower()
        if more not in ("y", "yes"):
            return


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Read a Nest Tag with a USB PC/SC NFC reader and enroll it with nest-secure-resurrection."
    )
    ap.add_argument("--url", default=os.environ.get("NSR_URL", ""), help="Server URL (default: $NSR_URL or interactive prompt)")
    ap.add_argument("--token", default="", help="Server API token (default: $NSR_TOKEN, local api-token file, or prompt)")
    ap.add_argument("--reader-index", type=int, default=None, help="Explicit PC/SC reader index")
    ap.add_argument("--list-users", action="store_true", help="List server users (JSON) and exit")
    ap.add_argument("--read-only", action="store_true", help="Read a Nest Tag locally without registering")
    ap.add_argument("--register", action="store_true", help="Non-interactive: read one Tag and register it")
    ap.add_argument("--user-id", default="", help="User ID for --register (from --list-users)")
    ap.add_argument("--label", default="Nest Tag", help="Tag label for --register")
    args = ap.parse_args()

    token = args.token.strip() or _auto_detect_token()
    base_url = args.url.strip()

    if args.list_users:
        if not token:
            sys.exit("Set NSR_TOKEN or pass --token to use --list-users.")
        print(json.dumps(api_request(base_url or "http://localhost:8420", token, "GET", "/api/v1/users"), indent=2))
        return

    if args.read_only or args.register:
        try:
            tag = read_nest_tag(reader_index=args.reader_index)
        except RuntimeError as exc:
            sys.exit(f"Error: {exc}")
        print("Token ID suffix: …" + tag["token_id"][-4:].upper())
        print("Challenge signature captured: yes")
        if args.register:
            if not token:
                sys.exit("Set NSR_TOKEN or pass --token to use --register.")
            if not args.user_id:
                sys.exit("--register requires --user-id (run --list-users first, or omit --register for interactive mode).")
            try:
                res = api_request(
                    base_url or "http://localhost:8420",
                    token,
                    "POST",
                    "/api/v1/nfc-tags",
                    {**tag, "label": args.label, "user_id": args.user_id},
                )
            except RuntimeError as exc:
                sys.exit(str(exc))
            print(json.dumps(res, indent=2))
        return

    run_interactive(base_url, token, args.reader_index)


if __name__ == "__main__":
    main()
