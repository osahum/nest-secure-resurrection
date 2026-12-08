#!/usr/bin/env python3
"""Read-only PC/SC USB NFC helper for Nest Tag enrollment.

Mirrors Android `NestTagReader.kt` and iOS `NestTagNFCReader.swift`:
  1. SELECT applet FF "NestAuth" 00 02 -> token_id (8B) + serial
  2. 80 02 00 00 00                    -> 65-byte uncompressed P-256 public key
  3. 80 03 00 00 10 <16B challenge> 00 -> DER ECDSA signature

Never writes to the Nest Tag. Gracefully reports availability when `pyscard`
or `pcscd` is not installed/running on the host.

Originally inspired by @davezforce's Raspberry Pi PC/SC workflow (Issue #7).
"""

from __future__ import annotations

import secrets
from typing import Any

NEST_AUTH_AID = bytes([0xFF]) + b"NestAuth" + bytes([0x00, 0x02])
APDU_SELECT = bytes([0x00, 0xA4, 0x04, 0x00, len(NEST_AUTH_AID)]) + NEST_AUTH_AID
APDU_SELECT_LE = APDU_SELECT + b"\x00"
APDU_GET_PUBKEY = bytes([0x80, 0x02, 0x00, 0x00, 0x00])
APDU_SIGN_PREFIX = bytes([0x80, 0x03, 0x00, 0x00, 0x10])

_CONTACTLESS_HINTS = ("contactless", "picc", "cl", "nfc", "acr122", "acr125", "pn532", "scl3711")


class NestTagReadError(Exception):
    """Actionable user-facing error while discovering or reading a Nest Tag."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _is_contactless_name(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in _CONTACTLESS_HINTS)


def choose_preferred_reader_index(reader_names: list[str]) -> int | None:
    """Pick the contactless/PICC slot on combo readers, falling back to index 0."""
    if not reader_names:
        return None
    for idx, name in enumerate(reader_names):
        if _is_contactless_name(name):
            return idx
    return 0


def _import_pcsc_readers():
    try:
        from smartcard.System import readers as pcsc_readers  # type: ignore

        return pcsc_readers, None
    except Exception as exc:
        return None, str(exc)


def list_pcsc_readers() -> dict[str, Any]:
    """Return discovered PC/SC USB NFC readers without raising on missing drivers."""
    pcsc_readers, import_err = _import_pcsc_readers()
    if pcsc_readers is None:
        return {
            "pyscard_installed": False,
            "available": False,
            "readers": [],
            "preferred_index": None,
            "error": (
                "PC/SC USB NFC support (pyscard) is not installed on this server."
                if not import_err
                else f"pyscard unavailable: {import_err}"
            ),
        }

    try:
        raw_readers = list(pcsc_readers() or [])
    except Exception as exc:
        return {
            "pyscard_installed": True,
            "available": False,
            "readers": [],
            "preferred_index": None,
            "error": f"PC/SC service (pcscd) is not reachable: {exc}",
        }

    names = [str(r) for r in raw_readers]
    pref = choose_preferred_reader_index(names)
    items = [
        {
            "index": i,
            "name": name,
            "preferred": i == pref,
        }
        for i, name in enumerate(names)
    ]
    return {
        "pyscard_installed": True,
        "available": bool(items),
        "readers": items,
        "preferred_index": pref,
        "error": None if items else "No USB NFC reader detected. Plug in a PC/SC contactless reader and refresh.",
    }


def _xmit(conn: Any, apdu: bytes) -> tuple[bytes, int]:
    data, sw1, sw2 = conn.transmit(list(apdu))
    return bytes(data), ((int(sw1) & 0xFF) << 8) | (int(sw2) & 0xFF)


def read_nest_tag_from_connection(conn: Any, *, challenge: bytes | None = None) -> dict[str, str]:
    """Execute the read-only NestAuth APDU exchange against an open PC/SC connection."""
    desc, sw = _xmit(conn, APDU_SELECT)
    if sw != 0x9000:
        desc, sw = _xmit(conn, APDU_SELECT_LE)
    if sw != 0x9000:
        raise NestTagReadError(
            f"Could not select Nest Tag applet (SW={sw:04X}). Make sure you tapped a genuine Nest Tag.",
            status_code=400,
        )
    if len(desc) < 19:
        raise NestTagReadError(
            "Short Nest Tag response — hold the Tag flat and steady on the reader and try again.",
            status_code=400,
        )

    token_id = desc[10:18].hex()
    slen = desc[18]
    serial = desc[19 : 19 + slen].decode("ascii", "replace").strip()

    pub, sw = _xmit(conn, APDU_GET_PUBKEY)
    if sw != 0x9000 or len(pub) != 65 or pub[0] != 0x04:
        raise NestTagReadError(
            f"Failed to read Nest Tag public key (SW={sw:04X}, {len(pub)} bytes). Hold the Tag steady and retry.",
            status_code=400,
        )

    chal = challenge if challenge is not None else secrets.token_bytes(16)
    if len(chal) != 16:
        raise NestTagReadError("Challenge must be 16 bytes.", status_code=400)
    sig, sw = _xmit(conn, APDU_SIGN_PREFIX + chal + b"\x00")
    if sw != 0x9000 or not sig or sig[0] != 0x30:
        raise NestTagReadError(
            f"Nest Tag challenge signature failed (SW={sw:04X}). Hold the Tag steady and retry.",
            status_code=400,
        )

    return {
        "token_id": token_id,
        "serial": serial,
        "public_key_hex": pub.hex(),
        "challenge_hex": chal.hex(),
        "signature_hex": sig.hex(),
    }


def read_nest_tag(reader_index: int | None = None) -> dict[str, Any]:
    """Read a Nest Tag sitting on a connected PC/SC USB NFC reader."""
    pcsc_readers, import_err = _import_pcsc_readers()
    if pcsc_readers is None:
        raise NestTagReadError(
            "USB NFC reader support (pyscard) is not installed on this server"
            + (f" ({import_err})" if import_err else "")
            + ".",
            status_code=503,
        )

    try:
        raw_readers = list(pcsc_readers() or [])
    except Exception as exc:
        raise NestTagReadError(
            f"PC/SC service (pcscd) is not reachable ({exc}). Make sure pcscd is running on the host.",
            status_code=503,
        ) from exc

    if not raw_readers:
        raise NestTagReadError(
            "No USB NFC reader detected. Plug in a PC/SC contactless reader (e.g. ACR122U / AK9567) and try again.",
            status_code=503,
        )

    names = [str(r) for r in raw_readers]
    if reader_index is None:
        idx = choose_preferred_reader_index(names) or 0
    else:
        if reader_index < 0 or reader_index >= len(raw_readers):
            raise NestTagReadError(f"Selected USB NFC reader index {reader_index} is no longer connected.", status_code=400)
        idx = reader_index

    chosen = raw_readers[idx]
    conn = chosen.createConnection()
    try:
        conn.connect()
    except Exception as exc:
        raise NestTagReadError(
            f"No Nest Tag detected on '{names[idx]}'. Place one Nest Tag flat on the contactless reader and click Scan again. ({exc})",
            status_code=400,
        ) from exc

    try:
        tag = read_nest_tag_from_connection(conn)
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass

    return {
        **tag,
        "reader": names[idx],
        "reader_index": idx,
    }
