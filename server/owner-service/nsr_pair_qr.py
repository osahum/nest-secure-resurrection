#!/usr/bin/env python3
"""Print a scannable App Pairing QR code (`nsr://connect?...`) and Web Setup link.

Runs with zero third-party dependencies using a built-in QR code encoder
(ISO/IEC 18004 byte mode, EC level L, versions 1-10) so `setup.sh` and users can
pair the iOS and Android apps in one scan right from the server terminal.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import socket
import sys
from urllib.parse import urlencode

DEFAULT_TOKEN_FILE = Path("/var/lib/nest-guard-controller/owner-service-v2/accounts/api-token")


def build_pairing_uri(base_url: str, token: str, home_name: str = "Home") -> str:
    """Build the universal `nsr://connect` pairing URI for iOS & Android apps."""
    clean_url = base_url.strip().rstrip("/")
    clean_tok = token.strip()
    clean_name = (home_name or "Home").strip() or "Home"
    qs = urlencode({"url": clean_url, "token": clean_tok, "name": clean_name})
    return f"nsr://connect?{qs}"


def detect_lan_ip() -> str:
    for target in ("192.168.0.1", "10.0.0.1", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 80))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    return "127.0.0.1"


# --- Minimal zero-dependency QR Code Encoder (Byte mode, EC Level L, Versions 1..10) ---
# (Version, total_codewords, ec_codewords_per_block, num_blocks, align_centers)
_QR_VERSIONS = [
    (1, 26, 7, 1, ()),
    (2, 44, 10, 1, (6, 18)),
    (3, 70, 15, 1, (6, 22)),
    (4, 100, 20, 1, (6, 26)),
    (5, 134, 26, 1, (6, 30)),
    (6, 172, 18, 2, (6, 34)),
    (7, 196, 20, 2, (6, 22, 38)),
    (8, 242, 24, 2, (6, 24, 42)),
    (9, 292, 30, 2, (6, 26, 46)),
    (10, 346, 18, 4, (6, 28, 50)),
]

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, root)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_gen_poly(ec_len)
    rem = [0] * ec_len
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for i in range(ec_len):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _format_bits(ec_bits: int, mask: int) -> int:
    data = (ec_bits << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(ver: int) -> int:
    rem = ver
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (ver << 12) | rem


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Encode UTF-8 text into a boolean QR matrix (True = dark module)."""
    raw = text.encode("utf-8")
    chosen = None
    for ver, total_cw, ec_cw, blocks, aligns in _QR_VERSIONS:
        data_cw = total_cw - ec_cw * blocks
        cc_bits = 8 if ver <= 9 else 16
        cap_bytes = (data_cw * 8 - 4 - cc_bits) // 8
        if len(raw) <= cap_bytes:
            chosen = (ver, total_cw, ec_cw, blocks, aligns, data_cw, cc_bits)
            break
    if chosen is None:
        raise ValueError(f"QR payload too long ({len(raw)} bytes > v10 capacity)")
    ver, total_cw, ec_cw, blocks, aligns, data_cw, cc_bits = chosen

    # Bitstream: mode=0100 (byte), length, payload, terminator, pad bytes
    bits: list[int] = []

    def _push(val: int, n: int) -> None:
        for shift in range(n - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _push(0b0100, 4)
    _push(len(raw), cc_bits)
    for b in raw:
        _push(b, 8)
    _push(0, min(4, data_cw * 8 - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = [
        int("".join(str(b) for b in bits[i : i + 8]), 2) for i in range(0, len(bits), 8)
    ]
    pad_seq = (0xEC, 0x11)
    idx = 0
    while len(codewords) < data_cw:
        codewords.append(pad_seq[idx % 2])
        idx += 1

    # Split into RS blocks (group 1 & optional group 2) and interleave
    short_len = data_cw // blocks
    long_blocks = data_cw % blocks
    short_blocks = blocks - long_blocks
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for bi in range(blocks):
        blen = short_len + (1 if bi >= short_blocks else 0)
        blk = codewords[pos : pos + blen]
        pos += blen
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_cw))

    final_cw: list[int] = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                final_cw.append(blk[i])
    for i in range(ec_cw):
        for blk in ec_blocks:
            final_cw.append(blk[i])

    size = ver * 4 + 17
    mat = [[False] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = dark
            func[r][c] = True

    # Finder patterns + separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set_func(r, c, in_outer and (on_border or in_center))

    # Timing patterns
    for i in range(8, size - 8):
        _set_func(6, i, i % 2 == 0)
        _set_func(i, 6, i % 2 == 0)

    # Alignment patterns
    for ar in aligns:
        for ac in aligns:
            if (ar == 6 and ac == 6) or (ar == 6 and ac == size - 7) or (ar == size - 7 and ac == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(ar + dr, ac + dc, dark)

    # Dark module & reserve format info areas
    _set_func(size - 8, 8, True)
    for i in range(9):
        if not func[8][i]:
            _set_func(8, i, False)
        if not func[i][8]:
            _set_func(i, 8, False)
    for i in range(8):
        _set_func(8, size - 1 - i, False)
        _set_func(size - 1 - i, 8, False)

    # Version info (v7+)
    if ver >= 7:
        vbits = _version_bits(ver)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            a, b = size - 11 + (i % 3), i // 3
            _set_func(a, b, bit)
            _set_func(b, a, bit)

    # Place data bits
    data_bits = [(cw >> shift) & 1 for cw in final_cw for shift in range(7, -1, -1)]
    bi = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c]:
                    val = bool(data_bits[bi]) if bi < len(data_bits) else False
                    bi += 1
                    # Mask pattern 0: (r + c) % 2 == 0
                    if (r + c) % 2 == 0:
                        val = not val
                    mat[r][c] = val
        upward = not upward
        col -= 2

    # Write format bits (EC level L = 01, mask = 0)
    fbits = _format_bits(0b01, 0)
    for i in range(6):
        mat[8][i] = bool((fbits >> (14 - i)) & 1)
    mat[8][7] = bool((fbits >> 8) & 1)
    mat[8][8] = bool((fbits >> 7) & 1)
    mat[7][8] = bool((fbits >> 6) & 1)
    for i in range(6):
        mat[5 - i][8] = bool((fbits >> (5 - i)) & 1)
    for i in range(7):
        mat[size - 1 - i][8] = bool((fbits >> (14 - i)) & 1)
    for i in range(8):
        mat[8][size - 8 + i] = bool((fbits >> (7 - i)) & 1)

    return mat


def render_terminal_qr(text: str, *, quiet: int = 2) -> str:
    """Render a compact scannable QR code using UTF-8 half-block characters."""
    mat = encode_qr_matrix(text)
    size = len(mat)
    padded = [
        [False] * (size + 2 * quiet) for _ in range(quiet)
    ] + [
        ([False] * quiet) + row + ([False] * quiet) for row in mat
    ] + [
        [False] * (size + 2 * quiet) for _ in range(quiet)
    ]
    lines: list[str] = []
    # Invert visually for dark terminals? Use explicit white-bg/black-fg ANSI so
    # it scans reliably on BOTH light and dark terminals!
    reset = "\x1b[0m"
    wb = "\x1b[30;47m"
    for r in range(0, len(padded), 2):
        top = padded[r]
        bot = padded[r + 1] if r + 1 < len(padded) else [False] * len(top)
        row_chars: list[str] = []
        for t, b in zip(top, bot):
            if t and b:
                row_chars.append("█")
            elif t and not b:
                row_chars.append("▀")
            elif not t and b:
                row_chars.append("▄")
            else:
                row_chars.append(" ")
        lines.append(f"{wb}{''.join(row_chars)}{reset}")
    return "\n".join(lines)


def render_svg_qr(text: str, *, quiet: int = 4) -> str:
    """Render a crisp standalone SVG QR code for web/desktop display."""
    mat = encode_qr_matrix(text)
    size = len(mat)
    full = size + 2 * quiet
    rects = []
    for r, row in enumerate(mat):
        for c, dark in enumerate(row):
            if dark:
                rects.append(f'<rect x="{c + quiet}" y="{r + quiet}" width="1" height="1"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {full} {full}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{full}" height="{full}" fill="#ffffff"/>'
        f'<g fill="#000000">{"".join(rects)}</g></svg>'
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", default="", help="Override server URL (e.g. http://192.168.1.50:8420 or https://alarm.example.com)")
    p.add_argument("--port", type=int, default=int(os.environ.get("NSR_API_PORT") or 8420))
    p.add_argument("--token-file", type=Path, default=DEFAULT_TOKEN_FILE)
    p.add_argument("--name", default="Home", help="Default home display name")
    args = p.parse_args(argv)

    if not args.token_file.exists():
        sys.stderr.write(f"API token file not found: {args.token_file}\n")
        return 1
    token = args.token_file.read_text(encoding="utf-8").strip()
    base_url = args.url.strip().rstrip("/") if args.url.strip() else f"http://{detect_lan_ip()}:{args.port}"
    uri = build_pairing_uri(base_url, token, args.name)

    print()
    print("Scan this QR code in the Nest Guard iOS or Android app")
    print("(Settings -> Scan Server QR Code):")
    print()
    print(render_terminal_qr(uri))
    print()
    print(f"Server URL: {base_url}")
    print(f"Web Setup Portal (open on your laptop browser):")
    print(f"  {base_url}/setup#token={token}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
