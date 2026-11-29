#!/usr/bin/env python3
"""Generate owner-operated secp224r1 OpenWeave PKI, access token, and service config (v2)."""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
from pathlib import Path

DEFAULT_WEAVE_TOOL = os.environ.get("WEAVE_TOOL", "/usr/local/bin/weave")
DEFAULT_IDENTITY_DIR = Path("/var/lib/nest-guard-controller/service-identity-v2")
DEFAULT_OWNER_CONFIG = Path("/var/lib/nest-guard-controller/owner-service-v2/service-config.weave")

CA_ID = "0234722ee80a7d01"
ENDPOINTS = {
    "directory": "18b4300200000001",
    "tunnel": "18b4300200000011",
    "router": "18b4300200000012",
    "pairing": "18b4300200000010",
    "wdm": "18b4300200000003",
    "timesync": "18b4300200000005",
}


def ensure_raw_tlv(data: bytes) -> bytes:
    """Normalize Weave TLV payloads that may be raw binary TLV or base64-encoded."""
    if data.startswith(b"\xd5"):
        return data
    decoded = base64.b64decode(data.strip(), validate=True)
    if not decoded.startswith(b"\xd5"):
        raise ValueError(f"Decoded Weave TLV does not start with 0xd5 (got {decoded[:4]!r})")
    return decoded


def run_cmd(*args: str, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        args,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command {args!r} failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}"
        )
    return proc.stdout


def gen_secp224r1_key(out_path: Path) -> None:
    if not out_path.exists():
        run_cmd("openssl", "ecparam", "-name", "secp224r1", "-genkey", "-noout", "-out", str(out_path))
    os.chmod(out_path, 0o600)


def convert_to_raw_tlv(tool: str, kind: str, src: Path, dst: Path, mode: int = 0o644) -> None:
    subcmd = "convert-cert" if kind == "cert" else "convert-key"
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    run_cmd(tool, subcmd, "--weave", str(src), str(tmp))
    raw = ensure_raw_tlv(tmp.read_bytes())
    dst.write_bytes(raw)
    tmp.unlink(missing_ok=True)
    os.chmod(dst, mode)


def build_pki(
    identity_dir: Path,
    owner_service_config: Path | None,
    weave_tool: str = DEFAULT_WEAVE_TOOL,
    directory_host: str = "192.168.1.50",
    directory_port: int = 11095,
    valid_from: str = "2017-01-01",
    lifetime_days: int = 7300,
    subject: str = "nest-secure-local",
) -> dict:
    identity_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(identity_dir, 0o700)

    ca_key = identity_dir / "ca.key"
    ca_pem = identity_dir / "ca.pem"
    ca_weave = identity_dir / "ca.weave"

    gen_secp224r1_key(ca_key)
    if not ca_pem.exists():
        run_cmd(
            weave_tool,
            "gen-ca-cert",
            "--self",
            "-i",
            CA_ID,
            "-k",
            str(ca_key),
            "-o",
            str(ca_pem),
            "--valid-from",
            valid_from,
            "--lifetime",
            str(lifetime_days),
            "--sha256",
        )
    convert_to_raw_tlv(weave_tool, "cert", ca_pem, ca_weave, 0o644)

    endpoint_records: dict[str, dict[str, str]] = {}
    for role, ep_id in ENDPOINTS.items():
        key_pem = identity_dir / f"{role}.key"
        cert_pem = identity_dir / f"{role}.pem"
        cert_weave = identity_dir / f"{role}.weave"
        key_weave = identity_dir / f"{role}.key.weave"

        gen_secp224r1_key(key_pem)
        if not cert_pem.exists():
            run_cmd(
                weave_tool,
                "gen-service-endpoint-cert",
                "-i",
                ep_id,
                "-k",
                str(key_pem),
                "-C",
                str(ca_pem),
                "-K",
                str(ca_key),
                "-o",
                str(cert_pem),
                "--valid-from",
                valid_from,
                "--lifetime",
                str(lifetime_days),
                "--sha256",
            )
        convert_to_raw_tlv(weave_tool, "cert", cert_pem, cert_weave, 0o644)
        convert_to_raw_tlv(weave_tool, "key", key_pem, key_weave, 0o600)
        endpoint_records[role] = {
            "id": ep_id,
            "cert_pem": str(cert_pem),
            "cert_weave": str(cert_weave),
            "key_weave": str(key_weave),
        }

    # Controller access-token cert + key + binary access token
    at_key = identity_dir / "access-token.key"
    at_key_weave = identity_dir / "access-token.key.weave"
    at_cert_raw = identity_dir / "access-token.cert.raw"
    at_cert = identity_dir / "access-token.cert"
    at_bin = identity_dir / "access-token.bin"

    gen_secp224r1_key(at_key)
    convert_to_raw_tlv(weave_tool, "key", at_key, at_key_weave, 0o600)

    if not at_cert.exists():
        run_cmd(
            weave_tool,
            "gen-general-cert",
            "--self",
            "-S",
            subject,
            "-k",
            str(at_key),
            "-o",
            str(at_cert_raw),
            "--valid-from",
            valid_from,
            "--lifetime",
            str(lifetime_days),
            "--sha256",
        )
        at_cert.write_bytes(ensure_raw_tlv(at_cert_raw.read_bytes()))
        at_cert_raw.unlink(missing_ok=True)
    os.chmod(at_cert, 0o644)

    at_out = run_cmd(weave_tool, "make-access-token", str(at_cert), str(at_key_weave))
    at_bin.write_bytes(ensure_raw_tlv(at_out))
    os.chmod(at_bin, 0o600)

    # Service config referencing the fixed Directory endpoint ID 0x18B4300200000001
    sc_out = run_cmd(
        weave_tool,
        "make-service-config",
        "-c",
        str(ca_weave),
        "-c",
        str(at_cert),
        directory_host,
        str(directory_port),
    )
    sc_raw = ensure_raw_tlv(sc_out)
    sc_path = identity_dir / "service-config.weave"
    sc_path.write_bytes(sc_raw)
    os.chmod(sc_path, 0o644)

    if owner_service_config is not None:
        owner_service_config.parent.mkdir(parents=True, exist_ok=True)
        owner_service_config.write_bytes(sc_raw)
        os.chmod(owner_service_config, 0o644)

    # Validate everything before returning
    for role in ENDPOINTS:
        run_cmd("openssl", "verify", "-CAfile", str(ca_pem), str(identity_dir / f"{role}.pem"))
    at_info = run_cmd(weave_tool, "print-access-token", str(at_bin)).decode(errors="replace")
    if f"CommonName={subject}" not in at_info or "Private Key" not in at_info:
        raise RuntimeError(f"Unexpected print-access-token output:\n{at_info}")

    sc_info = run_cmd(weave_tool, "print-service-config", str(sc_path)).decode(errors="replace")
    sc_lower = sc_info.lower()
    expected_fields = [CA_ID, ENDPOINTS["directory"], directory_host, f"commonname={subject.lower()}"]
    if directory_port != 11095:
        expected_fields.append(str(directory_port))
    for expected in expected_fields:
        if expected not in sc_lower:
            raise RuntimeError(f"ServiceConfig missing expected field {expected!r}:\n{sc_info}")

    manifest = {
        "ca_id": CA_ID,
        "directory_host": directory_host,
        "directory_port": directory_port,
        "directory_endpoint_id": ENDPOINTS["directory"],
        "endpoints": endpoint_records,
        "ca_weave": str(ca_weave),
        "access_token_cert": str(at_cert),
        "access_token_bin": str(at_bin),
        "service_config": str(sc_path),
        "owner_service_config": str(owner_service_config) if owner_service_config else None,
        "subject": subject,
    }
    manifest_path = identity_dir / "identity.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    os.chmod(manifest_path, 0o644)
    return manifest


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity-dir", type=Path, default=DEFAULT_IDENTITY_DIR)
    parser.add_argument("--owner-config", type=Path, default=DEFAULT_OWNER_CONFIG)
    parser.add_argument("--weave-tool", default=DEFAULT_WEAVE_TOOL)
    parser.add_argument("--directory-host", default=os.environ.get("NSR_DIRECTORY_IP", "192.168.1.50"))
    parser.add_argument("--directory-port", type=int, default=11095)
    parser.add_argument("--valid-from", default="2017-01-01")
    parser.add_argument("--lifetime", type=int, default=7300)
    parser.add_argument("--subject", default=os.environ.get("NSR_SUBJECT", "nest-secure-local"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    manifest = build_pki(
        identity_dir=args.identity_dir,
        owner_service_config=args.owner_config,
        weave_tool=args.weave_tool,
        directory_host=args.directory_host,
        directory_port=args.directory_port,
        valid_from=args.valid_from,
        lifetime_days=args.lifetime,
        subject=args.subject,
    )
    print(json.dumps({"status": "ok", "identity_dir": str(args.identity_dir), "endpoints": list(ENDPOINTS.values()), "service_config": manifest["service_config"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
