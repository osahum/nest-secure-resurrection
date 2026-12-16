#!/usr/bin/env python3
"""Disarm Nest Guard automatically when a Nest x Yale lock is unlocked via its KEYPAD.

Contributed by @davezforce (Issue #9) — uses a local Starling Home Hub Developer
Connect API (v2.7+ for `lastLockUnlockMethod`) and Python standard library only.

Unlocks from an app, Apple HomeKit, thumb turn, or physical key do NOT disarm
Nest Guard, matching the original Nest Secure + Nest x Yale Lock integration.

Configuration (environment variables / systemd EnvironmentFile, chmod 600):
  STARLING_URL  Starling Home Hub URL, e.g. http://192.168.1.40:3080
  STARLING_KEY  Starling Developer Connect API key (read access to lock)
  NSR_URL       Nest Secure Resurrection server URL, e.g. http://localhost:8420
  NSR_TOKEN     Server API token
  NSR_PIN       Dedicated Nest Guard user PIN (e.g. "Yale Keypad" user)
  LOCK_IDS      Optional comma-separated Starling lock IDs (default: all locks)

Usage:
  python3 tools/starling_keypad_disarm.py --list     # list locks and unlock methods
  python3 tools/starling_keypad_disarm.py --dry-run  # log keypad unlocks without disarming
  python3 tools/starling_keypad_disarm.py            # run continuously
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

POLL_SECONDS = 1.0
DISARM_COOLDOWN = 10.0


def env(name: str, required: bool = True, default: str = "") -> str:
    v = os.environ.get(name, default).strip()
    if required and not v:
        sys.exit(f"Missing environment variable {name}")
    return v


def http_json(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict | None = None,
    timeout: int = 10,
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")
        except Exception:
            return e.code, {}


def starling(path: str) -> tuple[int, dict]:
    base = env("STARLING_URL").rstrip("/") + "/api/connect/v1"
    sep = "&" if "?" in path else "?"
    return http_json(f"{base}{path}{sep}key={env('STARLING_KEY')}")


def find_locks() -> list[dict]:
    wanted = {x.strip() for x in env("LOCK_IDS", False).split(",") if x.strip()}
    code, data = starling("/devices")
    if code != 200:
        sys.exit(f"Starling /devices failed ({code}): {data}")
    locks = [d for d in data.get("devices", []) if d.get("type") == "lock"]
    if wanted:
        locks = [d for d in locks if d["id"] in wanted]
    return locks


def lock_props(lock_id: str) -> dict | None:
    code, data = starling(f"/devices/{lock_id}")
    if code != 200:
        return None
    return data.get("properties", {})


def should_disarm_on_transition(
    prev: tuple[str | None, str | None] | None,
    cur: tuple[str | None, str | None],
) -> bool:
    """Return True only when a lock transitions into unlocked via keypad."""
    if prev is None or cur == prev:
        return False
    return str(cur[0] or "").lower() == "unlocked" and str(cur[1] or "").lower() == "keypad"


def disarm() -> tuple[int, dict]:
    return http_json(
        env("NSR_URL").rstrip("/") + "/api/v1/command/disarm",
        method="POST",
        headers={"Authorization": f"Bearer {env('NSR_TOKEN')}"},
        body={"pin": env("NSR_PIN")},
        timeout=30,
    )


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Disarm Nest Guard when a Nest x Yale lock is unlocked from its keypad via Starling Home Hub."
    )
    ap.add_argument("--list", action="store_true", help="List locks and their last unlock method, then exit")
    ap.add_argument("--dry-run", action="store_true", help="Watch locks and log keypad unlocks without disarming")
    a = ap.parse_args()

    code, st = starling("/status")
    if code != 200:
        sys.exit(f"Starling /status failed ({code}): {st}")
    print(f"Starling API version {st.get('apiVersion')} (needs 2.7+ for lastLockUnlockMethod)")

    locks = find_locks()
    if not locks:
        sys.exit("No locks found on the Starling hub.")
    if a.list:
        for d in locks:
            p = lock_props(d["id"]) or {}
            print(f"- {d.get('where', '')} {d.get('name', '')}  id={d['id']}")
            print(
                f"    currentState={p.get('currentState')}  "
                f"lastLockUnlockMethod={p.get('lastLockUnlockMethod')}"
            )
        return

    print("Watching:", ", ".join(f"{d.get('where', '')} {d.get('name', '')}".strip() for d in locks))
    last: dict[str, tuple[str | None, str | None]] = {}
    last_disarm = 0.0
    while True:
        for d in locks:
            p = lock_props(d["id"])
            if p is None:
                continue
            cur = (p.get("currentState"), p.get("lastLockUnlockMethod"))
            prev = last.get(d["id"])
            last[d["id"]] = cur
            if prev is None or cur == prev:
                continue
            label = f"{d.get('where', '')} {d.get('name', '')}".strip()
            print(time.strftime("%Y-%m-%d %H:%M:%S"), label, prev, "->", cur, flush=True)
            if should_disarm_on_transition(prev, cur):
                if time.time() - last_disarm < DISARM_COOLDOWN:
                    print("  skipped (cooldown)", flush=True)
                    continue
                if a.dry_run:
                    print("  DRY RUN: would disarm the Guard", flush=True)
                    continue
                code, res = disarm()
                last_disarm = time.time()
                print(
                    f"  disarm -> HTTP {code} {res.get('outcome') or res.get('error') or res}",
                    flush=True,
                )
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
