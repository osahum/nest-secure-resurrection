#!/usr/bin/env python3
"""Nest Guard watchdog: polls /api/v1/status and pushes alerts via ntfy.

Contributed by @davezforce (Issue #10) — zero external dependencies (Python stdlib only).

Alerts on:
  - Nest server unreachable (after OFFLINE_CHECKS failed polls) / answering again
  - Nest Guard offline (after OFFLINE_CHECKS checks) / back online
  - Guard lost AC power (after 2 checks, with battery %) / AC restored
  - Alarm sounding (immediate, urgent priority) / alarm stopped
  - Guard tamper detected (immediate) / tamper cleared
  - Nest Detect offline (after DETECT_CHECKS checks, ~20 min) / back online
    (Detects with online=False and last_seen_utc=None right after a server restart
     are treated as unknown and skipped to avoid false restart alerts.)

Configuration (environment variables / systemd EnvironmentFile):
  NSR_URL         Server URL, e.g. http://127.0.0.1:8420
  NSR_TOKEN       Server API token
  NTFY_TOPIC      Private ntfy topic name (bare topic, NOT full URL; treat as secret)
  NTFY_SERVER     ntfy server URL (default: https://ntfy.sh)
  NTFY_TOKEN      Optional Bearer token for authenticated / self-hosted ntfy servers
  INTERVAL        Poll interval in seconds (default: 60)
  OFFLINE_CHECKS  Consecutive checks before server/Guard offline alert (default: 3)
  DETECT_CHECKS   Consecutive checks before Detect offline alert (default: 20)

Usage:
  python3 tools/guard_watchdog.py --test   # send one test alert and exit
  python3 tools/guard_watchdog.py          # run continuously
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value.strip() == "":
        sys.exit(f"missing setting {name}")
    return value.strip()


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def build_ntfy_request(title: str, message: str, priority: str = "default", tags: str = "") -> urllib.request.Request:
    topic = env("NTFY_TOPIC").lstrip("/")
    if topic.startswith("http://") or topic.startswith("https://"):
        sys.exit("NTFY_TOPIC must be the bare topic name (not a full https://ntfy.sh/... URL)")
    url = env("NTFY_SERVER", "https://ntfy.sh").rstrip("/") + "/" + topic
    req = urllib.request.Request(url, data=message.encode("utf-8"), method="POST")
    req.add_header("Title", title)
    req.add_header("Priority", priority)
    if tags:
        req.add_header("Tags", tags)
    ntfy_token = os.environ.get("NTFY_TOKEN", "").strip()
    if ntfy_token:
        req.add_header("Authorization", f"Bearer {ntfy_token}")
    return req


def notify(title: str, message: str, priority: str = "default", tags: str = "") -> None:
    req = build_ntfy_request(title, message, priority=priority, tags=tags)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        log(f"sent: {title} - {message}")
    except Exception as exc:  # keep running even if a push fails
        log(f"push failed ({exc}): {title} - {message}")


def get_status() -> dict:
    url = env("NSR_URL").rstrip("/") + "/api/v1/status"
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Bearer {env('NSR_TOKEN')}")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def detect_states(status: dict) -> dict[str, bool]:
    """Return {name: online_bool} for Detects the server has heard from.

    Right after the Nest server restarts, every Detect shows online=False with
    last_seen_utc=None until it checks in again. Those are treated as unknown
    and skipped so restarts and backups don't trigger false offline alerts.
    """
    result: dict[str, bool] = {}
    for i, d in enumerate(status.get("detects") or []):
        if not isinstance(d, dict) or "online" not in d:
            continue
        if not d.get("online") and d.get("last_seen_utc") is None:
            continue
        name = (
            d.get("fixture_label")
            or d.get("where_label")
            or d.get("label")
            or d.get("name")
            or f"Detect {i + 1}"
        )
        result[str(name)] = bool(d.get("online"))
    return result


class Debounce:
    """Report a state change only after it has held for `need` checks in a row."""

    def __init__(self, need: int, initial: bool) -> None:
        self.need = max(1, int(need))
        self.reported = initial
        self.candidate = initial
        self.count = 0

    def update(self, value: bool) -> bool | None:
        if value == self.reported:
            self.candidate, self.count = value, 0
            return None
        if value == self.candidate:
            self.count += 1
        else:
            self.candidate, self.count = value, 1
        if self.count >= self.need:
            self.reported, self.count = value, 0
            return value
        return None


def main() -> None:
    if "--test" in sys.argv:
        notify(
            "Guard watchdog test",
            "Notifications from Nest Secure Resurrection are working.",
            tags="white_check_mark",
        )
        return

    interval = max(5, int(env("INTERVAL", "60")))
    need = max(1, int(env("OFFLINE_CHECKS", "3")))
    detect_need = max(1, int(env("DETECT_CHECKS", "20")))

    server = Debounce(need, True)
    guard = Debounce(need, True)
    ac = Debounce(2, True)
    detects: dict[str, Debounce] = {}
    alarm_reported = "NOT_ALARMING"
    tamper_reported = "CLEAR"

    log(f"watchdog started; checking every {interval}s, alert after {need} failed checks (Detects: {detect_need})")
    notify("Guard watchdog started", "Watching Nest Guard.", priority="low", tags="eyes")

    while True:
        try:
            status = get_status()
            server_ok = True
        except (urllib.error.URLError, OSError, ValueError) as exc:
            status, server_ok = None, False
            log(f"server check failed: {exc}")

        change = server.update(server_ok)
        if change is False:
            notify(
                "Nest server not answering",
                f"No answer from the Nest server for {need} checks. Check your server host and containers.",
                priority="high",
                tags="warning",
            )
        elif change is True:
            notify("Nest server answering again", "The Nest server is back.", tags="white_check_mark")

        if status is not None:
            change = guard.update(bool(status.get("online")))
            if change is False:
                mins = max(1, (need * interval) // 60)
                notify(
                    "Nest Guard offline",
                    f"The Guard has been offline for about {mins} min. "
                    "Remote arm/disarm (app and API scripts) will not work until it reconnects.",
                    priority="high",
                    tags="rotating_light",
                )
            elif change is True:
                notify("Nest Guard back online", "The Guard is connected again.", tags="white_check_mark")

            power = status.get("power") or {}
            if "ac_present" in power:
                change = ac.update(bool(power.get("ac_present")))
                if change is False:
                    pct = power.get("battery_pct")
                    extra = f" Battery {pct}%." if pct is not None else ""
                    notify("Guard on battery", "The Guard lost AC power." + extra, priority="high", tags="electric_plug")
                elif change is True:
                    notify("Guard AC power restored", "The Guard is back on AC power.", tags="electric_plug")

            alarm = str(status.get("combined_alarm_state") or status.get("alarm_state") or "NOT_ALARMING")
            if alarm != alarm_reported:
                if alarm != "NOT_ALARMING":
                    notify("ALARM: Nest Guard", f"Alarm state: {alarm}", priority="urgent", tags="rotating_light")
                else:
                    notify("Alarm stopped", "The Guard is no longer alarming.", tags="white_check_mark")
                alarm_reported = alarm

            tamper = str(status.get("tamper_state") or "CLEAR")
            if tamper != tamper_reported:
                if tamper != "CLEAR":
                    notify("Guard tamper", f"Tamper state: {tamper}", priority="high", tags="warning")
                else:
                    notify("Tamper cleared", "The Guard's tamper state is clear.", tags="white_check_mark")
                tamper_reported = tamper

            for name, online in detect_states(status).items():
                if name not in detects:
                    detects[name] = Debounce(detect_need, True)
                change = detects[name].update(online)
                if change is False:
                    notify("Detect offline", f"{name} has stopped reporting.", priority="high", tags="warning")
                elif change is True:
                    notify("Detect back online", f"{name} is reporting again.", tags="white_check_mark")

        time.sleep(interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
