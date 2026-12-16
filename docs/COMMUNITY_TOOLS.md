# Community Companion Tools & Integrations

Optional, zero-dependency Python scripts under [`tools/`](../tools/) contributed by the community that extend your local Nest Secure Resurrection server using its REST API.

---

## 1. Push Alerts via `ntfy` — Guard Offline, Power Loss, Alarm, Tamper & Detect Offline

**Script:** [`tools/guard_watchdog.py`](../tools/guard_watchdog.py) *(contributed by `@davezforce` in #10)*

If your phone is away from home (or you use iOS without a persistent background monitor), this lightweight Python service polls `GET /api/v1/status` every 60 seconds and sends instant push notifications through **[ntfy](https://ntfy.sh/)** (free iOS & Android app, no account required, or self-hosted):

- **Nest Guard offline / back online** (after 3 consecutive checks)
- **Server unreachable / back** (after 3 consecutive checks)
- **AC power lost / restored** (after 2 checks, includes Guard battery %)
- **Alarm sounding / stopped** (sent immediately, urgent priority)
- **Guard tamper / cleared** (sent immediately)
- **Nest Detect offline / back online** (after 20 checks / ~20 min; skips unknown `last_seen_utc: null` entries right after server restarts or backups)

### Quick Setup (Linux / Raspberry Pi)

1. Install the free **ntfy** app on iOS or Android and subscribe to a **long, random private topic name** (letters, numbers, `-`, `_`). Treat the topic name like a password.
2. Create a root-only environment file `/etc/guard-watchdog.env`:
   ```bash
   sudo tee /etc/guard-watchdog.env >/dev/null <<'EOF'
   NSR_URL=http://127.0.0.1:8420
   NSR_TOKEN=your-api-token
   NTFY_TOPIC=your-long-random-topic-name
   # Optional:
   # NTFY_SERVER=https://ntfy.sh
   # NTFY_TOKEN=
   # INTERVAL=60
   # OFFLINE_CHECKS=3
   # DETECT_CHECKS=20
   EOF
   sudo chmod 600 /etc/guard-watchdog.env
   ```
   > **Note:** Put only the **bare topic name** in `NTFY_TOPIC`, not the full `https://ntfy.sh/...` URL.
3. Test sending a push notification:
   ```bash
   sudo bash -c 'set -a; . /etc/guard-watchdog.env; python3 /path/to/tools/guard_watchdog.py --test'
   ```
4. Run as a `systemd` service (`/etc/systemd/system/guard-watchdog.service`):
   ```ini
   [Unit]
   Description=Nest Guard watchdog (push alerts via ntfy)
   After=network-online.target docker.service
   Wants=network-online.target

   [Service]
   EnvironmentFile=/etc/guard-watchdog.env
   ExecStart=/usr/bin/python3 /path/to/tools/guard_watchdog.py
   User=YOUR_USER
   Restart=always
   RestartSec=10

   [Install]
   WantedBy=multi-user.target
   ```
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now guard-watchdog
   journalctl -u guard-watchdog -n 10
   ```

---

## 2. Nest × Yale Lock Keypad Disarm (via Starling Home Hub)

**Script:** [`tools/starling_keypad_disarm.py`](../tools/starling_keypad_disarm.py) *(contributed by `@davezforce` in #9)*

Restores the original Nest Secure + Nest × Yale Lock behavior locally: entering a passcode on your **Nest × Yale Lock's keypad** automatically disarms Nest Guard within ~1–3 seconds, while unlocks from an app, Apple HomeKit, the thumb turn, or a physical key do **not** disarm.

### Requirements
- A **[Starling Home Hub](https://www.starlinghome.io/)** with Developer Connect API enabled (API **v2.7+** for `lastLockUnlockMethod`).
- A dedicated Nest Guard user/PIN (e.g. `"Yale Keypad"`) created in the Nest Guard app so keypad disarms appear clearly in Activity history.

### Quick Setup (Linux / Raspberry Pi)

1. In the Starling app, enable the **Developer Connect API** and create a key with read access to your lock.
2. Create a root-only environment file `/etc/keypad-disarm.env`:
   ```bash
   sudo tee /etc/keypad-disarm.env >/dev/null <<'EOF'
   STARLING_URL=http://<starling-hub-ip>:3080
   STARLING_KEY=<your-starling-api-key>
   NSR_URL=http://127.0.0.1:8420
   NSR_TOKEN=<your-server-api-token>
   NSR_PIN=<dedicated-guard-user-pin>
   # Optional: comma-separated Starling lock IDs (default: watch all locks)
   # LOCK_IDS=
   EOF
   sudo chmod 600 /etc/keypad-disarm.env
   ```
3. Verify lock discovery and dry-run:
   ```bash
   sudo bash -c 'set -a; . /etc/keypad-disarm.env; python3 /path/to/tools/starling_keypad_disarm.py --list'
   sudo bash -c 'set -a; . /etc/keypad-disarm.env; python3 /path/to/tools/starling_keypad_disarm.py --dry-run'
   ```
4. Run as a `systemd` service (`/etc/systemd/system/keypad-disarm.service`):
   ```ini
   [Unit]
   Description=Keypad-only Nest Guard disarm (Starling Home Hub)
   After=network-online.target docker.service
   Wants=network-online.target

   [Service]
   EnvironmentFile=/etc/keypad-disarm.env
   ExecStart=/usr/bin/python3 /path/to/tools/starling_keypad_disarm.py
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now keypad-disarm
   ```

> **Tip:** Because polling runs once per second, pause a beat after the lock turns if the door's Nest Detect has a `0s` entry delay. A 10-second cooldown prevents duplicate disarms.

---

## 3. USB NFC Reader Nest Tag Enrollment

**Script:** [`tools/nest_tag_enroll.py`](../tools/nest_tag_enroll.py) *(inspired by `@davezforce` in #7)*

See **[docs/IOS_AND_HOMEKIT.md](IOS_AND_HOMEKIT.md#enrolling-nest-tags-without-android-or-a-paid-apple-account)** for full setup steps (including 1-click enrollment inside the Web Setup Portal).
