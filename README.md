# Nest Secure Resurrection

Self-hosted local server + native Android app that brings retired **Nest Guard**, **Nest Detect**, and **Nest Tag** hardware back to life — **completely locally, with zero cloud dependency and zero firmware modification**.

> [!CAUTION]
> **NO WARRANTY · NO SUPPORT · USE AT YOUR OWN RISK**
>
> This is an **unofficial, experimental hobby project** provided strictly **"AS IS"** with **NO support whatsoever** and **NO responsibility or liability** for your hardware, network, property, or personal safety. It is **not** a certified alarm or life-safety system, and is **not** affiliated with or endorsed by Google LLC or Nest Labs. **Read [DISCLAIMER.md](DISCLAIMER.md) in full before proceeding.**

---

## How It Works (Not a Hack — 100% Stock Firmware)

**This project does NOT jailbreak, root, flash, or alter the firmware of Nest Guard or Nest Detect.** Your devices stay on their original, untouched stock firmware.

Here is why that is possible:
1. Nest Guard and Nest Detect were built on **OpenWeave**, Nest's open-source IoT protocol stack (the direct predecessor to Matter), published by Google under Apache-2.0 at [`openweave/openweave-core`](https://github.com/openweave/openweave-core).
2. During normal setup, Nest Guard accepts a signed **Service Config** (telling it which Directory, Pairing, and Tunnel endpoints to talk to) over an authenticated **PASE** session using the 6-character Entry Key printed on the bottom of *your own* device.
3. This project simply runs a **private, self-hosted OpenWeave server stack** on your own home Linux server:
   - **Owner Directory** (`TCP/UDP 11095`) — tells Nest Guard where your local Pairing and Tunnel/Gateway services live.
   - **Owner Pairing** (`TCP/UDP 11095`) — authenticates your Nest Guard's factory device certificate and commits your local account binding to SQLite.
   - **Owner Gateway / WDM Engine** (`TCP/UDP 11095` + IPv6 Weave Tunnel) — maintains a persistent encrypted tunnel with Nest Guard and your Thread-connected Nest Detects, handles real-time **WDM** (Weave Data Management) state subscriptions, arm/disarm commands, passcode/NFC Tag sync, and sensor settings.
   - **Local REST + SSE API** (`HTTP :8420`, Bearer-token authenticated) — bridges your local OpenWeave state to the Android app (and optionally Google Home).
   - **Native Android App** (Kotlin + Jetpack Compose) — connects to your home server over LAN or your own remote tunnel for live control, instant push-style alarm alerts via SSE, sensor management, user passcodes & schedules, Nest Tag NFC scanning, and event history.

```
[Nest Detect (Thread)] ──▶ [Nest Guard (Stock Firmware, Wi-Fi)]
                                    │
                  Standard OpenWeave PASE / CASE / WDM Tunnel
                                    ▼
             [Your Home Linux Server (same LAN as Nest Guard)]
             ├── Docker: Directory + Pairing + Gateway (OpenWeave)
             └── systemd: Local REST + SSE API (port 8420)
                                    │
                  Your Choice of Secure Remote Access
             (Tailscale VPN / Cloudflare Tunnel / Reverse Proxy / VPS)
                                    ▼
                     [Android App on Your Phone]
```

---

## Screenshots

| Home & Guarding (Light) | Away & Guarding (Dark) | Nest Guard Device |
| :---: | :---: | :---: |
| ![Home Light](docs/screenshots/home-light.png) | ![Home Dark](docs/screenshots/home-dark.png) | ![Guard Device](docs/screenshots/guard-device-dark.png) |

| Nest Detect Sensor | Disarm Passcode Sheet | Settings & Device Management |
| :---: | :---: | :---: |
| ![Detect Sensor](docs/screenshots/detect-device-light.png) | ![Disarm Keypad](docs/screenshots/pinpad-dark.png) | ![Settings](docs/screenshots/settings-light.png) |

---

## Features

- **100% Stock Firmware** — works with unmodified Nest Guard, Nest Detect, and Nest Tag hardware.
- **Full Alarm Control** — Off / Home & Guarding / Away & Guarding, entry/exit countdowns, silent/siren alerts, tamper alerts, AC power loss & backup battery status, and **on-device Glass Break detection** (runs locally on Nest Guard's microphone).
- **Nest Detect Support** — Door, Window, and Wall placement, live open/close & motion status, Pathlight brightness, Open Chime, Quiet Open, sensor test mode, and per-mode arming rules.
- **CR123A Battery Degradation Detection** — decodes Nest Detect's internal `BatteryAlgoLogTrait` (`0x235a0240`) voltage and internal resistance (ESR) telemetry to catch aging high-resistance cells (which can cause phantom motion triggers) *before* Nest's own low-battery threshold fires, and clears stale readings automatically upon battery swap.
- **Multi-User Passcodes & Schedules** — create/edit keypad PINs and active time schedules synced directly to Nest Guard.
- **Nest Tag (NFC) Enrollment** — tap physical Nest Tags directly to your Android phone's NFC reader to enroll and assign them to users.
- **Live Activity Timeline** — SQLite-backed event history with category & device filters.

---

## Known Limitation: Built-In Google Assistant Did NOT Work

Many people remember that Nest Guard also had a built-in **Google Assistant** speaker/microphone. **That feature does NOT work in this project and cannot be redirected locally without modifying Guard's firmware.**

Here is why we could revive the security system cleanly, but hit a hard wall on Guard's onboard Google Assistant (`nlassistant` / `libassistant.so`):

1. **Why Weave (Security) worked:** During standard setup, Nest Guard's OpenWeave stack intentionally accepts a custom `service-config.weave` specifying your own Directory/Gateway IPs and your own local CA certificate.
2. **Why onboard Google Assistant failed:**
   - Guard's `nlassistant` daemon opens **no local listening ports** and exposes **no Weave settings** for custom server URLs, OAuth tokens, or custom CA certificates (its entire `voiceassistant` Weave trait only has enable/available/setup booleans).
   - Both pairing and voice traffic go outbound over **TLS directly to hardcoded Google servers** (`mtalk.google.com:5228`).
   - Even when we enabled `GoogleAssistantSettingsTrait` (`0x235a0802`) and got `nlassistant` to wake up, register with Google's HDS backend, and broadcast `GADevice._gasetup._udp.local.` on LAN mDNS, pairing fails at Google's cloud handshake: Google's setup flow queries the shut-down Nest Secure cloud to match the device's `obfuscated_device_id`, and current Google Home / Assistant apps no longer pair legacy `_gasetup._udp` Libassistant devices.
   - Because this project intentionally does **not** root or flash custom firmware onto Nest Guard, the onboard mic/speaker cannot be repurposed into a custom local voice assistant either.
3. **What DOES still work with Guard's mic & speaker:**
   - All built-in spoken voice prompts, door open chimes, entry/exit countdown beeps, and the full alarm siren work 100% locally.
   - **On-device Glass Break detection** uses Nest Guard's microphone locally and feeds directly into Guard's `IntrusionDetector` with zero cloud required.
   - *(Note: An experimental, optional Google Home Cloud-to-Cloud bridge `server/owner-service/wyse_ghome.py` is included in the repo for enthusiasts who want to link their local server to their own Google Home Developer Console project, though Google Home's app itself imposes strict UI/voice guardrails on `SECURITYSYSTEM` devices.)*

---

## Prerequisites

### 1. Hardware You Need
- **Nest Guard** (and optionally **Nest Detect** sensors and **Nest Tags**) that you own, along with each device's printed **6-character Entry Key**.
- **An always-on Linux home server on the SAME local network (LAN) as Nest Guard.**
  - Examples: Raspberry Pi 3/4/5, used Dell Wyse thin client (~\$20–\$40), Intel NUC / mini-PC, old laptop, or a Linux VM on Proxmox/TrueNAS/Unraid.
  - Minimum specs: Linux (Debian/Ubuntu/Fedora), **Docker**, **Python 3.10+**, `openssl`, ~1 GB RAM, ~2 GB disk.
  - **3 static IPv4 addresses on your LAN** assigned to the home server's network interface (1 primary + 2 secondary IPs on the same NIC, because Nest Guard connects to Directory, Gateway, and Pairing all on standard Weave port `11095`).
- **An Android phone** (Android 8.0 / API 26+) for the companion app.

### 2. Why a Home Server Is Required (and Where a Cloud VPS Fits)
- **Can I run the whole thing on a Cloud VPS instead of at home?**
  - **Not directly.** Nest Guard must reach your OpenWeave Directory, Pairing, and Gateway endpoints directly over your local Wi-Fi/Ethernet LAN during enrollment and operation.
  - **However, a cheap Cloud VPS (\$3–\$5/month) is a great optional companion** if your home ISP uses **CGNAT** (no public IPv4) or blocks inbound ports: you run the OpenWeave stack on your home Linux box and connect it to the VPS via **WireGuard** or **FRP** so your phone can reach your home server from anywhere in the world!

### 3. Making Your Home Server Reachable from Your Phone (Away from Home)
On your home Wi-Fi, the Android app can connect directly to `http://<HOME_SERVER_IP>:8420`. To use the app **away from home** (on cellular or other Wi-Fi), pick **one** of these 4 methods (full step-by-step configs in **[docs/REMOTE_ACCESS.md](docs/REMOTE_ACCESS.md)**):

| Option | Cost | Works behind CGNAT? | Open Router Ports? | Difficulty |
| --- | --- | --- | --- | --- |
| **1. Tailscale (Recommended)** | Free | Yes | None | Easiest (~5 min) |
| **2. Cloudflare Tunnel** | Free (+ domain) | Yes | None | Easy (~10 min) |
| **3. DDNS + Reverse Proxy (Caddy/Traefik) + Let's Encrypt** | Free | No (needs public IP) | Port 443 | Medium |
| **4. Cloud VPS + WireGuard / FRP Reverse Tunnel** | ~\$3–\$5/mo | Yes | None at home | Medium-Advanced |

> [!WARNING]
> **Never port-forward raw HTTP port `8420` directly to the internet.** Always wrap remote access in a VPN (Tailscale/WireGuard) or HTTPS (TLS) reverse proxy.

---

## Quick Start

> **Where pairing happens:** First-time **Nest Guard** setup (BLE Wi-Fi + Fabric creation + server enrollment) is done once from the command line using the scripts below. After Nest Guard is online, pairing **Nest Detect** sensors and tapping **Nest Tags (NFC)** can be done directly inside the Android app.

### Step 0 — First-Time BLE Wi-Fi & Fabric Setup *(Factory-Reset Nest Guard)*
If your Nest Guard is freshly factory-reset (not on your Wi-Fi yet), run the cross-platform BLE tool on any Linux machine or Mac near Guard:
```bash
git clone https://github.com/osahum/nest-secure-resurrection.git
cd nest-secure-resurrection
pip install bleak
python3 server/enrollment/guard_ble_provision.py
```
It discovers Nest Guard over BLE (`0xFEAF`), authenticates via PASE with your 6-character Entry Key, creates a local Weave Fabric if needed, joins your home Wi-Fi, and prints your exact `NSR_GUARD_NODE_ID` and `NSR_FABRIC_ID`. *(Full details in **[docs/SETUP.md](docs/SETUP.md#step-0--first-time-setup-for-a-factory-reset-nest-guard-ble-wi-fi--fabric)**.)*

### Step 1 — Download the Server & Android App
- **Easiest:** Grab the pre-built Android APK (`NestSecureResurrection-v1.0.0.apk`) from the **[Releases](../../releases)** page, and clone this repo on your Linux home server:
  ```bash
  git clone https://github.com/osahum/nest-secure-resurrection.git
  cd nest-secure-resurrection
  ```
- *(Or build the Android APK yourself from `android/` using Android Studio or `./gradlew assembleDebug`.)*

### Step 2 — Add 2 Secondary LAN IPs on Your Home Server
Your home server needs 3 static LAN IPs on the same subnet as your Nest Guard (for example `192.168.1.50`, `192.168.1.51`, `192.168.1.52`). See **[docs/SETUP.md](docs/SETUP.md#step-1-assign-3-static-lan-ips-to-your-home-server)** for persistent NetworkManager / Netplan / systemd-networkd examples.

### Step 3 — Run the Server Installer
```bash
sudo ./server/setup.sh
```
The interactive script will:
1. Prompt you for your 3 server LAN IPs, Nest Guard's LAN IP, Node ID, and Fabric ID (saved to `/etc/nest-secure-resurrection.env`, `chmod 600`).
2. Build the reproducible Docker image from upstream `openweave/openweave-core` + `server/patches/`.
3. Generate your own unique local **secp224r1 OpenWeave PKI** and `service-config.weave`.
4. Start the 3 OpenWeave containers (`wyse-owner-directory`, `wyse-owner-pairing`, `wyse-owner-gateway`).
5. Install and start the `nest-guard-api` systemd service on port `8420` and generate your private random API Bearer Token.

### Step 4 — Enroll Your Nest Guard & Nest Detects
Follow **[docs/SETUP.md](docs/SETUP.md#step-4-enroll-your-nest-guard)** to run `guard_enroll.py` (entering your Guard's 6-character Entry Key at a hidden prompt) and `detect_enroll.py` for any Nest Detect sensors.

### Step 5 — Connect the Android App
1. Install `NestSecureResurrection-v1.0.0.apk` on your Android phone.
2. Print your API Bearer Token on your home server:
   ```bash
   sudo cat /var/lib/nest-guard-controller/owner-service-v2/accounts/api-token
   ```
3. Open the app → **Settings → Home Hub connection**, enter your server URL (e.g. `http://192.168.1.50:8420` on LAN/Tailscale, or `https://alarm.yourdomain.com` via reverse proxy/tunnel) and paste your API token.

---

## Documentation

- **[DISCLAIMER.md](DISCLAIMER.md)** — Safety, liability, and no-support notice (read first).
- **[docs/SETUP.md](docs/SETUP.md)** — Complete step-by-step installation, enrollment, Detect pairing, NFC Tag setup, and building from source.
- **[docs/REMOTE_ACCESS.md](docs/REMOTE_ACCESS.md)** — Detailed setup guides for Tailscale, Cloudflare Tunnel, Caddy/Traefik DDNS + HTTPS, and Cloud VPS + WireGuard relay.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Technical deep-dive into OpenWeave protocols, WDM traits, battery ESR telemetry, and container architecture.

---

## Repository Structure

```text
nest-secure-resurrection/
├── server/
│   ├── Dockerfile                 # Builds upstream OpenWeave + owner-service-v2
│   ├── setup.sh                   # Interactive Linux home server installer
│   ├── env.example                # Configuration template (no secrets)
│   ├── patches/                   # Clean patches against openweave-core @ e3c8ca3d
│   ├── owner-service/             # C++ OpenWeave owner service, Python REST/SSE API, PKI & deploy scripts
│   ├── enrollment/                # Guard & Detect enrollment and status CLI tools
│   ├── systemd/                   # systemd unit file template
│   └── tests/                     # Python unit tests (pytest)
├── android/                       # Native Kotlin + Jetpack Compose Android app
├── docs/                          # Setup, remote access, and architecture guides
├── DISCLAIMER.md
└── LICENSE                        # Apache License 2.0
```

---

## License & Attribution

- Licensed under the **[Apache License 2.0](LICENSE)**.
- Built on top of **[OpenWeave Core](https://github.com/openweave/openweave-core)** (Apache-2.0, Nest Labs / Google).
- *"Nest", "Nest Secure", "Nest Guard", "Nest Detect", "Nest Tag", and "Google Home" are trademarks of Google LLC. This independent open-source project is not affiliated with, sponsored by, or endorsed by Google LLC.*
