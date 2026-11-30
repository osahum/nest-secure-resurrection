# Nest Secure Resurrection

Self-hosted local server + native Android & iOS apps + local Apple HomeKit bridge that brings retired **Nest Guard**, **Nest Detect**, and **Nest Tag** hardware back to life — **completely locally, with zero cloud dependency and zero firmware modification**.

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
   - **Local REST + SSE API** (`HTTP :8420`, Bearer-token authenticated) — bridges your local OpenWeave state to the Android & iOS apps, local **Apple HomeKit (Apple Home)** bridge, and optional Google Home bridge.
   - **Native Android & iOS Apps** (Kotlin + Jetpack Compose / Swift + SwiftUI) — connect to your home server over LAN or your own remote tunnel for live control, instant alarm alerts via SSE, sensor management, user passcodes & schedules, Nest Tag NFC scanning, Apple HomeKit QR pairing, and event history.

```
[Nest Detect (Thread)] ──▶ [Nest Guard (Stock Firmware, Wi-Fi)]
                                    │
                  Standard OpenWeave PASE / CASE / WDM Tunnel
                                    ▼
             [Your Home Linux Server (same LAN as Nest Guard)]
             ├── Docker: Directory + Pairing + Gateway (OpenWeave)
             └── systemd: Local REST/SSE API + Web Setup Portal (:8420)
                          + Optional Local Apple HomeKit Bridge (:51826)
                                    │
                  Your Choice of Secure Remote Access
             (Tailscale VPN / Cloudflare Tunnel / Reverse Proxy / VPS)
                                    ▼
             [Android App · iOS App · Apple Home (HomeKit)]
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
- **Native iOS App & Apple HomeKit Bridge** — SwiftUI companion app for iPhone/iPad (installable free via SideStore/Sideloadly/AltStore or Xcode) plus an opt-in **100% local Apple HomeKit (HAP)** bridge exposing Nest Guard and every Nest Detect natively in Apple Home & Siri. See **[docs/IOS_AND_HOMEKIT.md](docs/IOS_AND_HOMEKIT.md)**.
- **1-Scan QR Setup & Built-In Web Setup Portal (`/setup`)** — `setup.sh` prints a scannable pairing QR right in the terminal and launches a zero-dependency local Web Setup Portal (`http://<HOME_SERVER_IP>:8420/setup`) where you can check Guard health, scan the QR from Android or iOS (no more copying 64-char hex keys!), pair Nest Detects, and view Apple HomeKit pairing codes.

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
   - *(Note: An experimental, optional Google Home Cloud-to-Cloud bridge `server/owner-service/wyse_ghome.py` is included in the repo and **disabled by default** — set `NSR_GHOME_ENABLED=1` in `/etc/nest-secure-resurrection.env` only if you want to link your server to your own Google Home Developer Console project, though Google Home's app itself imposes strict UI/voice guardrails on `SECURITYSYSTEM` devices.)*

---

## Prerequisites

### 1. Hardware You Need
- **Nest Guard** (and optionally **Nest Detect** sensors and **Nest Tags**) that you own, along with each device's printed **6-character Entry Key**.
- **A Linux server running Docker + Python 3.10+ (~1 GB RAM, ~2 GB disk) — pick EITHER:**
  - **Mode A — Local Home Linux Server (Recommended for local privacy & \$0/mo):**
    - Raspberry Pi 3/4/5, used Dell Wyse thin client (~\$20–\$40), mini-PC, old laptop, or a Linux VM on Proxmox/TrueNAS/Unraid on your home LAN.
    - Uses **3 static LAN IPv4 addresses** on the same NIC (all on standard Weave port `11095`), keeping Weave completely off the public internet.
  - **Mode B — Direct Cloud VPS (Zero home server hardware required!):**
    - Any \$3–\$5/month Linux VPS with **1 public IPv4 address** (runs Directory/Gateway/Pairing on ports `11095`, `11096`, `11097` + Caddy HTTPS on port `443`).
    - Works just like Google's original Nest cloud: once you send `service-config.weave` over BLE from a laptop at home once (`guard_ble_provision.py --register-service`), Nest Guard connects **outbound** to your VPS on its own — no Raspberry Pi or home router port-forwarding required!
- **An Android phone** (Android 8.0 / API 26+) or **iPhone / iPad** (iOS 17+ for the native SwiftUI app, or any iOS device for Apple HomeKit).

### 2. Home Server vs. Direct Cloud VPS — Which Should You Pick?

| | Mode A: Home Linux Server (LAN) | Mode B: Direct Cloud VPS |
| --- | --- | --- |
| **Home server hardware** | Pi / Wyse / mini-PC / NAS | **None** |
| **Monthly cost** | **\$0** | ~\$3–\$5/month |
| **Phone access away from home** | Add Tailscale, Cloudflare Tunnel, or DDNS + Reverse Proxy | **Built-in** (public IP + Caddy HTTPS) |
| **Works if home internet drops?** | **Yes** (LAN app + Guard stay live) | App offline until ISP returns *(Guard + Detects still alarm locally)* |
| **Network exposure** | Weave stays **LAN-only** | Weave ports `11095–11097` open publicly *(protected by mutual CASE certs + Guard node-ID allowlist)* |

### 3. Remote Phone Access (If Using Mode A: Home Server)
On your home Wi-Fi, the Android and iOS apps connect directly to `http://<HOME_SERVER_IP>:8420`. To reach a **Home Server** while away from home, pick **one** of these methods (full step-by-step configs in **[docs/REMOTE_ACCESS.md](docs/REMOTE_ACCESS.md)**):

| Option | Cost | Works behind CGNAT? | Open Router Ports? | Difficulty |
| --- | --- | --- | --- | --- |
| **1. Tailscale VPN (Recommended)** | Free | Yes | None | Easiest (~5 min) |
| **2. Cloudflare Tunnel** | Free (+ domain) | Yes | None | Easy (~10 min) |
| **3. DDNS + Reverse Proxy (Caddy/Traefik) + Let's Encrypt** | Free | No (needs public IP) | Port 443 | Medium |
| **4. VPS WireGuard Reverse Tunnel** *(if keeping Weave local)* | ~\$3–\$5/mo | Yes | None at home | Medium-Advanced |

> [!WARNING]
> **Never expose raw HTTP port `8420` directly to the public internet.** Always wrap remote access in a VPN (Tailscale/WireGuard) or HTTPS (TLS) reverse proxy.

---

## Quick Start

> **Where pairing happens:** First-time **Nest Guard** setup (BLE Wi-Fi + Fabric creation + server enrollment) is done once from the command line using the scripts below. After Nest Guard is online, pairing **Nest Detect** sensors can be done directly inside the **Android or iOS app** (or the built-in `/setup` Web Setup Portal), and tapping **Nest Tags (NFC)** can be done directly in the Android app.

### Step 0 — First-Time BLE Wi-Fi & Fabric Setup *(Factory-Reset Nest Guard)*
If your Nest Guard is freshly factory-reset (not on your Wi-Fi yet), run the cross-platform BLE tool on any Linux machine or Mac near Guard:
```bash
git clone https://github.com/osahum/nest-secure-resurrection.git
cd nest-secure-resurrection
python3 -m venv .venv
.venv/bin/pip install bleak
.venv/bin/python server/enrollment/guard_ble_provision.py
```
It discovers Nest Guard over BLE (`0xFEAF`), authenticates via PASE with your 6-character Entry Key, creates a local Weave Fabric if needed, joins your home Wi-Fi, and prints your exact `NSR_GUARD_NODE_ID` and `NSR_FABRIC_ID`. *(Full details in **[docs/SETUP.md](docs/SETUP.md#step-0--first-time-setup-for-a-factory-reset-nest-guard-ble-wi-fi--fabric)**.)*

### Step 1 — Download the Server & Mobile Apps (Android / iOS)
- **Easiest:** Grab the pre-built mobile apps from the **[Releases](../../releases)** page:
  - **Android:** `NestSecureResurrection-v1.0.2.apk`
  - **iOS:** `NestSecureResurrection-v1.0.2.ipa` *(install free via SideStore, Sideloadly, or AltStore — see **[docs/IOS_AND_HOMEKIT.md](docs/IOS_AND_HOMEKIT.md)**)*
- Clone this repo on your Linux home server:
  ```bash
  git clone https://github.com/osahum/nest-secure-resurrection.git
  cd nest-secure-resurrection
  ```
- *(Or build the Android APK yourself from `android/` using `./gradlew assembleDebug`, or the iOS app from `ios/` using Xcode.)*

> [!NOTE]
> **iPhone sideloading heads-up:** Unlike Android APKs, Apple requires sideloaded `.ipa` apps to be signed with an Apple ID (free works), trusted in **Settings → General → VPN & Device Management**, have **Developer Mode** enabled (**Settings → Privacy & Security → Developer Mode**, requires a quick reboot), and re-signed every 7 days on free Apple IDs (automated by SideStore / Sideloadly Wi-Fi refresh). If you'd rather avoid sideloading altogether, enable the built-in **Apple HomeKit Bridge** in **[docs/IOS_AND_HOMEKIT.md](docs/IOS_AND_HOMEKIT.md#part-2-apple-homekit-apple-home-integration)**!

### Step 2 — Networking Prep
- **Mode A (Home LAN Server):** Add 2 secondary static LAN IPs on your server (e.g. `192.168.1.50`, `.51`, `.52`). See **[docs/SETUP.md](docs/SETUP.md#step-1--assign-3-static-lan-ips-mode-a-home-server-only)**.
- **Mode B (Direct Cloud VPS):** Skip secondary IPs — just open TCP/UDP `11095–11097` and TCP `443` in your VPS firewall.

### Step 3 — Run the Server Installer
```bash
sudo ./server/setup.sh
```
The interactive script lets you choose **Mode 1 (Home LAN Server)** or **Mode 2 (Direct Cloud VPS)**, builds the OpenWeave Docker image, generates your local PKI & `service-config.weave`, starts the 3 OpenWeave containers, and starts `nest-guard-api` on port `8420`.

### Step 4 — Enroll Your Nest Guard & Nest Detects
- **Mode A (Home LAN Server):** Run `guard_enroll.py` on the home server (see **[docs/SETUP.md](docs/SETUP.md#step-4--enroll-your-nest-guard)**).
- **Mode B (Direct Cloud VPS):** Issue a one-time pairing token on the VPS, copy `service-config.weave` + the token to a laptop near Nest Guard, and run `guard_ble_provision.py --register-service ...` over BLE once. Nest Guard will then connect outbound directly to your VPS!
- **Nest Detects & Nest Tags:** Pair Nest Detects directly inside the Android/iOS app or the `/setup` Web Setup Portal once Nest Guard is online (or via `detect_enroll.py`), and enroll Nest Tags via NFC on Android.

### Step 5 — Connect the Android or iOS App (1-Scan QR!)
1. Install the Android `.apk` (or iOS `.ipa` via SideStore / Sideloadly — see **[docs/IOS_AND_HOMEKIT.md](docs/IOS_AND_HOMEKIT.md)**).
2. At the end of `sudo ./server/setup.sh`, a **scannable Pairing QR code** is printed directly in your terminal (you can reprint it anytime with `sudo python3 /opt/nest-guard-owner-service/nsr_pair_qr.py`, or open the built-in **Web Setup Portal** at `http://<HOME_SERVER_IP>:8420/setup` in any browser!).
3. Open the Nest Guard app on Android or iOS → tap **Scan Server QR Code** → point your camera at the QR code. Your Server URL, API Bearer Token, and Home Name are filled and saved automatically (encrypted in Keystore / Keychain).

---

## Documentation

- **[DISCLAIMER.md](DISCLAIMER.md)** — Safety, liability, and no-support notice (read first).
- **[docs/SETUP.md](docs/SETUP.md)** — Complete step-by-step installation, enrollment, Detect pairing, NFC Tag setup, and building from source.
- **[docs/IOS_AND_HOMEKIT.md](docs/IOS_AND_HOMEKIT.md)** — Easiest ways to install the native iOS app (SideStore, Sideloadly, AltStore, Xcode) and set up the local Apple HomeKit (Apple Home & Siri) bridge.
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
├── ios/                           # Native SwiftUI iOS app + NestGuardCore Swift package
├── docs/                          # Setup, iOS/HomeKit, remote access, and architecture guides
├── DISCLAIMER.md
└── LICENSE                        # Apache License 2.0
```

---

## License & Attribution

- Licensed under the **[Apache License 2.0](LICENSE)**.
- Built on top of **[OpenWeave Core](https://github.com/openweave/openweave-core)** (Apache-2.0, Nest Labs / Google).
- *"Nest", "Nest Secure", "Nest Guard", "Nest Detect", "Nest Tag", and "Google Home" are trademarks of Google LLC. This independent open-source project is not affiliated with, sponsored by, or endorsed by Google LLC.*
