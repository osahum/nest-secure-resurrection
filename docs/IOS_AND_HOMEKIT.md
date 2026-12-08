# iOS Companion App & Apple HomeKit Guide

Nest Secure Resurrection supports iPhone and iPad in **two complementary ways** — and you can use either one or both together:

1. **Native Apple HomeKit ("Apple Home") Bridge** *(Zero sideloading, zero 7-day resigning!)* — exposes Nest Guard and every Nest Detect natively inside Apple's built-in **Home** app, **Siri**, **Control Center**, **Lock Screen widgets**, **Apple Watch**, and **Apple Home automations** over local LAN (`HAP`). Works in both **Easy Setup (Docker Compose)** and **Classic (`server/setup.sh`)** installs!
2. **Native iOS SwiftUI Companion App (`ios/`)** — full feature parity with the Android app: Nest Guard dial & countdowns, PIN pad, Panic control, **built-in CoreBluetooth Wi-Fi Setup** for factory-reset Nest Guards (zero terminal needed!), Nest Detect pairing & per-sensor settings (Pathlight, Chime, Quiet Open, placement, test mode), Keypad Passcodes & Access Schedules, Nest Tag management, live Activity timeline, Alarm Options, and built-in Apple HomeKit QR code viewer.

| iOS Home & Guarding | 1-Scan QR & Bluetooth Wi-Fi Setup | Apple HomeKit Bridge |
| :---: | :---: | :---: |
| ![iOS Home Light](screenshots/ios-home-light.png) | ![iOS Setup QR & BLE](screenshots/ios-setup-qr.png) | ![iOS Apple HomeKit](screenshots/ios-homekit.png) |

---

## Part 1: Easiest Ways to Install the iOS App on iPhone

Unlike Android `.apk` files, Apple does not allow installing unsigned `.ipa` files directly on iPhone — they must be signed with an Apple ID (a **free Apple ID** works; you do **not** need a paid \$99/year Apple Developer account).

> [!NOTE]
> **Heads-up on Apple's sideloading hoops (one-time per iPhone):**
> Because this app is not on the Apple App Store, iOS makes you jump through a few standard Apple security steps on first install:
> 1. **Apple ID required for signing:** Sideloadly, SideStore, AltStore, and Xcode all ask for an Apple ID so Apple can issue a personal 7-day signing certificate for your iPhone *(tip: you can use a free throwaway Apple ID if you prefer)*.
> 2. **"Untrusted Developer" prompt on first launch:** Go to iPhone **Settings → General → VPN & Device Management** → tap your Apple ID under *Developer App* → **Trust**.
> 3. **"Developer Mode Required" (iOS 16+):** Go to iPhone **Settings → Privacy & Security → Developer Mode** → toggle **On** → restart your iPhone and confirm **Turn On** after reboot. *(The Developer Mode toggle only appears in Settings after the first sideloaded app is installed.)*
> 4. **7-day free certificate expiry:** Apple expires free sideloaded apps after 7 days (and limits free accounts to 3 active sideloaded apps). **SideStore** or **Sideloadly / AltStore Wi-Fi refresh** renews it automatically in the background; a paid \$99/yr Apple Developer account extends it to 1 year.
>
> *Prefer zero sideloading hassles altogether?* Skip straight to **[Part 2: Apple HomeKit Bridge](#part-2-apple-homekit-apple-home-integration)** below to control Nest Guard & Detects right inside Apple's built-in **Home** app!

### Comparison of Install Methods

| Method | Computer Needed? | Cost | Auto-Refresh? | Best For |
| --- | --- | --- | --- | --- |
| **1. SideStore + `.ipa` (Recommended)** | Once for initial setup (Mac/Windows/Linux) | **Free** | **Yes** (over Wi-Fi on iPhone!) | Most iPhone users — no Mac or Xcode required |
| **2. Sideloadly + `.ipa`** | Mac or Windows PC (USB or Wi-Fi) | **Free** | Wi-Fi auto-refresh while PC is on | Fastest 2-minute drag-and-drop install |
| **3. AltStore + `.ipa`** | Mac or Windows PC (running AltServer) | **Free** | Wi-Fi auto-refresh while PC is on | Users already running AltStore |
| **4. Xcode (Mac)** | Mac with Xcode 15/16+ | **Free** (7d) or \$99/yr (1yr) | Re-run from Xcode | Developers or users enabling CoreNFC Nest Tag scanning |

> [!TIP]
> **Don't want to sideload or refresh every 7 days at all?** Enable the **Apple HomeKit Bridge** in [Part 2](#part-2-apple-homekit-apple-home-integration) below! Once paired, you get permanent native arm/disarm, door/window open alerts, motion sensors, battery warnings, Siri voice control, and remote access via Apple TV / HomePod directly in Apple's built-in **Home** app — with zero sideloading.

---

### Option 1 — SideStore (Easiest Long-Term Free Install — No PC Needed After Setup!)

**SideStore** lets you install the pre-built `NestSecureResurrection-v1.1.5.ipa` using your free Apple ID and automatically refreshes the 7-day signature right on your iPhone over Wi-Fi (no computer required after first-time setup).

1. **Download `NestSecureResurrection-v1.1.5.ipa`:**
   - Grab the latest `.ipa` from the **[GitHub Releases](https://github.com/osahum/nest-secure-resurrection/releases)** page (or from the **Actions → Build iOS App & Core Tests** artifacts tab).
2. **Install SideStore once** following the official quickstart at [sidestore.io](https://sidestore.io/) (takes ~5 minutes on Windows, macOS, or Linux).
3. **Install Nest Guard on iPhone:**
   - Open `NestSecureResurrection-v1.1.5.ipa` in Safari/Files on your iPhone and share it to **SideStore** (or open SideStore → **My Apps** → **`+`** → pick the `.ipa`).
   - Sign in with your free Apple ID when prompted.
4. **Trust the developer certificate on iPhone:**
   - Open iPhone **Settings → General → VPN & Device Management → Developer App** → tap your Apple ID → **Trust**.
   - *(iOS 16+ also requires **Settings → Privacy & Security → Developer Mode → On**, followed by a quick reboot.)*
5. **Optional — Put a Factory-Reset Nest Guard on Wi-Fi (Zero Terminal!):**
   - If your Nest Guard is freshly factory-reset (pulsing blue, not on Wi-Fi yet), tap **Put Guard on Wi-Fi (Bluetooth)** right on the welcome screen (or in **Settings**) to scan for Guard over Bluetooth, enter its 6-character Entry Key and your Wi-Fi password, and join it to your Wi-Fi directly from iPhone!
6. **Connect to your server (1-Scan QR!):**
   - Open **Nest Guard** on iPhone → tap **Scan Server QR Code** on the welcome screen (or in **Settings**) and scan the QR shown in Step 4 of your server's **Guided Web Setup Portal** (`http://<HOME_SERVER_IP>:8420`) or printed by `setup.sh` / `nsr_pair_qr.py`.
   - Your Server URL, API token, and Home Name are filled automatically and encrypted in the iOS Keychain.
   - *(Or enter your server URL and token manually in **Settings** and tap **Save & Connect**.)*

---

### Option 2 — Sideloadly (Fastest 2-Minute Drag-and-Drop on Mac or Windows)

1. Download `NestSecureResurrection-v1.1.5.ipa` from **[GitHub Releases](https://github.com/osahum/nest-secure-resurrection/releases)** (or GitHub Actions artifacts).
2. Install **[Sideloadly](https://sideloadly.io/)** on Windows or macOS.
3. Plug your iPhone in via USB, drag `NestSecureResurrection-v1.1.5.ipa` into Sideloadly, enter your Apple ID, and click **Start**.
4. On iPhone: **Settings → Privacy & Security → Developer Mode → On**, and **Settings → General → VPN & Device Management → Trust**.
5. Optional: check **Enable Wi-Fi Sideloading** in Sideloadly so it auto-refreshes every 7 days over home Wi-Fi.

---

### Option 3 — Build & Run Directly from Xcode (macOS)

If you have a Mac with Xcode 15/16+ (or a paid Apple Developer account for 1-year signing and CoreNFC Nest Tag scanning):

```bash
cd ios
./build_ipa.sh        # installs xcodegen if needed & generates NestSecureResurrection.xcodeproj
open NestSecureResurrection.xcodeproj
```

1. In Xcode, select the **NestSecureResurrection** target → **Signing & Capabilities**.
2. Choose your **Team** (your free Apple ID Personal Team or paid Developer Team) and change the Bundle Identifier if needed (e.g. `com.yourname.nestguard`).
3. *(Paid Apple Developer account only, optional)* Click **`+ Capability`** → add **Near Field Communication Tag Reading** to enable direct iPhone CoreNFC Nest Tag enrollment (`FF4E657374417574680002` is already pre-configured in `Info.plist`).
4. Select your iPhone at the top and press **⌘R (Run)**.

To export an unsigned `.ipa` locally on macOS:
```bash
cd ios
./build_ipa.sh --ipa
# Output: ios/build/NestSecureResurrection.ipa
```

---

### Enrolling Nest Tags Without Android or a Paid Apple Account

Apple restricts iPhone CoreNFC (`NFCISO7816Tag`) entitlements to paid Apple Developer accounts, so free SideStore / AltStore / Sideloadly installs cannot scan physical Nest Tags directly from the iPhone. Once a Nest Tag is registered on your server, it works permanently on your Nest Guard and appears in the iOS app.

Pick whichever option is easiest for you *(huge thanks to `@davezforce` for pioneering and proving the USB PC/SC NFC reader method in #7!)*:

#### Method A — Borrow Any Android Phone for 30 Seconds (Free, No Hardware to Buy)
Install the free `NestSecureResurrection-v1.1.5.apk` on a friend's, family member's, or spare Android phone with NFC → scan the server QR → **Settings → Add a Nest Tag** → tap each Tag to the back of the phone. Once enrolled on your server, you can uninstall the Android app — the Tags stay enrolled permanently on your server and Guard.

#### Method B — 1-Click in the Web Setup Portal (USB NFC Reader on Your Server)
If you don't have access to an Android phone, plug any inexpensive CCID-compatible USB contactless NFC reader (such as an **ACR122U** or **Alcor Link AK9567**) into your Raspberry Pi / Linux server:

1. **Install PC/SC on the host:**
   ```bash
   sudo apt install -y pcscd libccid
   sudo systemctl enable --now pcscd
   ```
   *(Classic host installs without Docker also need `sudo apt install -y python3-pyscard`.)*
2. **If using Docker Compose**, pass the host `pcscd` socket into `app` using the included overlay (`pyscard` is already bundled inside the Docker image):
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.nfc.yml up -d
   # Or combine with HomeKit:
   docker compose -f docker-compose.yml -f docker-compose.homekit.yml -f docker-compose.nfc.yml up -d
   ```
3. Open your **Web Setup Portal** (`http://<server-ip>:8420`) → Dashboard → **Nest Tags (NFC)** → **+ Add Nest Tag**.
4. Pick the person, type a Tag name, hold **one** Nest Tag flat on the contactless reader, and click **Scan & Enroll Nest Tag**.

#### Method C — USB or Built-in NFC Reader on Your Mac, Windows, or Linux Computer
If your server is tucked away in a closet (or your ThinkPad / Dell Latitude / HP EliteBook already has a built-in contactless palmrest reader), run our guided helper directly on your computer:

```bash
# Install pyscard once (macOS / Windows: pip install pyscard; Debian/Ubuntu/Pi: sudo apt install pcscd libccid python3-pyscard)
python3 tools/nest_tag_enroll.py --url http://<your-server-ip>:8420
```

It guides you interactively (picks the contactless slot automatically, lists household people as a numbered menu, and lets you enroll multiple Tags in a row). Power users can also pass `--list-users` and `--register --user-id <id> --label "<name>"`.

> **Read-only & private:** All enrollment methods only read the Tag's ID, serial, and P-256 public key and verify a random 16-byte challenge signature — they never write to your Nest Tag.

---

## Part 2: Apple HomeKit ("Apple Home") Integration

Nest Secure Resurrection includes a **100% local Apple HomeKit (HAP) bridge** (`server/owner-service/wyse_homekit.py`) embedded directly in `wyse_guard_api.py`.

- **Zero cloud / zero Apple Developer fee** — advertises directly on your home LAN via mDNS (`_hap._tcp`).
- **Instant push updates** — state changes (door open/close, motion, arm/disarm, alarm) push immediately to Apple Home over persistent HAP connections.
- **Native Apple ecosystem support:**
  - **Apple Home app** on iPhone, iPad, Mac, and Apple Watch
  - **Siri:** *"Hey Siri, arm Nest Guard away"*, *"Hey Siri, is the Front Door closed?"*
  - **Remote access & Critical Alarm notifications away from home:** Automatic if you have an **Apple TV** or **HomePod / HomePod mini** acting as an Apple Home Hub on your home Wi-Fi! *(Without an Apple Home Hub, Apple HomeKit works on your local Wi-Fi only — use our native iOS Nest Guard app over Tailscale / Cloudflare Tunnel / HTTPS reverse proxy for remote access without an Apple TV or HomePod.)*
  - **HomeKit Automations:** Turn on porch lights when Front Door opens, turn off lights when Guard arms Away, etc.

### What Gets Exposed in Apple Home

| Device | HomeKit Services | Notes |
| --- | --- | --- |
| **Nest Guard** | `SecuritySystem` + `MotionSensor` + `BatteryService` | Stay (`Home & Guarding`), Away (`Away & Guarding`), Night (`Home & Guarding`), Disarmed, Alarm Triggered, Tamper, Fault, AC/Battery |
| **Nest Detect (Door / Window)** | `ContactSensor` + `MotionSensor` + `BatteryService` | Live Open/Closed, Motion, Online status, Tamper, CR123A Low/Degraded Battery warning |
| **Nest Detect (Wall)** | `MotionSensor` + `BatteryService` | Live Motion, Online status, Tamper, Battery warning |

---

### Option A — Easy Setup (Docker Compose on Linux, Recommended)

`HAP-python[QRCode]` is already built into the published `ghcr.io/osahum/nest-secure-resurrection:latest` Docker image — no manual `pip` install needed!

1. **During `install.sh` (easiest):** Answer **`y`** when `install.sh` asks *"Enable the Apple HomeKit Bridge in Docker Compose?"* and **`Y`** to open the firewall ports (`51826/tcp` + `5353/udp` plus Weave `11095–11097` and API `8420`). Done!
2. **Or enable it later in `.env`** (next to `docker-compose.yml`, requires Docker Compose v2.24+):
   ```env
   COMPOSE_FILE=docker-compose.yml:docker-compose.homekit.yml
   NSR_HOMEKIT_ENABLED=1
   # Optional customizations:
   NSR_HOMEKIT_PORT=51826
   NSR_HOMEKIT_NAME=Nest Secure Bridge
   # Set to 0 if you want Apple Home / Siri to ARM only and require keypad/app PIN to DISARM
   NSR_HOMEKIT_ALLOW_DISARM=1
   ```
   Then restart the stack:
   ```bash
   docker compose up -d
   docker compose logs app | grep wyse-homekit
   ```

> [!NOTE]
> **How `docker-compose.homekit.yml` works:** It puts the `app` container on `network_mode: host` (Linux Docker Engine only; Docker Compose v2.24+; Docker Desktop on macOS/Windows does not forward LAN multicast mDNS) so iPhones can discover `_hap._tcp` via UDP `5353`. Because both standard and HomeKit modes share the exact same port layout (`gateway=11095`, `directory=11096`, `pairing=11097`), enabling HomeKit later never interrupts an already-paired Nest Guard. Ensure your Linux LAN firewall allows **TCP `51826`** and **UDP `5353`**.

---

### Option B — Classic Install (`server/setup.sh` + systemd)

#### 1. Install `HAP-python` on your Linux home server

```bash
# On Debian / Ubuntu / Raspberry Pi OS:
sudo apt-get update && sudo apt-get install -y python3-pip libavahi-compat-libdnssd-dev
sudo pip3 install --break-system-packages 'HAP-python[QRCode]'

# On Fedora:
sudo dnf install -y python3-pip avahi-compat-libdns_sd-devel
sudo pip3 install 'HAP-python[QRCode]'
```

> [!NOTE]
> Make sure your Linux firewall allows **TCP `51826`** (HAP) and **UDP `5353`** (mDNS/Bonjour) on your home LAN interface so your iPhone can discover the bridge.

#### 2. Enable HomeKit in `/etc/nest-secure-resurrection.env`

Edit `/etc/nest-secure-resurrection.env` and add (or uncomment):

```bash
NSR_HOMEKIT_ENABLED=1
NSR_HOMEKIT_PORT=51826
NSR_HOMEKIT_NAME=Nest Secure Bridge
# Optional: leave blank to auto-generate a secure random XXX-XX-XXX pairing PIN
NSR_HOMEKIT_PIN=
# Set to 0 if you want Apple Home / Siri to ARM only and require keypad/app PIN to DISARM
NSR_HOMEKIT_ALLOW_DISARM=1
```

Restart the API service:
```bash
sudo systemctl restart nest-guard-api
sudo journalctl -u nest-guard-api -n 30 --no-pager
```

Look for the startup log line showing your auto-generated 8-digit pairing PIN:
```text
[wyse-homekit] Apple HomeKit bridge started on 192.168.1.50:51826 (setup_code=XXX-XX-XXX, setup_uri=X-HM://..., accessories=4)
```

---

### Pair with Apple Home on iPhone (Both Easy Setup & Classic)

You can pair in two easy ways:

- **Via the Guided Web Setup Portal or Nest Guard iOS app:** Open `http://<HOME_SERVER_IP>:8420` (Step 4 / **Apple HomeKit** tab) in any browser — or open **Settings → Apple HomeKit Bridge** in the iOS app. Both display a live **scannable HomeKit QR code**, copyable 8-digit setup code, and the bridged accessory list.
- **Directly in the Apple Home app (no iOS app needed!):**
  1. Open Apple's built-in **Home** app on your iPhone (on the same Wi-Fi LAN as your server).
  2. Tap **`+` → Add Accessory → More options…**.
  3. Tap **Nest Secure Bridge** under Nearby Accessories.
  4. Enter the 8-digit setup code (`XXX-XX-XXX`) from the Setup Portal, startup log, or `GET /api/v1/homekit/status`.
  5. Confirm *"Uncertified Accessory → Add Anyway"* (standard prompt for self-hosted HomeKit bridges).
  6. Assign rooms for **Nest Guard** and each **Nest Detect**!

### Security Notes for Apple HomeKit
- **Local-only & encrypted:** HomeKit pairing uses SRP-6a + ChaCha20-Poly1305 + Ed25519 keys stored with `0600` permissions in `./data/owner-service-v2/accounts/homekit-state.json` (Easy Setup) or `/var/lib/nest-guard-controller/owner-service-v2/accounts/homekit-state.json` (Classic).
- **Disarm protection:** Apple Home requires your iPhone to be unlocked (Face ID / Touch ID / passcode) before executing `SecuritySystem` disarm commands and blocks unattended Siri disarming from locked HomePods. If you prefer **arm-only** from Apple Home, set `NSR_HOMEKIT_ALLOW_DISARM=0`.
- **Re-pairing:** If you ever need to move the bridge to another Apple Home, remove **Nest Secure Bridge** from the Apple Home app, then tap **Reset HomeKit Pairing** in the iOS app (or call `POST /api/v1/homekit/reset-pairing`) to clear pairings and rotate the setup code.

### Troubleshooting Apple HomeKit
- **Bridge not appearing in Apple Home → More options:**
  - Verify your iPhone and server are on the same LAN/VLAN (mDNS does not cross subnets without an mDNS reflector).
  - Ensure UDP `5353` and TCP `51826` are open in `ufw` / `firewalld`.
  - If your server has multiple NICs or Docker bridges, set `NSR_HOMEKIT_BIND=<your-lan-ip>` in `.env` (Easy Setup) or `/etc/nest-secure-resurrection.env` (Classic) and restart (`docker compose up -d` or `sudo systemctl restart nest-guard-api`).
- **Cloud VPS Mode B users:** HomeKit discovery requires local LAN mDNS (`_hap._tcp`), so the HomeKit bridge is designed for **Home LAN Servers** (Easy Setup or Classic Mode A). If you run Mode B on a VPS, use the **iOS Companion App** directly over HTTPS.
