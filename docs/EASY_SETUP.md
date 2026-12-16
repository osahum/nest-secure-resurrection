# Easy Setup (1-Command Install + Guided Browser Wizard)

> **Reminder:** Read [DISCLAIMER.md](../DISCLAIMER.md) first. There is **no warranty and no support**.

This is the shortest, most beginner-friendly path from a retired Nest Guard to a working local security system: **one command on your Linux server, then a guided 4-step wizard in your browser.** No extra LAN IP addresses, no Node ID or Fabric ID to copy, and no terminal pairing commands.

The classic terminal installer (`server/setup.sh`, described in [SETUP.md](SETUP.md)) is still supported for advanced setups (3 static LAN IPs + host `systemd`) and Direct Cloud VPS deployments.

---

## What You Need

- A Linux machine that stays on, on the same home network as your Nest Guard: a **Raspberry Pi 3/4/5**, **Dell Wyse thin client**, **mini-PC**, **old laptop**, or a **NAS / Linux VM** that runs Docker.
- Your **Nest Guard** plugged in (with its **6-character Entry Key** printed on the bottom label).
  - *Is your Guard freshly factory-reset and pulsing blue (not on Wi-Fi yet)?* No problem — you can put it on your home Wi-Fi directly over Bluetooth in Step 1 of the browser wizard or inside the Android/iOS app!
- Optional: your **Nest Detect** sensors (with fresh CR123A 3V lithium batteries) and **Nest Tags**.

> **Tip:** Give your Linux server a fixed LAN IP in your router (a "DHCP reservation", e.g. `192.168.1.50`) so Nest Guard can always find it after a reboot.

---

## 1. Install the Server (1 Command)

Run this on your Linux home server:

```bash
curl -fsSL https://raw.githubusercontent.com/osahum/nest-secure-resurrection/main/install.sh | sudo bash
```

*(Or clone the repo first and run `install.sh` locally:)*

```bash
git clone https://github.com/osahum/nest-secure-resurrection.git
cd nest-secure-resurrection
sudo ./install.sh
```

What `install.sh` does interactively:
1. **Docker check:** Offers to install Docker automatically if it isn't installed yet.
2. **Optional Apple HomeKit Bridge (`[y/N]`):** If you want Nest Guard and every Nest Detect natively in **Apple Home & Siri** on your local LAN, answer **`y`** (requires Docker Compose v2.24+). The installer writes `COMPOSE_FILE=docker-compose.yml:docker-compose.homekit.yml` and `NSR_HOMEKIT_ENABLED=1` into `.env`. Because Gateway (`11095`), Directory (`11096`), and Pairing (`11097`) use the exact same ports in both modes, you can also turn HomeKit on or off later without re-pairing your Guard.
3. **Automatic Firewall Helper (`[Y/n]`):** Detects an active **`ufw`** or **`firewalld`** firewall on Linux and offers to open the required LAN ports automatically — `11095–11097` (TCP & UDP) and `8420` (TCP), plus `51826/tcp` (HAP) and `5353/udp` (mDNS) if Apple HomeKit is enabled — scoped cleanly to your local LAN subnet (`ufw`) or active interface zone (`firewalld`).
4. **Pre-built multi-arch Docker image:** Pulls `ghcr.io/osahum/nest-secure-resurrection:latest` (`linux/amd64` and `linux/arm64` for Raspberry Pi). If no published image is available for your machine, it falls back to building locally via `docker-compose.build.yml` (~10–20 minutes, longer on a Raspberry Pi).
5. **Starts the stack & prints a scannable QR code:** Displays your private Setup Portal link (`http://<SERVER_IP>:8420/#token=...`) **plus a scannable terminal QR code** so Raspberry Pi / headless server users can point their phone camera at the terminal and open the wizard straight on their phone!

> **NAS / Portainer / Docker Desktop users:** Skip `install.sh` — copy `docker-compose.yml` into a stack and start it (add `docker-compose.homekit.yml` on Linux if you want Apple HomeKit). Your access key is generated at `data/owner-service-v2/accounts/api-token`; open `http://<server>:8420` and paste it to unlock.

---

## 2. Complete the Guided 4-Step Wizard in Your Browser

Open the printed link (or scan the terminal QR code) from any computer or phone on the same Wi-Fi network.

### Step 1 — Find & Pair Your Nest Guard

![Guided Setup Wizard — Step 1](screenshots/setup-wizard-step1.png)

1. **If your Guard is already on your Wi-Fi:**
   - The page automatically scans your LAN and lists your Nest Guard. (Press the **Info `(i)`** button on top of Nest Guard to wake it if it doesn't appear, then click **Search again**, or type its IP address.)
   - Enter the **6-character Entry Key** printed on the bottom of Nest Guard.
   - Verify **This Server's Address** (pre-filled automatically) and click **Set up my Guard**.
   - The server verifies the Entry Key with Guard, reads its Node ID and Fabric ID, starts the OpenWeave services, and pairs Guard. The 5-step health chain at the bottom turns green one row at a time; **"Guard online"** follows within about a minute.
2. **If your Guard is factory-reset and pulsing blue (not on Wi-Fi yet):**
   - Click **"My Guard is pulsing blue (not on Wi-Fi yet)"** right inside Step 1! See **[Putting a Factory-Reset Guard on Wi-Fi (Zero Terminal)](#putting-a-factory-reset-guard-on-wi-fi-zero-terminal)** below.

### Step 2 — Set Your Timezone & Master Passcode

![Guided Setup Wizard — Step 2](screenshots/setup-wizard-step2.png)

1. **Home Timezone:** Your browser's exact IANA timezone (e.g., `America/New_York`) is auto-detected — click **Save Timezone** so Guard schedules and event timestamps match your local time.
2. **Master Passcode:** Choose an owner name and a **4–8 digit keypad passcode** to arm and disarm directly on Nest Guard's physical keypad. (Shows a green badge once set, or click **Skip / Continue** if you already created one.)

### Step 3 — Add Nest Detect Sensors (Optional)

1. Insert a fresh CR123A battery (or pull the battery tab) on your Nest Detect so its light ring pulses blue.
2. Enter the Detect's **6-character Entry Key**, pick its placement (**Door**, **Window**, or **Wall**), room, and name, and click **Pair Sensor**.
3. Repeat for any additional sensors, or click **Continue** to add them later from the mobile app or dashboard.

### Step 4 — Connect Your Phone & Apple Home

![Guided Setup Wizard — Step 4 (Phone QR & Apple HomeKit)](screenshots/setup-wizard-qr.png)

1. **Download the v1.1.5 companion app** directly from the wizard (or **[GitHub Releases](https://github.com/osahum/nest-secure-resurrection/releases)**):
   - **Android:** `NestSecureResurrection-v1.1.5.apk`
   - **iOS:** `NestSecureResurrection-v1.1.5.ipa` *(install free via SideStore, Sideloadly, or AltStore — see [IOS_AND_HOMEKIT.md](IOS_AND_HOMEKIT.md))*
2. **1-Scan Phone QR:** Open the Nest Guard app → tap **Scan Server QR Code** → scan the QR shown in Step 4. (If you're using Tailscale or a custom HTTPS URL, edit the **Server URL** box first and click **Update QR Code**.)
3. **Apple HomeKit (if enabled):** Open Apple's built-in **Home** app on iPhone → **`+` → Add Accessory** → scan the HomeKit QR code (or tap *More options → Nest Secure Bridge* and enter the 8-digit setup code).

---

## 3. Live Home Dashboard & Built-In Diagnostics

Once Nest Guard is paired, opening `http://<SERVER_IP>:8420` automatically shows your **Live Home Dashboard**:

![Live Home Dashboard](screenshots/setup-wizard-dashboard.png)

From the dashboard you can see Nest Guard's live arm state, AC/battery status, timezone, PIN status, and every paired Nest Detect sensor — plus jump straight to **Phone QR**, **+ Add Sensor**, **Apple HomeKit**, **Passcode & Timezone**, **Re-run Wizard**, or **Troubleshooting**.

### Troubleshooting Without Touching the Terminal

Click **Diagnostics** (top-right) or **Troubleshooting** to open the **Diagnostics Drawer**:
- Shows your install mode, active ports, live `directory` / `pairing` / `gateway` reachability probes, and the **5-step health chain**.
- Displays recent **sanitized server diagnostic logs** directly from the server (API tokens, PINs, Entry Keys, and Wi-Fi passwords are automatically redacted).
- Includes a **1-click Copy diagnostics** button.

Common health-chain causes:

| Row | Usual Cause |
| --- | --- |
| **Services running** | Another program already uses port `11095`, `11096`, or `11097`. Open the **Diagnostics** drawer or run `docker compose logs`. |
| **Guard paired** | Guard cannot reach the server address you entered, or a host firewall blocks `11095–11097` (TCP and UDP). |
| **Guard paired** | Guard is still registered to the retired Nest cloud. Factory-reset it (hold **`2`** on the keypad until it says *"Release to erase all settings"*), then put it back on Wi-Fi via Bluetooth. |
| **Guard online** | Guard lost power or Wi-Fi. Press its **Info `(i)`** button to wake and reconnect it. |

If the page says Guard "did not announce its Node ID", expand **Advanced options** in Step 1 and enter the Node ID manually.

---

## Putting a Factory-Reset Guard on Wi-Fi (Zero Terminal)

A freshly factory-reset Nest Guard pulses blue and is not connected to Wi-Fi yet. You have **three zero-terminal ways** to put it on your home Wi-Fi (plus a Python CLI fallback):

1. **Built-In Browser Web Bluetooth (Chrome / Edge on Mac, Windows, Linux, Android):**
   - In Step 1 of the browser wizard, click **"My Guard is pulsing blue (not on Wi-Fi yet)"**.
   - Click to scan for your Nest Guard over Bluetooth (`0xFEAF`), enter its **6-character Entry Key** and your **2.4 GHz / home Wi-Fi SSID & password**, and the browser creates a local Weave Fabric and joins Guard to your Wi-Fi automatically.
   - *(Note: Web Bluetooth requires Chrome/Edge on `http://localhost` or HTTPS; if you're opening the wizard over plain LAN HTTP or Safari/Firefox, use option 2, 3, or 4 below!)*
2. **Native Android App (`NestSecureResurrection-v1.1.5.apk`):**
   - Open the app → tap **"Put factory-reset Guard on Wi-Fi (Bluetooth)"** on the welcome screen (or in **Settings**) → scan, enter Entry Key + Wi-Fi credentials, and it connects Guard to Wi-Fi right from your phone!
3. **Native iOS App (`NestSecureResurrection-v1.1.5.ipa`):**
   - Open the app on iPhone → tap **"Put Guard on Wi-Fi (Bluetooth)"** on the welcome screen (or in **Settings**) → scan, enter Entry Key + Wi-Fi credentials, and connect Guard over CoreBluetooth!
4. **CLI Fallback (Mac or Linux laptop with Bluetooth):**
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install bleak
   .venv/bin/python server/enrollment/guard_ble_provision.py
   ```
   *(If your Linux server itself has a Bluetooth adapter and `bleak` installed, Step 1's Bluetooth modal also offers a server-side Bluetooth option automatically.)*

When Guard joins Wi-Fi, go back to Step 1 in the browser and click **Search again**!

> **Wi-Fi Tip (Hidden SSIDs):** Use a **visible (broadcasting) 2.4 GHz network name** (and ideally a fixed channel like 1, 6, or 11). OpenWeave's `AddNetwork` TLV has no hidden-SSID flag, so if your router hides the SSID and later changes channels or reboots, Nest Guard can drop off Wi-Fi and fail to rejoin until the SSID is unhidden.

---

## Community Companion Tools (Push Alerts & Nest × Yale Keypad Disarm)

See **[docs/COMMUNITY_TOOLS.md](COMMUNITY_TOOLS.md)** for ready-to-run `systemd` scripts using the local REST API:
- **`tools/guard_watchdog.py`** — instant push alerts via **[ntfy](https://ntfy.sh/)** when Nest Guard goes offline, loses AC power, triggers an alarm/tamper, or a Detect stops reporting.
- **`tools/starling_keypad_disarm.py`** — restores Nest × Yale Lock keypad-only auto-disarm via a local Starling Home Hub.

---

## Enabling Apple HomeKit Later (Docker Compose)

If you skipped Apple HomeKit during `install.sh` and want to turn it on later (Linux hosts only):

1. Add (or update) these lines in `.env` next to `docker-compose.yml` (requires Docker Compose v2.24+):
   ```env
   COMPOSE_FILE=docker-compose.yml:docker-compose.homekit.yml
   NSR_HOMEKIT_ENABLED=1
   ```
   *(Gateway `11095`, Directory `11096`, and Pairing `11097` use the exact same ports in both modes, so your already-paired Nest Guard reconnects automatically with zero re-pairing!)*
2. Ensure your Linux LAN firewall allows **TCP `51826`** (HAP) and **UDP `5353`** (mDNS).
3. Restart the stack:
   ```bash
   docker compose up -d
   ```
4. Open the Setup Portal (`http://<SERVER_IP>:8420`) → **Apple HomeKit** to view your scannable QR code and 8-digit pairing PIN.

See **[IOS_AND_HOMEKIT.md](IOS_AND_HOMEKIT.md#part-2-apple-homekit-apple-home-integration)** for full Apple Home details and security options (`NSR_HOMEKIT_ALLOW_DISARM`, `NSR_HOMEKIT_NAME`, `NSR_HOMEKIT_BIND`).

---

## How Easy Setup Differs from Classic (`server/setup.sh`)

| | Easy Setup (`install.sh`) | Classic (`server/setup.sh`) |
| --- | --- | --- |
| **Server LAN addresses** | **1 address** (ports `11095`, `11096`, `11097`) | 3 addresses on port `11095` (or 1 address on a VPS) |
| **Node ID & Fabric ID** | **Read automatically from Guard** | Entered in terminal |
| **Setup flow** | **Guided 4-Step Browser Wizard** | Terminal scripts |
| **Where it runs** | 3 Docker containers (`app` runs Gateway + API + Wizard + HomeKit) | 3 Docker containers + host `systemd` service |
| **Apple HomeKit Bridge** | **Included** (opt-in via `install.sh` / `docker-compose.homekit.yml`) | Included (host `HAP-python` pip install) |
| **Firewall & terminal QR** | **Built-in** (`ufw`/`firewalld` auto-helper + portal QR) | Manual firewall + terminal app QR |
| **Your data** | `./data` next to `docker-compose.yml` | `/var/lib/nest-guard-controller` |

Both installs use the exact same OpenWeave engine, pairing security checks, and Android/iOS apps. Do not run both on the same machine — they share the same ports.

Optional overrides (`NSR_HOST_IP`, `NSR_API_PORT`, `NSR_API_BIND`, `NSR_DATA_PATH`, `NSR_HOMEKIT_*`, `NSR_SSE_KEEPALIVE_SEC`) go in `.env` next to `docker-compose.yml`; see the comments at the top of `docker-compose.yml`.

---

## Everyday Commands

Run these inside your install directory (default `/opt/nest-secure-resurrection` when installed via `curl | sudo bash`, or your cloned repo folder):

```bash
# Check container status
docker compose ps

# Follow live logs
docker compose logs -f

# Update to the latest published v1.1.5+ image
docker compose pull && docker compose up -d

# Stop everything (all pairing data, keys & history stay safely in ./data)
docker compose down
```

Back up the `./data` directory to preserve your PKI keys, Guard/Detect bindings, user passcodes, and event history.

For secure phone access while away from home, see **[REMOTE_ACCESS.md](REMOTE_ACCESS.md)** (Tailscale is the fastest option).
