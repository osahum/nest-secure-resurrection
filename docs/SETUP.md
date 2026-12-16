# Step-by-Step Setup Guide (Classic Install & Direct Cloud VPS)

> **Reminder:** Read [DISCLAIMER.md](../DISCLAIMER.md) before proceeding. There is **no warranty and no support** — you operate this system entirely at your own risk.

> [!TIP]
> **Installing on a local Home Linux Server (Raspberry Pi, mini-PC, NAS)?**
> For most users, **[EASY_SETUP.md](EASY_SETUP.md)** is much faster: run one command (`curl -fsSL https://raw.githubusercontent.com/osahum/nest-secure-resurrection/main/install.sh | sudo bash`), use **1 LAN IP**, and finish everything in the **Guided 4-Step Browser Wizard** (including Apple HomeKit in Docker Compose, automatic firewall rules, and zero-terminal Bluetooth Wi-Fi Setup).
>
> Use **this guide** if you want the **Classic `server/setup.sh` install** (3 static LAN IPs on port `11095` + host `systemd`), **Mode B (Direct Cloud VPS)**, or CLI / build-from-source instructions.

---

## Before You Start

Gather these items before running the installer:

1. **A Linux server** (Raspberry Pi, Dell Wyse thin client, mini-PC, old laptop, Linux VM, or Cloud VPS) with:
   - Docker (`docker` CLI & running daemon)
   - Python 3.10+
   - `openssl` and `iproute2`
   - **Mode A (Classic Home Server):** A static LAN IP reservation in your router + **2 spare static LAN IPs** outside your router's DHCP pool.
   - **Mode B (Direct Cloud VPS):** 1 public IPv4 address (no extra IPs needed).
2. **Your Nest Guard's printed 6-character Entry Key** (printed on the underside label).
3. **Optional:** Your **Nest Detect** sensors (with fresh CR123A 3V lithium batteries and their 6-character Entry Keys) and **Nest Tags**.

---

## Step 0 — First-Time Setup for a Factory-Reset Nest Guard (BLE Wi-Fi & Fabric)

If your Nest Guard is **factory-reset** (pulsing blue/waiting for setup, not on your Wi-Fi yet, and has no Fabric ID), you can put it on Wi-Fi with **zero terminal commands** or via the Python CLI below.

*(Skip to Step 1 if your Nest Guard is already on your home Wi-Fi and already has a Weave Fabric ID.)*

### Optional: How to Factory-Reset an Old Nest Guard
If your Guard was previously tied to a retired Google/Nest cloud account and will not enroll cleanly:
1. Make sure Nest Guard is set to **Off** (disarmed).
2. Press and hold the **`2`** button on Nest Guard's keypad (keep holding while it runs a brief check until Guard announces *"Release to erase all settings"*).
3. Release the button and wait for it to finish resetting (light ring pulses blue). *(Holding `5` only restarts Guard without resetting it.)*

### Option A — Zero-Terminal Bluetooth Wi-Fi Setup (Easiest)
- **Android App (`NestSecureResurrection-v1.1.5.apk`):** Open the app → tap **Put factory-reset Guard on Wi-Fi (Bluetooth)** on the welcome screen or in **Settings** → scan, enter your 6-character Entry Key and home Wi-Fi credentials. It creates a local Fabric, joins Guard to Wi-Fi, and displays your `Node ID` and `Fabric ID`.
- **iOS App (`NestSecureResurrection-v1.1.5.ipa`):** Open the app → tap **Put Guard on Wi-Fi (Bluetooth)** on the welcome screen or in **Settings** → scan and connect over CoreBluetooth.
- **Browser Wizard (Chrome/Edge):** Inside Step 1 of the Web Setup Portal, click **My Guard is pulsing blue (not on Wi-Fi yet)**.

### Option B — Cross-Platform Python CLI (`guard_ble_provision.py`)
Run on **any Linux machine (BlueZ) or Mac** within Bluetooth range of Nest Guard (also used for Direct Cloud VPS `--register-service` enrollment in Step 4):
```bash
git clone https://github.com/osahum/nest-secure-resurrection.git
cd nest-secure-resurrection
python3 -m venv .venv
.venv/bin/pip install bleak
.venv/bin/python server/enrollment/guard_ble_provision.py
```

What `guard_ble_provision.py` does automatically:
1. Scans BLE (`0xFEAF`) to find your Nest Guard and reads its **16-hex Weave Node ID** automatically.
2. Prompts for your printed **6-character Entry Key** (hidden input) and completes an encrypted **WoBLE + PASE** handshake.
3. Checks whether Guard has a Fabric ID — if it's freshly reset (`0000000000000000`), automatically calls **`CreateFabric`** to generate a new local **16-hex Fabric ID**.
4. Prompts for your home **Wi-Fi SSID and WPA2 password**, sends `AddNetworkV2` → `EnableNetwork` → `TestConnectivity`, and verifies Guard connects to your Wi-Fi.
5. Prints your exact **`NSR_GUARD_NODE_ID`** and **`NSR_FABRIC_ID`** values ready to paste into `server/setup.sh`!

Check your router's DHCP table to note the LAN IPv4 address assigned to Nest Guard (and set a DHCP reservation for it if your router supports it).

*(Tip: you can also run `python3 server/enrollment/guard_ble_provision.py --scan` to just discover Guard's Node ID, or `--status` for a read-only BLE check.)*

> **Wi-Fi Tip (Hidden SSIDs):** Use a **visible (non-hidden) 2.4 GHz SSID** (and optionally a fixed channel 1, 6, or 11). OpenWeave's `AddNetwork` TLV does not include a hidden-SSID flag, so Nest Guard can fail to rejoin a hidden network after a router reboot or automatic channel change.

---

## Step 1 — Assign 3 Static LAN IPs *(Classic Mode A: Home Server Only)*

> **Using Mode B (Direct Cloud VPS)?** Skip Step 1! On a single-IP VPS, `setup.sh` automatically binds Directory, Gateway, and Pairing to ports `11095`, `11096`, and `11097` on your VPS's single IP — just open TCP/UDP `11095–11097` and TCP `443` in your VPS firewall and jump straight to Step 3.

Nest Guard's stock firmware speaks Weave on standard port **11095** to three separate service endpoints (**Directory**, **Gateway/Tunnel**, and **Pairing**). In Classic Mode A, assign **three static IPv4 addresses** on the same LAN subnet to your server's network interface (for example, `192.168.1.50`, `192.168.1.51`, and `192.168.1.52`, reserving all three outside your router's DHCP range). *(If you'd rather use a single LAN IP on ports `11095–11097`, use [EASY_SETUP.md](EASY_SETUP.md) instead.)*

### Example A: NetworkManager (`nmcli` — Fedora / RHEL / Ubuntu Desktop)
```bash
# Replace "Wired connection 1" with your actual connection name (`nmcli con show`)
sudo nmcli con mod "Wired connection 1" +ipv4.addresses "192.168.1.51/24"
sudo nmcli con mod "Wired connection 1" +ipv4.addresses "192.168.1.52/24"
sudo nmcli con up "Wired connection 1"
ip -4 addr show
```

### Example B: Netplan (Ubuntu Server)
Edit `/etc/netplan/01-netcfg.yaml`:
```yaml
network:
  version: 2
  ethernets:
    eth0:
      dhcp4: no
      addresses:
        - 192.168.1.50/24
        - 192.168.1.51/24
        - 192.168.1.52/24
      routes:
        - to: default
          via: 192.168.1.1
      nameservers:
        addresses: [1.1.1.1, 8.8.8.8]
```
Apply with:
```bash
sudo netplan apply
```

Make sure your host firewall (e.g., `ufw` or `firewalld`) allows **LAN-only** traffic on:
- `11095/tcp` and `11095/udp` (from your Nest Guard's LAN subnet only)
- `8420/tcp` (from your LAN or VPN subnet only — **never** expose raw HTTP `8420` directly to the public internet)

---

## Step 2 — Find Your Nest Guard's Node ID and Fabric ID

If you don't already know your Nest Guard's 16-hex Weave Node ID (`18b4300000xxxxxx`) and Fabric ID:
- The **Node ID** matches the Nest Guard's Wi-Fi MAC / EUI-64 printed on its label (often `18b4300000xxxxxx`) or printed during Bluetooth Wi-Fi Setup in Step 0.
- Once the Docker image is built (or using `guard_status.py`), run a live PASE read with your 6-character Entry Key:
  ```bash
  NSR_GUARD_NODE_ID=18b4300000xxxxxx NSR_GUARD_IP=192.168.1.100 \
    PYTHONPATH=/opt/nest-guard-enrollment \
    python3 /opt/nest-guard-enrollment/guard_status.py
  ```
  It will prompt for the 6-character Entry Key (hidden input) and print your verified `node` and `fabric` IDs.

---

## Step 3 — Install the Server Stack

Clone the repository onto your Linux server and run the interactive installer:

```bash
git clone https://github.com/osahum/nest-secure-resurrection.git
cd nest-secure-resurrection
sudo ./server/setup.sh
```

What `setup.sh` does:
1. Creates `/etc/nest-secure-resurrection.env` (`chmod 600`) with your LAN/VPS IPs, Nest Guard Node ID, and Fabric ID.
2. Builds the `nest-secure-resurrection:latest` Docker image (clones upstream `openweave/openweave-core` at commit `e3c8ca3d`, applies `server/patches/`, and compiles `owner-service-v2`, `weave`, and Python `_WeaveDeviceMgr.so`). *(Tip: pre-built multi-arch images are also published at `ghcr.io/osahum/nest-secure-resurrection:latest` for Easy Setup.)*
   - *First local build takes ~5–15 minutes depending on CPU speed.*
3. Generates your own unique local **secp224r1 OpenWeave CA & endpoint certificates** in `/var/lib/nest-guard-controller/service-identity-v2/`.
4. Launches the three Docker containers (`wyse-owner-directory`, `wyse-owner-pairing`, `wyse-owner-gateway`) with `--restart unless-stopped`.
5. Installs and starts `nest-guard-api.service` (systemd) on port `8420` and auto-generates a cryptographically random API Bearer Token at:
   ```text
   /var/lib/nest-guard-controller/owner-service-v2/accounts/api-token
   ```

Verify everything is healthy:
```bash
sudo docker ps
sudo systemctl status nest-guard-api.service
curl -s http://127.0.0.1:8420/api/v1/health
```

---

## Step 4 — Enroll Your Nest Guard

### Mode A (Home LAN Server)
Run the one-time owner enrollment script on your home server (it will prompt for your Nest Guard's 6-character Entry Key at a hidden prompt):

```bash
sudo bash -c 'set -a; source /etc/nest-secure-resurrection.env; set +a; \
  python3 /opt/nest-guard-enrollment/guard_enroll.py'
```

### Mode B (Direct Cloud VPS — Zero Home Server)
Because a remote VPS cannot reach your home LAN directly during the one-time enrollment, issue a pairing token on the VPS and send it over BLE from your laptop/Mac at home:
1. On the VPS, issue a one-time pairing token:
   ```bash
   sudo bash -c 'set -a; source /etc/nest-secure-resurrection.env; set +a; \
     python3 /opt/nest-guard-enrollment/enrollment.py \
       --database /var/lib/nest-guard-controller/owner-service-v2/accounts/accounts.sqlite \
       issue --node "$NSR_GUARD_NODE_ID" --fabric "$NSR_FABRIC_ID" \
       --service 18b4300100000001 --account "$NSR_ACCOUNT_ID" --token-file /tmp/pairing-token.txt'
   ```
2. Copy `/var/lib/nest-guard-controller/service-identity-v2/service-config.weave` and `/tmp/pairing-token.txt` to your laptop/Mac near Nest Guard, then run:
   ```bash
   python3 server/enrollment/guard_ble_provision.py \
     --register-service \
     --service-config service-config.weave \
     --pairing-token pairing-token.txt \
     --account-id my-home
   ```
   Nest Guard will connect outbound directly to your VPS over the internet! See **[REMOTE_ACCESS.md](REMOTE_ACCESS.md#direct-cloud-vps-zero-home-server-hardware)** for adding Caddy HTTPS on the VPS.

What happens:
1. Issues a one-time pairing token in your local SQLite `accounts.sqlite` database.
2. Connects to Nest Guard using PASE (Entry Key).
3. Provisions your local `service-config.weave` and triggers service registration against your Directory, Pairing, and Gateway containers.
4. Nest Guard opens its persistent encrypted Weave Tunnel to `wyse-owner-gateway` and begins streaming live WDM state!

Verify Guard is connected and online:
```bash
TOKEN="$(sudo cat /var/lib/nest-guard-controller/owner-service-v2/accounts/api-token)"
curl -s -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:8420/api/v1/status | python3 -m json.tool | head -n 40
```

---

## Step 5 — Pair Nest Detect Sensors (Optional)

**Easiest:** Pair Nest Detects directly from the **Android or iOS app** (*Devices → Add a Nest Detect*) or from your server's built-in **Web Setup Portal** (`/setup`) once Nest Guard is online.

Or from the command line on your server (runs inside the gateway container's tunnel namespace):

1. Insert a fresh **CR123A 3V lithium battery** (e.g., Duracell / Panasonic / Energizer) into the Nest Detect and wake it (press the front button or pull the battery tab so it pulses blue).
2. Run:
   ```bash
   GW_PID="$(sudo docker inspect -f '{{.State.Pid}}' wyse-owner-gateway)"
   sudo nsenter -t "${GW_PID}" -n python3 /opt/nest-guard-enrollment/detect_enroll.py --mode pair
   ```
3. Enter the Nest Detect's 6-character Entry Key when prompted. Nest Guard assists Thread discovery and joins the Detect to your local Weave fabric and WDM gateway.

> **Battery tip:** Avoid old-shelf CR123A cells with elevated internal resistance (ESR). The server automatically decodes each Detect's `BatteryAlgoLogTrait` (`0x235a0240`) and warns you in the app if a cell's voltage drops or ESR climbs high enough to cause phantom motion triggers.

---

## Step 6 — Install & Configure the Android or iOS App

### Option A: Download Pre-Built v1.1.5 Releases (Android APK / iOS IPA)
- **Android:** Download `NestSecureResurrection-v1.1.5.apk` from the **[GitHub Releases](https://github.com/osahum/nest-secure-resurrection/releases)** page and install it on your phone (enable *Install unknown apps* if prompted).
- **iPhone / iPad:** Download `NestSecureResurrection-v1.1.5.ipa` from **[GitHub Releases](https://github.com/osahum/nest-secure-resurrection/releases)** and install it for free using **SideStore**, **Sideloadly**, or **AltStore** — or skip sideloading and pair directly with **Apple Home** using the built-in local HomeKit bridge. *(Heads-up: Apple requires signing sideloaded `.ipa` files with a free Apple ID, trusting the developer profile in **Settings → General → VPN & Device Management**, enabling **Developer Mode** under **Settings → Privacy & Security** with a quick reboot, and refreshing every 7 days on free Apple IDs.)* See **[docs/IOS_AND_HOMEKIT.md](IOS_AND_HOMEKIT.md)** for full step-by-step instructions.

### Option B: Build from Source (Android / iOS)
- **Android** — requires **JDK 21** and the **Android SDK (API 36)**:
```bash
cd android
# Create local.properties pointing to your Android SDK
echo "sdk.dir=/path/to/your/Android/sdk" > local.properties
./gradlew testDebugUnitTest assembleDebug
# APK output: android/app/build/outputs/apk/debug/app-debug.apk
```
*(Optional: if you want your personal build to pre-fill your own server URL/token, you may add `nestguard.defaultUrl=...` and `nestguard.defaultToken=...` in your local gitignored `android/local.properties`.)*

- **iOS** — requires macOS with **Xcode 15/16+** (see **[docs/IOS_AND_HOMEKIT.md](IOS_AND_HOMEKIT.md#option-3--build--run-directly-from-xcode-macos)**):
```bash
cd ios
./build_ipa.sh --ipa
# IPA output: ios/build/NestSecureResurrection.ipa
```

### Connect the App to Your Home Server (Easiest: 1-Scan QR Code!)

No need to copy/paste a 64-character hex API key onto your phone:

1. **Terminal QR (printed automatically at the end of `setup.sh`):**
   Reprint it anytime on your server with:
   ```bash
   sudo python3 /opt/nest-guard-owner-service/nsr_pair_qr.py
   # Or specify a custom remote HTTPS / Tailscale URL:
   sudo python3 /opt/nest-guard-owner-service/nsr_pair_qr.py --url https://alarm.yourdomain.com --name "Home"
   ```
2. **Or open the Built-In Web Setup Portal in your browser:**
   Open `http://<HOME_SERVER_IP>:8420/setup` (or click the one-click `#token=...` link printed by `setup.sh` / `nsr_pair_qr.py`). From the Guided Web Setup Portal & Live Dashboard you can:
   - Check live Nest Guard & Detect online status and open the **Diagnostics Drawer**
   - Auto-detect & save your **Home Timezone** and create your **Master Passcode**
   - Customize your server URL (LAN, Tailscale, or HTTPS domain) and display a live scannable **App Pairing QR** for Android & iOS
   - Pair **Nest Detect** sensors straight from your browser
   - View your **Apple HomeKit** QR & 8-digit setup code (when enabled)
3. **Scan from the app:**
   Open the **Android** or **iOS** app → tap **Scan Server QR Code** (on the welcome screen or inside **Settings**) → point your camera at the QR. Your server URL, access key, and home name are configured automatically and stored encrypted in Android Keystore / iOS Keychain.

*(Manual fallback: run `sudo cat /var/lib/nest-guard-controller/owner-service-v2/accounts/api-token` and enter your Server URL + Access Key in **Settings → Home Hub connection**.)*

4. Set your **Master Passcode**, add household **People & Schedules**, and optionally enroll **Nest Tags** by tapping them to an Android phone — or on iOS-only setups using 1-click USB NFC enrollment in the Web Setup Portal or `tools/nest_tag_enroll.py` (see **[docs/IOS_AND_HOMEKIT.md](IOS_AND_HOMEKIT.md#enrolling-nest-tags-without-android-or-a-paid-apple-account)**)!

---

## Step 7 — Remote Access Away from Home

To receive live alerts and arm/disarm while away from your home Wi-Fi, see **[REMOTE_ACCESS.md](REMOTE_ACCESS.md)** to pick the method that fits your network (Tailscale, Cloudflare Tunnel, DDNS + Reverse Proxy, or a Cloud VPS WireGuard relay).

---

## Running Backend Unit Tests

```bash
python3 -m unittest discover -s server/tests -p "test_*.py" -v
```
