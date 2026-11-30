# Remote Access & Cloud VPS Guide

You have **two completely different ways** to make your Nest Secure Resurrection setup reachable from your **Android or iOS phone** anywhere in the world:

1. **Run the server at home on your LAN** (Recommended — 100% private Weave traffic, works locally if ISP drops, Apple HomeKit supported) and add a secure remote-access path for your phone away from home.
2. **Run the entire server directly on a Cloud VPS** (zero home server hardware needed — Nest Guard connects outbound to your VPS over the internet, just like it originally connected to Google's cloud).

> [!CAUTION]
> **NEVER expose raw HTTP port `8420` directly to the public internet.**
> Without TLS (HTTPS) or a VPN tunnel, your API Bearer Token and arm/disarm traffic would travel in plaintext.

---

## Reaching a Local Home Server Away from Home (Easy Setup or Classic Mode A)

If you run the server **at home on your LAN** (zero Weave ports exposed to the internet, \$0/mo, stays live on LAN even if your ISP drops), pick **one** of these ways to connect your **Android or iOS phone** remotely:

> **Apple HomeKit note:** If you use the local **Apple HomeKit** bridge and have an **Apple TV** or **HomePod / HomePod mini** on your home Wi-Fi, remote access and Critical Alarm alerts inside Apple's **Home** app work automatically over iCloud — no VPN or reverse proxy required. Without an Apple Home Hub, use one of the options below with our native **iOS** or **Android** app.

> **Generating a 1-Scan Remote QR:** The easiest way to configure your phone with your Tailscale or HTTPS URL is right inside the **Guided Web Setup Portal** (`http://<HOME_SERVER_IP>:8420` → **Phone QR**): type your remote URL into **Server URL**, click **Update QR Code**, and scan it from the Android or iOS app! (Terminal equivalents for both Easy Setup and Classic are also shown below.)

### Option 1: Tailscale VPN (Recommended — Easiest & Safest)
**Best for:** Almost everyone. Zero open router ports, works behind CGNAT, end-to-end WireGuard encryption, free for personal use.

1. Create a free account at [tailscale.com](https://tailscale.com).
2. Install Tailscale on your **home Linux server**:
   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   sudo tailscale up
   tailscale ip -4   # prints a 100.x.y.z address
   ```
3. Install the **Tailscale** app on your **Android phone or iPhone** and sign in to the same account.
4. Generate a 1-scan QR with your Tailscale IP (via the browser Setup Portal **Phone QR** card, or in the terminal):
   ```bash
   # Easy Setup (Docker Compose, run inside your install directory):
   docker compose exec app python3 /opt/nest-guard-enrollment/owner-service-v2/nsr_pair_qr.py --url http://100.x.y.z:8420

   # Classic (server/setup.sh):
   sudo python3 /opt/nest-guard-owner-service/nsr_pair_qr.py --url http://100.x.y.z:8420
   ```
   Scan the QR in the Android or iOS app (or enter **Server address:** `http://100.x.y.z:8420` and your **Access key** manually).

---

### Option 2: Cloudflare Tunnel (Zero Open Ports + Automatic HTTPS)
**Best for:** Always-on public HTTPS URL without running a VPN on your phone, even behind CGNAT.

1. Log in to **Cloudflare Zero Trust → Networks → Tunnels → Create a tunnel** (`cloudflared`).
2. Install `cloudflared` on your home Linux server using the command Cloudflare displays.
3. Add a **Public Hostname** route:
   - **Domain:** `alarm.yourdomain.com`
   - **Service:** `HTTP` → `127.0.0.1:8420`
4. Open the Web Setup Portal → **Phone QR**, enter `https://alarm.yourdomain.com`, and scan the QR in your Android or iOS app (or run `nsr_pair_qr.py --url https://alarm.yourdomain.com`).

---

### Option 3: DDNS + Reverse Proxy (Caddy / Traefik / Nginx) + Let's Encrypt
**Best for:** Home ISPs that give you a public IPv4 address (not CGNAT) and allow forwarding TCP port `443`.

1. Point a Dynamic DNS hostname (DuckDNS, No-IP, or Cloudflare DDNS) to your home public IP.
2. Forward **TCP ports `80` and `443`** on your router to your home Linux server.
3. Run **Caddy**:
   ```caddyfile
   alarm.yourdomain.com {
       reverse_proxy 127.0.0.1:8420 {
           flush_interval -1
       }
   }
   ```
   *(For Nginx, set `proxy_buffering off; proxy_cache off; proxy_read_timeout 3600s;` on `/api/v1/events`.)*
4. Bind the raw HTTP API to localhost only:
   - **Easy Setup (Docker Compose):** Set `NSR_API_BIND=127.0.0.1` in `.env` and run `docker compose up -d`.
   - **Classic (`server/setup.sh`):** Set `NSR_API_HOST=127.0.0.1` in `/etc/nest-secure-resurrection.env` and run `sudo systemctl restart nest-guard-api.service`.

---

### Option 4: VPS as a WireGuard Reverse Proxy (Keep Weave Local, Relay HTTPS Only)
**Best for:** Users behind **CGNAT** who want Weave to stay 100% LAN-only on a home server while using a small VPS solely to relay HTTPS to the phone.

1. Connect your home server (`10.8.0.2`) and VPS (`10.8.0.1`) with WireGuard (`PersistentKeepalive = 25` on the home side).
2. Run **Caddy** on the VPS forwarding `https://alarm.yourdomain.com` → `10.8.0.2:8420` (with `flush_interval -1`).

---

## Direct Cloud VPS (Zero Home Server Hardware)

Because `service-config.weave` tells Nest Guard which Directory host & port to connect to — and Directory tells Guard the Gateway & Pairing host & ports — you can run the entire stack directly on a single **\$3–\$5/month Linux VPS** with **1 public IPv4 address**:

```text
[Nest Guard on Home Wi-Fi] ──Outbound TCP 11095-11097──▶ [Cloud VPS (Docker OpenWeave + API + Caddy HTTPS)]
                                                                                ▲
[Android / iOS App Anywhere] ──────────────HTTPS (443)──────────────────────────┘
```

### Direct Cloud VPS Setup Steps
1. Put your Nest Guard on your home Wi-Fi (using the Android/iOS app's Bluetooth Wi-Fi Setup or `python3 server/enrollment/guard_ble_provision.py` on a laptop/Mac near Guard) and note your `NSR_GUARD_NODE_ID` and `NSR_FABRIC_ID`.
2. On your Cloud VPS (Ubuntu/Debian/Fedora with a domain like `alarm.yourdomain.com` pointed at the VPS IP):
   - Open firewall ports **`11095`, `11096`, `11097` (TCP & UDP)** and **`80`, `443` (TCP)**.
   - Run `sudo ./server/setup.sh` and select **Option 2 (Direct Cloud VPS)**.
     - This binds Directory on `0.0.0.0:11095`, Gateway on `0.0.0.0:11096`, Pairing on `0.0.0.0:11097`, pins `WYSE_ALLOWED_GUARD_NODE_ID` strictly to your Guard, and keeps the HTTP API bound to `127.0.0.1:8420`.
3. Put **Caddy** in front of `127.0.0.1:8420` for automatic Let's Encrypt HTTPS:
   ```caddyfile
   alarm.yourdomain.com {
       reverse_proxy 127.0.0.1:8420 {
           flush_interval -1
       }
   }
   ```
4. Issue a one-time pairing token on the VPS:
   ```bash
   sudo bash -c 'set -a; source /etc/nest-secure-resurrection.env; set +a; \
     python3 /opt/nest-guard-enrollment/enrollment.py \
       --database /var/lib/nest-guard-controller/owner-service-v2/accounts/accounts.sqlite \
       issue --node "$NSR_GUARD_NODE_ID" --fabric "$NSR_FABRIC_ID" \
       --service 18b4300100000001 --account "$NSR_ACCOUNT_ID" --token-file /tmp/pairing-token.txt'
   ```
5. Copy `/var/lib/nest-guard-controller/service-identity-v2/service-config.weave` and `/tmp/pairing-token.txt` to your laptop near Nest Guard, and run **one-time BLE enrollment**:
   ```bash
   python3 server/enrollment/guard_ble_provision.py \
     --register-service \
     --service-config service-config.weave \
     --pairing-token pairing-token.txt \
     --account-id my-home
   ```
6. Nest Guard immediately connects outbound to your VPS! Pair any Nest Detects directly from the Android or iOS app (or the `/setup` Web Setup Portal — `detect_enroll.py` runs over Guard's Weave Tunnel automatically).

**Trade-offs of Direct Cloud VPS:**
- **Pros:** Zero home server box, no home router port-forwarding, works behind CGNAT, instant public HTTPS for your phone.
- **Cons:** Costs ~\$3–\$5/month; Weave ports `11095–11097` are reachable on the public internet (protected by mutual CASE certs + `WYSE_ALLOWED_GUARD_NODE_ID`); Apple HomeKit is not available (requires local LAN mDNS); app loses contact if your home ISP goes down (though Guard & Detects still sound the physical siren locally over Thread).

---

## Security Checklist

- [ ] **TLS or VPN only:** Never expose unencrypted HTTP `8420` to the public internet.
- [ ] **Keep `api-token` private:** Treat `./data/owner-service-v2/accounts/api-token` (Easy Setup) or `/var/lib/nest-guard-controller/owner-service-v2/accounts/api-token` (Classic) like a master house key.
- [ ] **Home Server mode:** Keep Weave ports `11095–11097` (Easy Setup) or `11095` (Classic) LAN-only — never port-forward Weave ports from your home router.
- [ ] **Direct VPS mode:** Ensure `NSR_GUARD_NODE_ID` is set in `/etc/nest-secure-resurrection.env` so `WYSE_ALLOWED_GUARD_NODE_ID` restricts Weave access strictly to your Guard.
