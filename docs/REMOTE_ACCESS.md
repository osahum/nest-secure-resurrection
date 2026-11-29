# Remote Access Guide (Reaching Your Home Server from Your Phone)

On your home Wi-Fi, the Android app talks directly to `http://<HOME_SERVER_IP>:8420`.
To control your alarm and receive instant alerts **while away from home** (on cellular data or other Wi-Fi), your phone needs a **secure, encrypted path** back to your home server.

> [!CAUTION]
> **NEVER port-forward raw HTTP port `8420` directly to the public internet.**
> Without TLS (HTTPS) or a VPN tunnel, your API Bearer Token and arm/disarm traffic would travel in plaintext.

---

## First: Home Server vs. Cloud VPS — What Do You Need?

- **You ALWAYS need a small Linux machine on your home LAN** (Raspberry Pi, Dell Wyse thin client, mini-PC, NAS VM) because Nest Guard speaks OpenWeave directly to local LAN IPs on port `11095`.
- **A Cloud VPS (\$3–\$5/month) is optional.** You do *not* need a VPS if you use **Tailscale**, **Cloudflare Tunnel**, or **DDNS + Router Port 443**. A VPS is mainly useful if your home ISP uses **CGNAT** (no public IPv4 address) and you prefer a self-hosted tunnel over Tailscale or Cloudflare.

Choose **one** of the four options below.

---

## Option 1: Tailscale VPN (Recommended — Easiest & Safest)

**Best for:** Almost everyone. Zero open router ports, works behind CGNAT, end-to-end WireGuard encryption, free for personal use.

1. Create a free account at [tailscale.com](https://tailscale.com).
2. Install Tailscale on your **home Linux server**:
   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   sudo tailscale up
   tailscale ip -4   # prints a 100.x.y.z address
   ```
3. Install the **Tailscale** app from Google Play on your **Android phone** and sign in to the same account.
4. In the **Nest Secure Resurrection** Android app → **Settings → Home Hub connection**:
   - **Server address:** `http://100.x.y.z:8420` (your home server's Tailscale IP)
   - **Access key:** your API Bearer Token.

**Pros:** Nothing exposed to the public internet at all; takes 5 minutes; works everywhere.
**Cons:** Tailscale must stay enabled on your phone when away from home.

---

## Option 2: Cloudflare Tunnel (Zero Open Ports + Automatic HTTPS)

**Best for:** Always-on public HTTPS URL without running a VPN on your phone, even behind CGNAT.

**Requirements:** A domain name (~$5–$10/year) using Cloudflare's free DNS plan.

1. Log in to **Cloudflare Zero Trust → Networks → Tunnels → Create a tunnel** (`cloudflared`).
2. Install `cloudflared` on your home Linux server using the one-line command Cloudflare displays.
3. Add a **Public Hostname** route in the Cloudflare dashboard:
   - **Subdomain / Domain:** `alarm.yourdomain.com`
   - **Service Type:** `HTTP`
   - **URL:** `127.0.0.1:8420`
4. In the Android app → **Settings → Home Hub connection**:
   - **Server address:** `https://alarm.yourdomain.com`
   - **Access key:** your API Bearer Token.

**Note on SSE (Live Events):** Cloudflare Tunnels support Server-Sent Events (`/api/v1/events`). Keep your API Bearer Token long and private (the default generated token is 256-bit random hex).

---

## Option 3: DDNS + Reverse Proxy (Caddy / Traefik / Nginx) + Let's Encrypt

**Best for:** Home internet connections with a **public IPv4 address** (not behind CGNAT) where you can forward TCP port `443` on your router.

1. Set up a free Dynamic DNS hostname (e.g., DuckDNS, No-IP, or Cloudflare DDNS) pointing to your home public IP.
2. Forward **TCP port `80` and `443`** on your router to your home Linux server.
3. Run **Caddy** (automatic Let's Encrypt HTTPS certificates) with this `Caddyfile`:
   ```caddyfile
   alarm.yourdomain.com {
       reverse_proxy 127.0.0.1:8420 {
           # Critical for live SSE event streaming: disable response buffering
           flush_interval -1
       }
   }
   ```
   *(If using **Nginx**, set `proxy_buffering off; proxy_cache off; proxy_read_timeout 3600s;` on the `/api/v1/events` location. If using **Traefik**, streaming works out of the box.)*
4. Set `NSR_API_HOST=127.0.0.1` in `/etc/nest-secure-resurrection.env` and restart `nest-guard-api.service` so port `8420` is only reachable via HTTPS through the reverse proxy.
5. In the Android app, enter `https://alarm.yourdomain.com` and your API Bearer Token.

---

## Option 4: Cloud VPS + WireGuard / FRP Reverse Tunnel

**Best for:** Users behind **CGNAT** who want a public HTTPS endpoint without relying on Tailscale or Cloudflare.

### Architecture
```text
[Android App] ──HTTPS (443)──▶ [Cloud VPS (Caddy + WireGuard)]
                                        │
                              WireGuard Tunnel (10.8.0.x)
                                        ▼
                       [Home Linux Server (port 8420)]
```

### Summary of Steps
1. Rent a minimal Linux VPS (1 vCPU / 512 MB–1 GB RAM, ~\$3–\$5/month) with a public IPv4 address and point a domain (`alarm.yourdomain.com`) to the VPS IP.
2. Create a point-to-point **WireGuard** tunnel between the VPS (`10.8.0.1`) and your home server (`10.8.0.2`), with `PersistentKeepalive = 25` on the home server so it punches out through CGNAT.
3. On your home server, bind `nest-guard-api` to the WireGuard IP (`NSR_API_HOST=10.8.0.2` or `0.0.0.0` firewalled to LAN + `wg0`).
4. On the VPS, run **Caddy** with automatic HTTPS:
   ```caddyfile
   alarm.yourdomain.com {
       reverse_proxy 10.8.0.2:8420 {
           flush_interval -1
       }
   }
   ```
5. In the Android app, enter `https://alarm.yourdomain.com` and your API Bearer Token.

---

## Security Checklist for Remote Access

- [ ] **TLS or VPN only:** Never expose unencrypted HTTP `8420` to the internet.
- [ ] **Keep `api-token` secret:** Treat `/var/lib/nest-guard-controller/owner-service-v2/accounts/api-token` like a master house key.
- [ ] **Keep Weave port `11095` LAN-only:** Never port-forward `11095` from your router; only your Nest Guard on your home LAN needs it.
- [ ] **Consider CrowdSec / Fail2Ban** if exposing an HTTPS reverse proxy on port `443`.
- [ ] **Enable Background Monitoring** in the Android app so the SSE connection stays alive for alarm/pre-alarm alerts.
