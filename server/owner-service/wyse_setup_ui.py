#!/usr/bin/env python3
"""Self-hosted Web Setup & Pairing Portal served at `GET /` and `GET /setup`.

Security model:
- The HTML page itself is static and exposes ZERO secrets or device telemetry
  until the user unlocks it with their API Bearer token (either pasted into the
  page or passed client-side via `#token=...` URL fragment, which is never sent
  over HTTP and immediately scrubbed from the browser address bar).
- QR SVGs are generated server-side via authenticated `POST /api/v1/pairing-qr`
  using `nsr_pair_qr.render_svg_qr`, so zero third-party CDNs are required.
"""

from __future__ import annotations

SETUP_PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nest Secure Resurrection — Setup & Pairing</title>
<style>
  :root {
    --bg: #f4f6f8; --card: #ffffff; --ink: #111827; --muted: #6b7280;
    --accent: #00879b; --ok: #15803d; --warn: #b45309; --err: #b91c1c; --line: #e5e7eb;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1419; --card: #1a2129; --ink: #f3f4f6; --muted: #9ca3af;
      --accent: #22b8cf; --ok: #4ade80; --warn: #fbbf24; --err: #f87171; --line: #2d3744;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--ink); }
  .wrap { max-width: 760px; margin: 0 auto; padding: 24px 16px 56px; }
  h1 { font-size: 24px; margin: 0 0 6px; }
  h2 { font-size: 17px; margin: 0 0 12px; }
  p.sub { color: var(--muted); margin: 0 0 20px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 16px; padding: 18px 20px; margin-bottom: 16px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: var(--line); }
  .pill.ok { background: rgba(21,128,61,.16); color: var(--ok); }
  .pill.warn { background: rgba(180,83,9,.16); color: var(--warn); }
  .pill.err { background: rgba(185,28,28,.16); color: var(--err); }
  label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin: 10px 0 4px; }
  input, select { width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--line); background: var(--bg); color: var(--ink); font-size: 14px; }
  button { cursor: pointer; border: 0; border-radius: 10px; padding: 10px 16px; font-size: 14px; font-weight: 600; background: var(--accent); color: #fff; }
  button.sec { background: transparent; color: var(--accent); border: 1px solid var(--accent); }
  button:disabled { opacity: .5; cursor: default; }
  .qr-box { display: flex; flex-direction: column; align-items: center; gap: 12px; padding: 16px; background: #fff; border-radius: 14px; max-width: 280px; margin: 12px auto; border: 1px solid var(--line); }
  .qr-box svg { width: 220px; height: 220px; display: block; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; word-break: break-all; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .hidden { display: none; }
  .msg { margin-top: 10px; font-size: 13px; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <h1>Nest Secure Resurrection</h1>
  <p class="sub">Local Setup &amp; Pairing Console — zero cloud, 100% self-hosted.</p>

  <div class="card">
    <div class="row" style="justify-content:space-between">
      <h2 style="margin:0">1. Server &amp; Nest Guard Status</h2>
      <span id="healthPill" class="pill">Checking…</span>
    </div>
    <p id="healthDetail" class="msg">Connecting to local API…</p>
  </div>

  <div id="unlockCard" class="card">
    <h2>2. Unlock Setup Console</h2>
    <p class="sub" style="margin-bottom:10px">Paste your API Bearer token from <code>/var/lib/nest-guard-controller/owner-service-v2/accounts/api-token</code> (or open the one-click link printed by <code>setup.sh</code>).</p>
    <label for="tokenInput">API Bearer Token</label>
    <input id="tokenInput" type="password" placeholder="64-character hex token" autocomplete="off">
    <div class="row" style="margin-top:12px">
      <button id="unlockBtn">Unlock &amp; Generate Pairing QR</button>
    </div>
    <p id="unlockMsg" class="msg"></p>
  </div>

  <div id="authedArea" class="hidden">
    <div class="card">
      <h2>2. Scan to Connect iPhone &amp; Android App</h2>
      <p class="sub" style="margin-bottom:10px">Open the <strong>Nest Guard</strong> app on iOS or Android → tap <strong>Scan Server QR Code</strong>. Your server address and access key will fill in automatically.</p>
      <div class="grid2">
        <div>
          <label for="pairUrl">Server URL (LAN, Tailscale, or HTTPS)</label>
          <input id="pairUrl" type="url" placeholder="http://192.168.1.50:8420">
        </div>
        <div>
          <label for="pairName">Home Name</label>
          <input id="pairName" type="text" value="Home">
        </div>
      </div>
      <div class="row" style="margin-top:10px">
        <button id="refreshQrBtn" class="sec">Update QR Code</button>
        <button id="copyTokenBtn" class="sec">Copy API Token</button>
      </div>
      <div id="appQrBox" class="qr-box"><span>Loading QR…</span></div>
      <p id="pairUriText" class="msg mono" style="text-align:center"></p>
    </div>

    <div class="card">
      <h2>3. Pair a Nest Detect Sensor</h2>
      <p class="sub" style="margin-bottom:10px">Factory-reset or pull the battery tab on Nest Detect until its ring pulses blue, keep it near Nest Guard, and enter its 6-character Entry Key.</p>
      <div class="grid2">
        <div>
          <label for="detCode">6-Character Entry Key</label>
          <input id="detCode" type="text" maxlength="8" placeholder="ABC123" style="text-transform:uppercase">
        </div>
        <div>
          <label for="detPlace">Placement</label>
          <select id="detPlace">
            <option value="DOOR">Door</option>
            <option value="WINDOW">Window</option>
            <option value="WALL">Wall (Motion Only)</option>
          </select>
        </div>
        <div>
          <label for="detRoom">Room</label>
          <input id="detRoom" type="text" value="Entryway">
        </div>
        <div>
          <label for="detLabel">Sensor Name</label>
          <input id="detLabel" type="text" value="Front Door">
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <button id="pairDetBtn">Pair Nest Detect</button>
      </div>
      <p id="pairDetMsg" class="msg"></p>
    </div>

    <div id="homekitCard" class="card hidden">
      <h2>4. Apple HomeKit (Apple Home)</h2>
      <p id="hkDetail" class="msg"></p>
      <div id="hkQrBox" class="qr-box hidden"></div>
      <p id="hkPinText" class="mono" style="text-align:center;font-size:18px;font-weight:700"></p>
    </div>
  </div>
</div>

<script>
let apiToken = "";

async function loadHealth() {
  const pill = document.getElementById("healthPill");
  const detail = document.getElementById("healthDetail");
  try {
    const r = await fetch("/api/v1/health");
    const j = await r.json();
    if (j.ok && j.guard_connected) {
      pill.className = "pill ok"; pill.textContent = "Guard Online";
      detail.textContent = (j.product || "Nest Guard") + " is connected and healthy.";
    } else if (j.ok) {
      pill.className = "pill warn"; pill.textContent = "Server Ready · Waiting for Guard";
      detail.textContent = "Local API is running. Enroll Nest Guard if you haven't already.";
    } else {
      pill.className = "pill err"; pill.textContent = "Error";
      detail.textContent = "API returned an unhealthy status.";
    }
  } catch (e) {
    pill.className = "pill err"; pill.textContent = "Unreachable";
    detail.textContent = String(e);
  }
}

async function authed(path, opts = {}) {
  const headers = Object.assign({ "Authorization": "Bearer " + apiToken }, opts.headers || {});
  const r = await fetch(path, Object.assign({}, opts, { headers }));
  const text = await r.text();
  let data = {};
  try { data = JSON.parse(text); } catch (_) {}
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

async function renderAppQr() {
  const url = document.getElementById("pairUrl").value.trim() || window.location.origin;
  const name = document.getElementById("pairName").value.trim() || "Home";
  const box = document.getElementById("appQrBox");
  const uriEl = document.getElementById("pairUriText");
  box.innerHTML = "<span>Generating…</span>";
  try {
    const res = await authed("/api/v1/pairing-qr", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, home_name: name })
    });
    box.innerHTML = res.svg;
    uriEl.textContent = url + " (" + name + ")";
  } catch (e) {
    box.innerHTML = "<span>" + e.message + "</span>";
  }
}

async function loadHomeKit() {
  try {
    const hk = await authed("/api/v1/homekit/status");
    const card = document.getElementById("homekitCard");
    card.classList.remove("hidden");
    const detail = document.getElementById("hkDetail");
    const box = document.getElementById("hkQrBox");
    const pin = document.getElementById("hkPinText");
    if (!hk.enabled) {
      detail.textContent = "Apple HomeKit bridge is disabled. Set NSR_HOMEKIT_ENABLED=1 in /etc/nest-secure-resurrection.env to enable.";
      box.classList.add("hidden");
      pin.textContent = "";
      return;
    }
    detail.textContent = hk.paired
      ? "Paired with Apple Home (" + (hk.accessories || []).length + " accessories)."
      : "Ready to pair in Apple Home → + → Add Accessory → More options → " + hk.bridge_name;
    if (hk.setup_code) pin.textContent = "HomeKit Code: " + hk.setup_code;
    if (hk.setup_uri) {
      const qr = await authed("/api/v1/pairing-qr", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_uri: hk.setup_uri })
      });
      box.innerHTML = qr.svg;
      box.classList.remove("hidden");
    }
  } catch (_) {}
}

async function unlockWithToken(tok) {
  const msg = document.getElementById("unlockMsg");
  apiToken = (tok || "").trim();
  if (!apiToken) { msg.textContent = "Enter your API token first."; return; }
  msg.textContent = "Verifying token…";
  try {
    const st = await authed("/api/v1/status");
    document.getElementById("unlockCard").classList.add("hidden");
    document.getElementById("authedArea").classList.remove("hidden");
    document.getElementById("pairUrl").value = window.location.origin;
    if (st && st.settings && st.settings.guard_label) {
      document.getElementById("pairName").value = "Home";
    }
    await renderAppQr();
    await loadHomeKit();
  } catch (e) {
    apiToken = "";
    msg.textContent = "Unlock failed: " + e.message;
  }
}

document.getElementById("unlockBtn").onclick = () => unlockWithToken(document.getElementById("tokenInput").value);
document.getElementById("refreshQrBtn").onclick = renderAppQr;
document.getElementById("copyTokenBtn").onclick = async () => {
  try { await navigator.clipboard.writeText(apiToken); document.getElementById("copyTokenBtn").textContent = "Copied!"; setTimeout(() => document.getElementById("copyTokenBtn").textContent = "Copy API Token", 1800); } catch (_) {}
};
document.getElementById("pairDetBtn").onclick = async () => {
  const btn = document.getElementById("pairDetBtn");
  const msg = document.getElementById("pairDetMsg");
  const code = document.getElementById("detCode").value.trim().toUpperCase();
  if (code.length < 6) { msg.textContent = "Enter the 6-character Entry Key."; return; }
  btn.disabled = true; msg.textContent = "Pairing Nest Detect over Thread (up to 60s)…";
  try {
    const res = await authed("/api/v1/detects/pair", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        setup_code: code,
        placement: document.getElementById("detPlace").value,
        where_id: 0,
        where_label: document.getElementById("detRoom").value.trim() || "Entryway",
        fixture_label: document.getElementById("detLabel").value.trim() || "Door Sensor"
      })
    });
    msg.textContent = res.paired ? ("Paired! Node ID: " + (res.detect && res.detect.node_id)) : (res.error || "Pairing failed.");
  } catch (e) {
    msg.textContent = "Pairing error: " + e.message;
  } finally {
    btn.disabled = false;
  }
};

loadHealth();
// Auto-unlock if opened from setup.sh's client-side #token=... fragment, then scrub URL bar
if (window.location.hash && window.location.hash.includes("token=")) {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const fragTok = params.get("token");
  if (fragTok) {
    history.replaceState(null, "", window.location.pathname);
    unlockWithToken(fragTok);
  }
}
</script>
</body>
</html>
"""
