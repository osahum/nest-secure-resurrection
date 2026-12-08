#!/usr/bin/env python3
"""Self-hosted Web Setup & Pairing Portal served at `GET /` and `GET /setup`.

Security model:
- The HTML page itself is static and exposes ZERO secrets or device telemetry
  until the user unlocks it with their API Bearer token (either pasted into the
  page or passed client-side via `#token=...` URL fragment, which is never sent
  over HTTP and immediately scrubbed from the browser address bar).
- Every setup action (`/api/v1/setup/*`, see `nsr_setup.py`) requires that token.
- QR SVGs are generated server-side via authenticated `POST /api/v1/pairing-qr`
  using `nsr_pair_qr.render_svg_qr`, so zero third-party CDNs are required.

Features:
- Guided 4-Step Setup Wizard:
    1. Find & Pair Guard (LAN auto-scan + built-in Web Bluetooth Wi-Fi Setup modal)
    2. Set Master Passcode & Auto-Detected Timezone
    3. Add Nest Detect Sensors (Optional)
    4. Connect Your Phone (1-scan QR + APK/IPA links) & Apple HomeKit
- Live Home Dashboard Mode once Guard is paired (Guard overview, Detect pills,
  quick jumps to Phone QR, Add Sensor, Apple HomeKit, Re-run Wizard, Diagnostics).
- Troubleshooting & Diagnostics Drawer (5-step health chain + live sanitized logs
  from `GET /api/v1/setup/logs` + 1-click Copy diagnostics).
"""

from __future__ import annotations

SETUP_PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nest Secure Resurrection — Setup</title>
<style>
  :root {
    --bg: #f3f6f4;
    --card: #ffffff;
    --card-soft: #f8faf9;
    --ink: #162224;
    --muted: #5a6a6e;
    --accent: #007d8c;
    --accent-hover: #006673;
    --btn-bg: #007d8c;
    --btn-hover: #006673;
    --accent-soft: rgba(0, 125, 140, 0.10);
    --ok: #15803d;
    --ok-soft: rgba(21, 128, 61, 0.12);
    --warn: #b45309;
    --warn-soft: rgba(180, 83, 9, 0.12);
    --err: #b91c1c;
    --err-soft: rgba(185, 28, 28, 0.12);
    --blue: #1d4ed8;
    --blue-soft: rgba(37, 99, 235, 0.10);
    --line: #e1e8e5;
    --shadow: 0 2px 12px rgba(16, 34, 36, 0.05);
    --radius: 16px;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1517;
      --card: #182125;
      --card-soft: #1e292e;
      --ink: #f1f5f4;
      --muted: #98a9ad;
      --accent: #22b8cf;
      --accent-hover: #3bc9db;
      --btn-bg: #0b8a9b;
      --btn-hover: #0d9eb1;
      --accent-soft: rgba(34, 184, 207, 0.14);
      --ok: #4ade80;
      --ok-soft: rgba(74, 222, 128, 0.14);
      --warn: #fbbf24;
      --warn-soft: rgba(251, 191, 36, 0.14);
      --err: #f87171;
      --err-soft: rgba(248, 113, 113, 0.14);
      --blue: #60a5fa;
      --blue-soft: rgba(96, 165, 250, 0.14);
      --line: #2a373d;
      --shadow: 0 4px 16px rgba(0, 0, 0, 0.30);
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    background: var(--bg);
    color: var(--ink);
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 860px; margin: 0 auto; padding: 24px 18px 64px; }

  /* Header */
  .topbar {
    display: flex; align-items: center; justify-content: space-between;
    gap: 14px; flex-wrap: wrap; margin-bottom: 20px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand-icon { width: 42px; height: 42px; flex-shrink: 0; }
  h1 { font-size: 22px; line-height: 1.2; margin: 0; letter-spacing: -0.01em; }
  .brand-sub { font-size: 13px; color: var(--muted); margin: 2px 0 0; }
  .topbar-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  /* Typography & Cards */
  h2 { font-size: 18px; margin: 0 0 8px; letter-spacing: -0.01em; }
  h3 { font-size: 15px; margin: 0 0 8px; }
  p.sub { color: var(--muted); margin: 0 0 14px; font-size: 14px; }
  .card {
    background: var(--card); border: 1px solid var(--line);
    border-radius: var(--radius); padding: 20px 22px; margin-bottom: 16px;
    box-shadow: var(--shadow);
  }
  .card-soft {
    background: var(--card-soft); border: 1px solid var(--line);
    border-radius: 12px; padding: 14px 16px;
  }

  /* Layout helpers */
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .between { justify-content: space-between; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; }
  .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
  .hidden { display: none !important; }
  .mt8 { margin-top: 8px; }
  .mt12 { margin-top: 12px; }
  .mt16 { margin-top: 16px; }

  /* Pills & Badges */
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 5px 11px; border-radius: 999px; font-size: 12px; font-weight: 600;
    background: var(--line); color: var(--ink); white-space: nowrap;
  }
  .pill.ok { background: var(--ok-soft); color: var(--ok); }
  .pill.warn { background: var(--warn-soft); color: var(--warn); }
  .pill.err { background: var(--err-soft); color: var(--err); }
  .pill.blue { background: var(--blue-soft); color: var(--blue); }
  .pill.accent { background: var(--accent-soft); color: var(--accent); }
  .pdot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; }

  /* Form controls & Buttons */
  label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin: 10px 0 5px; }
  input, select {
    width: 100%; padding: 10px 12px; border-radius: 10px;
    border: 1px solid var(--line); background: var(--card-soft); color: var(--ink);
    font-size: 14px; font-family: inherit; transition: border-color .15s, box-shadow .15s;
  }
  input:focus, select:focus {
    outline: none; border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }
  button, a.btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    cursor: pointer; border: 0; border-radius: 10px; padding: 10px 16px;
    font-size: 14px; font-weight: 600; font-family: inherit; text-decoration: none;
    background: var(--btn-bg); color: #fff; transition: background .15s, transform .05s;
  }
  button:hover, a.btn:hover { background: var(--btn-hover); }
  button:active, a.btn:active { transform: translateY(1px); }
  button.sec, a.btn.sec {
    background: transparent; color: var(--accent); border: 1px solid var(--accent);
  }
  button.sec:hover, a.btn.sec:hover { background: var(--accent-soft); }
  button.ghost, a.btn.ghost {
    background: var(--card-soft); color: var(--ink); border: 1px solid var(--line);
  }
  button.ghost:hover, a.btn.ghost:hover { border-color: var(--accent); color: var(--accent); }
  button.ble-cta {
    background: #2563eb; color: #fff;
  }
  button.ble-cta:hover { background: #1d4ed8; }
  button.sm, a.btn.sm { padding: 7px 12px; font-size: 13px; border-radius: 8px; }
  button.link { background: transparent; color: var(--accent); padding: 0; font-weight: 600; }
  button.link:hover { background: transparent; text-decoration: underline; }
  button:disabled { opacity: 0.5; cursor: default; transform: none; }

  .msg { margin-top: 10px; font-size: 13px; color: var(--muted); }
  .msg.err { color: var(--err); font-weight: 500; }
  .msg.ok { color: var(--ok); font-weight: 500; }
  .hint { font-size: 12px; color: var(--muted); margin: 5px 0 0; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; word-break: break-all; }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px; background: var(--card-soft); border: 1px solid var(--line);
    border-radius: 6px; padding: 2px 6px; overflow-wrap: anywhere;
  }

  /* 4-Step Stepper */
  .stepper-card { padding: 14px 18px; }
  .stepper {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px;
  }
  .step-tab {
    display: flex; align-items: center; gap: 9px; text-align: left;
    padding: 9px 11px; border-radius: 12px; border: 1px solid var(--line);
    background: var(--card-soft); color: var(--muted); font-weight: 600; font-size: 13px;
    cursor: pointer; transition: all .15s;
  }
  .step-tab:hover { border-color: var(--accent); color: var(--ink); background: var(--card); }
  .step-tab.active {
    background: var(--accent-soft); border-color: var(--accent); color: var(--ink);
  }
  .step-tab.done .step-num { background: var(--ok); color: #fff; border-color: var(--ok); }
  .step-tab.active .step-num { background: var(--accent); color: #fff; border-color: var(--accent); }
  .step-num {
    width: 24px; height: 24px; border-radius: 50%; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    font-size: 12px; font-weight: 700; border: 1.5px solid var(--line);
    background: var(--card); color: var(--muted);
  }
  .step-lbl { line-height: 1.2; }
  .step-lbl small { display: block; font-size: 11px; font-weight: 500; color: var(--muted); }
  @media (max-width: 680px) {
    .stepper { grid-template-columns: repeat(2, 1fr); }
  }

  /* Visual Callouts & Hardware Hints */
  .ble-banner {
    display: flex; align-items: center; justify-content: space-between;
    gap: 14px; flex-wrap: wrap;
    padding: 14px 16px; border-radius: 14px; margin-bottom: 16px;
    background: var(--blue-soft); border: 1px solid rgba(37, 99, 235, 0.25);
  }
  .ble-banner-left { display: flex; align-items: center; gap: 12px; flex: 1; min-width: 220px; }
  .ble-banner strong { display: block; font-size: 14px; color: var(--ink); }
  .ble-banner span { display: block; font-size: 12.5px; color: var(--muted); }
  @keyframes pulseRing {
    0%, 100% { opacity: 0.45; transform: scale(0.96); }
    50% { opacity: 1; transform: scale(1.04); }
  }
  .pulse-svg { animation: pulseRing 2.2s ease-in-out infinite; transform-origin: center; }

  .hw-guide {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
    gap: 12px; margin-bottom: 16px;
  }
  .hw-card {
    display: flex; align-items: center; gap: 12px;
    padding: 12px 14px; border-radius: 12px;
    background: var(--card-soft); border: 1px solid var(--line);
  }
  .hw-card svg { width: 54px; height: 54px; flex-shrink: 0; }
  .hw-card > div > strong { display: block; font-size: 13px; margin-bottom: 2px; }
  .hw-card p { margin: 0; font-size: 12px; color: var(--muted); line-height: 1.4; }
  .hw-card p strong { color: var(--ink); }

  /* Health Chain */
  .chain { list-style: none; margin: 0; padding: 0; }
  .chain li {
    display: grid; grid-template-columns: 26px 1fr; gap: 10px;
    padding: 9px 0; border-top: 1px solid var(--line);
  }
  .chain li:first-child { border-top: 0; padding-top: 2px; }
  .dot {
    width: 22px; height: 22px; border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    font-size: 12px; font-weight: 700; color: #fff; background: var(--line); margin-top: 1px;
  }
  .dot.ok { background: var(--ok); }
  .dot.todo { background: var(--warn); }
  .dot.fail { background: var(--err); }
  .dot.idle { background: var(--line); color: var(--muted); }
  .chain .lbl { font-weight: 600; font-size: 14px; }
  .chain .det { font-size: 12.5px; color: var(--muted); overflow-wrap: anywhere; }
  .chain .fix { font-size: 12.5px; color: var(--warn); margin-top: 3px; overflow-wrap: anywhere; }

  /* Progress list */
  .progress { margin-top: 12px; font-size: 13px; }
  .progress div { padding: 3px 0; color: var(--muted); }
  .progress div.done { color: var(--ok); font-weight: 500; }
  .progress div.now { color: var(--ink); font-weight: 600; }
  .progress div.bad { color: var(--err); font-weight: 600; }

  /* Success banner */
  .ok-banner {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; flex-wrap: wrap;
    padding: 14px 16px; border-radius: 12px;
    background: var(--ok-soft); border: 1px solid rgba(21, 128, 61, 0.25);
    color: var(--ink);
  }
  .ok-banner strong { color: var(--ok); }

  /* Dashboard Hero */
  .dash-hero {
    display: flex; align-items: center; gap: 20px; flex-wrap: wrap;
  }
  .guard-ring-wrap { width: 92px; height: 92px; flex-shrink: 0; }
  .dash-hero-info { flex: 1; min-width: 220px; }
  .dash-title { font-size: 22px; font-weight: 700; margin: 0 0 4px; letter-spacing: -0.015em; }
  .dash-meta { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
  .dash-actions {
    display: flex; gap: 8px; flex-wrap: wrap;
    margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--line);
  }

  /* Sensor pills / tiles */
  .sensor-grid {
    display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 10px; margin-top: 10px;
  }
  .sensor-tile {
    display: flex; align-items: center; gap: 11px;
    padding: 11px 13px; border-radius: 12px;
    background: var(--card-soft); border: 1px solid var(--line);
  }
  .sensor-tile svg { width: 34px; height: 34px; flex-shrink: 0; }
  .sensor-tile .s-name { font-weight: 600; font-size: 14px; line-height: 1.2; }
  .sensor-tile .s-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }

  /* QR & App Download Cards */
  .qr-box {
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 10px; padding: 16px; background: #ffffff; border-radius: 14px;
    max-width: 256px; margin: 14px auto; border: 1px solid var(--line); color: #111827;
  }
  .qr-box svg { width: 210px; height: 210px; display: block; }
  .qr-box.compact { max-width: 196px; padding: 12px; margin: 10px auto; }
  .qr-box.compact svg { width: 160px; height: 160px; }
  .hk-pin {
    display: inline-block; padding: 8px 16px; border-radius: 10px;
    background: var(--card-soft); border: 1.5px dashed var(--line);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 20px; font-weight: 700; letter-spacing: 0.10em;
  }
  .dl-row {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 10px; margin-top: 14px;
  }
  .dl-card {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 11px 14px; border-radius: 12px;
    background: var(--card-soft); border: 1px solid var(--line);
    text-decoration: none; color: var(--ink); transition: border-color .15s;
  }
  .dl-card:hover { border-color: var(--accent); }
  .dl-card strong { display: block; font-size: 13.5px; }
  .dl-card span { display: block; font-size: 11.5px; color: var(--muted); }

  /* Step Footer Nav */
  .step-nav {
    display: flex; align-items: center; justify-content: space-between;
    gap: 10px; margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--line);
  }

  /* Details */
  details { margin-top: 14px; }
  summary { cursor: pointer; font-size: 13px; font-weight: 600; color: var(--accent); }

  /* Modals & Diagnostics Drawer */
  .backdrop {
    position: fixed; inset: 0; background: rgba(10, 20, 22, 0.56);
    display: flex; align-items: center; justify-content: center;
    padding: 16px; z-index: 100; backdrop-filter: blur(2px);
  }
  .modal {
    background: var(--card); border: 1px solid var(--line); border-radius: 18px;
    width: 100%; max-width: 560px; max-height: 90vh; overflow-y: auto;
    padding: 22px 24px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.30);
  }
  .drawer-backdrop {
    position: fixed; inset: 0; background: rgba(10, 20, 22, 0.48);
    display: flex; justify-content: flex-end; z-index: 110;
    backdrop-filter: blur(2px);
  }
  .drawer {
    background: var(--card); border-left: 1px solid var(--line);
    width: 100%; max-width: 520px; height: 100%; overflow-y: auto;
    padding: 22px 24px; box-shadow: -12px 0 40px rgba(0, 0, 0, 0.25);
  }
  .close-x {
    background: var(--card-soft); color: var(--muted); border: 1px solid var(--line);
    width: 32px; height: 32px; padding: 0; border-radius: 999px; font-size: 18px; line-height: 1;
  }
  .close-x:hover { color: var(--ink); border-color: var(--accent); background: var(--card); }

  .log-box {
    background: var(--card-soft); border: 1px solid var(--line); border-radius: 12px;
    padding: 10px 12px; max-height: 300px; overflow-y: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
  }
  .log-line {
    padding: 5px 0; border-bottom: 1px solid var(--line);
    display: grid; grid-template-columns: auto auto 1fr; gap: 8px; align-items: baseline;
  }
  .log-line:last-child { border-bottom: 0; }
  .log-ts { color: var(--muted); font-size: 11px; white-space: nowrap; }
  .log-lvl { font-size: 10px; font-weight: 700; padding: 1px 6px; border-radius: 4px; text-transform: uppercase; }
  .log-lvl.info { background: var(--accent-soft); color: var(--accent); }
  .log-lvl.warn { background: var(--warn-soft); color: var(--warn); }
  .log-lvl.error { background: var(--err-soft); color: var(--err); }
  .log-msg { color: var(--ink); overflow-wrap: anywhere; }

  .cmd-box {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 10px 12px; border-radius: 10px;
    background: var(--card-soft); border: 1px solid var(--line);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px;
    overflow-wrap: anywhere;
  }
  .pw-wrap { position: relative; }
  .pw-wrap input { padding-right: 68px; }
  .pw-toggle {
    position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
    padding: 4px 9px; font-size: 12px; background: var(--card); color: var(--muted);
    border: 1px solid var(--line); border-radius: 7px;
  }
  .pw-toggle:hover { color: var(--ink); background: var(--card); border-color: var(--accent); }
</style>
</head>
<body>
<div class="wrap">
  <!-- Top Brand & Status Header -->
  <header class="topbar">
    <div class="brand">
      <svg class="brand-icon" viewBox="0 0 44 44" fill="none" aria-hidden="true">
        <circle cx="22" cy="22" r="20" fill="var(--card)" stroke="var(--accent)" stroke-width="3"/>
        <circle cx="22" cy="22" r="14" stroke="var(--accent)" stroke-opacity="0.35" stroke-width="2"/>
        <path d="M22 12L14 18.5V29.5H19.5V23.5H24.5V29.5H30V18.5L22 12Z" fill="var(--accent)"/>
      </svg>
      <div>
        <h1>Nest Secure Resurrection</h1>
        <p class="brand-sub">Private, local setup &amp; control on your own network</p>
      </div>
    </div>
    <div class="topbar-right">
      <span id="healthPill" class="pill"><span class="pdot"></span>Checking…</span>
      <button id="openDiagBtn" class="ghost sm hidden" type="button">Diagnostics</button>
    </div>
  </header>

  <!-- Unlock Card (unauthenticated static view — zero secrets) -->
  <div id="unlockCard" class="card">
    <h2>Unlock Setup Portal</h2>
    <p id="healthDetail" class="sub">Open the link printed by the installer, or paste your access key from <code>accounts/api-token</code>.</p>
    <label for="tokenInput">Access key</label>
    <input id="tokenInput" type="password" placeholder="Paste your 64-character access key" autocomplete="off">
    <div class="row mt12">
      <button id="unlockBtn" type="button">Unlock</button>
    </div>
    <p id="unlockMsg" class="msg"></p>
  </div>

  <!-- Authenticated Area -->
  <div id="authedArea" class="hidden">

    <!-- ==================== LIVE HOME DASHBOARD MODE ==================== -->
    <div id="dashboardView" class="hidden">
      <div class="card">
        <div class="dash-hero">
          <div id="dashGuardRing" class="guard-ring-wrap" aria-hidden="true"></div>
          <div class="dash-hero-info">
            <div class="row between">
              <h2 id="dashGuardTitle" class="dash-title">Nest Guard</h2>
              <span id="dashArmPill" class="pill accent">Disarmed</span>
            </div>
            <p id="dashGuardSub" class="sub" style="margin:0">Connected locally to your server.</p>
            <div id="dashMetaPills" class="dash-meta"></div>
          </div>
        </div>
        <div class="dash-actions">
          <button id="dashBtnQr" class="sm" type="button">Phone QR</button>
          <button id="dashBtnSensor" class="ghost sm" type="button">+ Add Sensor</button>
          <button id="dashBtnHomeKit" class="ghost sm" type="button">Apple HomeKit</button>
          <button id="dashBtnPasscode" class="ghost sm" type="button">Passcode &amp; Timezone</button>
          <button id="dashBtnWizard" class="ghost sm" type="button">Re-run Wizard</button>
          <button id="dashBtnDiag" class="ghost sm" type="button">Troubleshooting</button>
        </div>
      </div>

      <!-- Paired Nest Detect Sensors Card -->
      <div class="card">
        <div class="row between">
          <div>
            <h2 style="margin:0">Nest Detect Sensors</h2>
            <p id="dashDetectSub" class="hint" style="margin-top:2px">Door, window, and motion sensors paired with your Guard.</p>
          </div>
          <button id="dashAddSensorBtn" class="sec sm" type="button">+ Pair Sensor</button>
        </div>
        <div id="dashSensorGrid" class="sensor-grid"></div>
      </div>

      <!-- Enrolled Nest Tags (NFC) Card -->
      <div class="card">
        <div class="row between">
          <div>
            <h2 style="margin:0">Nest Tags (NFC)</h2>
            <p id="dashNfcSub" class="hint" style="margin-top:2px">Tap a Nest Tag on Nest Guard to arm or disarm without a passcode.</p>
          </div>
          <button id="dashAddNfcBtn" class="sec sm" type="button">+ Add Nest Tag</button>
        </div>
        <div id="dashNfcGrid" class="sensor-grid"></div>
      </div>

      <!-- Dashboard Quick Connect Row -->
      <div class="grid2">
        <div class="card" style="margin-bottom:0">
          <div class="row between">
            <h3 style="margin:0">Phone App QR</h3>
            <button id="dashEditQrBtn" class="link" style="font-size:13px" type="button">Customize URL</button>
          </div>
          <p class="hint">Scan in the Nest Guard iOS or Android app.</p>
          <div id="dashQrBox" class="qr-box compact"><span>Loading QR…</span></div>
          <p id="dashQrUri" class="hint mono" style="text-align:center"></p>
        </div>

        <div class="card" style="margin-bottom:0;display:flex;flex-direction:column;justify-content:space-between">
          <div>
            <div class="row between">
              <h3 style="margin:0">System &amp; Apple HomeKit</h3>
              <span id="dashChainPill" class="pill ok">Healthy</span>
            </div>
            <p id="dashHkSummary" class="msg" style="margin-top:8px">Checking Apple HomeKit status…</p>
            <div id="dashHkPinWrap" class="hidden mt8" style="text-align:center">
              <span id="dashHkPin" class="hk-pin"></span>
            </div>
            <ul id="dashMiniChain" class="chain mt12"></ul>
          </div>
          <div class="row mt12">
            <button id="dashViewLogsBtn" class="ghost sm" type="button">View Diagnostics &amp; Logs</button>
            <button id="dashRefreshBtn" class="ghost sm" type="button">Refresh</button>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== GUIDED 4-STEP WIZARD MODE ==================== -->
    <div id="wizardView" class="hidden">
      <!-- 4-Step Visual Stepper -->
      <div class="card stepper-card">
        <div id="backToDashBar" class="row between hidden" style="margin-bottom:10px">
          <span class="hint" style="margin:0">Guided Setup Wizard</span>
          <button id="backToDashBtn" class="ghost sm" type="button">← Back to Live Dashboard</button>
        </div>
        <nav class="stepper" aria-label="Setup steps">
          <button class="step-tab active" data-step="1" type="button">
            <span class="step-num" id="snum1">1</span>
            <span class="step-lbl">Find &amp; Pair<small>Nest Guard</small></span>
          </button>
          <button class="step-tab" data-step="2" type="button">
            <span class="step-num" id="snum2">2</span>
            <span class="step-lbl">Passcode<small>&amp; Timezone</small></span>
          </button>
          <button class="step-tab" data-step="3" type="button">
            <span class="step-num" id="snum3">3</span>
            <span class="step-lbl">Add Sensors<small>Nest Detect</small></span>
          </button>
          <button class="step-tab" data-step="4" type="button">
            <span class="step-num" id="snum4">4</span>
            <span class="step-lbl">Phone App<small>&amp; Apple Home</small></span>
          </button>
        </nav>
      </div>

      <!-- STEP 1: FIND & PAIR GUARD -->
      <section id="step1Pane">
        <div class="card">
          <div class="row between" style="margin-bottom:6px">
            <h2 style="margin:0">Step 1: Find &amp; Pair Your Nest Guard</h2>
            <button id="refreshStateBtn" class="ghost sm" type="button">Refresh Status</button>
          </div>
          <p class="sub">Connect your Nest Guard to this local server so you can arm, disarm, and manage sensors privately.</p>

          <!-- Pulsing Blue / Not on Wi-Fi Banner -->
          <div class="ble-banner">
            <div class="ble-banner-left">
              <svg width="42" height="42" viewBox="0 0 42 42" fill="none" aria-hidden="true">
                <circle class="pulse-svg" cx="21" cy="21" r="17" stroke="var(--blue)" stroke-width="3.5" stroke-opacity="0.75"/>
                <circle cx="21" cy="21" r="11" fill="var(--card)" stroke="var(--blue)" stroke-width="1.5"/>
                <path d="M19 14L25 18.5L21 21L25 23.5L19 28V14Z" stroke="var(--blue)" stroke-width="1.6" stroke-linejoin="round"/>
              </svg>
              <div>
                <strong>Factory-reset Guard pulsing blue?</strong>
                <span>Put your Guard onto home Wi-Fi directly over Bluetooth — no terminal needed.</span>
              </div>
            </div>
            <button id="openBleBtn" class="ble-cta sm" type="button">My Guard is pulsing blue (not on Wi-Fi yet)</button>
          </div>

          <!-- Inline SVG Visual Hardware Guides -->
          <div class="hw-guide">
            <div class="hw-card">
              <svg viewBox="0 0 64 64" fill="none" aria-hidden="true">
                <circle cx="32" cy="32" r="28" fill="var(--card)" stroke="var(--accent)" stroke-width="2.5"/>
                <circle cx="32" cy="32" r="22" stroke="var(--line)" stroke-width="1.5"/>
                <!-- Keypad dots -->
                <circle cx="24" cy="24" r="2" fill="var(--muted)"/><circle cx="32" cy="24" r="2" fill="var(--muted)"/><circle cx="40" cy="24" r="2" fill="var(--muted)"/>
                <circle cx="24" cy="31" r="2" fill="var(--muted)"/><circle cx="32" cy="31" r="2" fill="var(--muted)"/><circle cx="40" cy="31" r="2" fill="var(--muted)"/>
                <circle cx="24" cy="38" r="2" fill="var(--muted)"/><circle cx="32" cy="38" r="2" fill="var(--muted)"/><circle cx="40" cy="38" r="2" fill="var(--muted)"/>
                <!-- Highlighted Info (i) button at bottom -->
                <circle cx="32" cy="46" r="5" fill="var(--accent)" fill-opacity="0.18" stroke="var(--accent)" stroke-width="1.8"/>
                <text x="32" y="49" text-anchor="middle" fill="var(--accent)" font-size="8" font-weight="700" font-family="sans-serif">i</text>
              </svg>
              <div>
                <strong>Wake Nest Guard</strong>
                <p>Press the <strong>Info (i)</strong> button on top of Nest Guard before searching so it wakes from Wi-Fi sleep.</p>
              </div>
            </div>

            <div class="hw-card">
              <svg viewBox="0 0 64 64" fill="none" aria-hidden="true">
                <circle cx="32" cy="32" r="28" fill="var(--card)" stroke="var(--line)" stroke-width="2.5"/>
                <rect x="15" y="20" width="34" height="24" rx="4" fill="var(--card-soft)" stroke="var(--line)" stroke-width="1.5"/>
                <!-- Mini QR square -->
                <rect x="19" y="24" width="10" height="10" rx="1.5" stroke="var(--muted)" stroke-width="1.4"/>
                <rect x="21.5" y="26.5" width="5" height="5" fill="var(--muted)"/>
                <!-- Entry key highlight pill -->
                <rect x="31" y="24" width="15" height="10" rx="2.5" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.4"/>
                <text x="38.5" y="31.5" text-anchor="middle" fill="var(--accent)" font-size="5.5" font-weight="700" font-family="monospace">ABC123</text>
                <line x1="19" y1="39" x2="45" y2="39" stroke="var(--line)" stroke-width="2" stroke-linecap="round"/>
              </svg>
              <div>
                <strong>6-Character Entry Key</strong>
                <p>Turn Nest Guard upside down — the 6 letters &amp; numbers are printed on the bottom label beside the QR code.</p>
              </div>
            </div>
          </div>

          <p id="classicNote" class="msg hidden">This server was installed with <code>setup.sh</code>, so the Guard details come from <code>/etc/nest-secure-resurrection.env</code>. The status chain below shows what is working. To change the setup, re-run <code>sudo ./server/setup.sh</code>.</p>

          <div id="setupDone" class="ok-banner hidden">
            <div>
              <strong>✓ Your Nest Guard is paired with this server!</strong>
              <div class="hint" style="margin-top:2px">Continue to Step 2 to set your timezone and keypad passcode.</div>
            </div>
            <div class="row">
              <button id="showFormBtn" class="ghost sm" type="button">Re-pair Guard</button>
              <button id="step1DoneNextBtn" class="sm" type="button">Continue to Step 2 →</button>
            </div>
          </div>

          <div id="setupForm" class="hidden">
            <label for="guardSelect">Your Nest Guard on the Network</label>
            <div class="row">
              <select id="guardSelect" style="flex:1;min-width:210px"><option value="">Searching your network…</option></select>
              <button id="scanBtn" class="sec" type="button">Search again</button>
            </div>
            <div id="guardIpRow" class="hidden">
              <label for="guardIp">Guard IP Address</label>
              <input id="guardIp" type="text" inputmode="decimal" placeholder="192.168.1.100" autocomplete="off">
              <p class="hint">Check your router's connected devices list for “Nest”, or match MAC <code>18:b4:30:</code> + the last 6 hex characters of the Guard Node ID.</p>
            </div>
            <p id="scanMsg" class="hint"></p>

            <div class="grid2 mt8">
              <div>
                <label for="entryKey">6-Character Entry Key</label>
                <input id="entryKey" type="text" maxlength="8" placeholder="ABC123" autocomplete="off" autocapitalize="characters" spellcheck="false" style="text-transform:uppercase;letter-spacing:.14em;font-weight:600">
                <p class="hint">Printed on the bottom of Nest Guard.</p>
              </div>
              <div>
                <label for="serverHost">This Server's Address</label>
                <input id="serverHost" type="text" placeholder="192.168.1.50" autocomplete="off">
                <p class="hint">Give this server a reserved IP in your router so it never changes.</p>
              </div>
            </div>

            <details id="advanced">
              <summary>Advanced options (Node ID, Fabric ID, Home Name)</summary>
              <div class="grid3 mt8">
                <div>
                  <label for="nodeId">Guard Node ID</label>
                  <input id="nodeId" type="text" class="mono" placeholder="Detected automatically" autocomplete="off" spellcheck="false">
                </div>
                <div>
                  <label for="fabricId">Fabric ID</label>
                  <input id="fabricId" type="text" class="mono" placeholder="Read from the Guard" autocomplete="off" spellcheck="false" readonly>
                </div>
                <div>
                  <label for="accountId">Home Name</label>
                  <input id="accountId" type="text" value="my-home" autocomplete="off">
                </div>
              </div>
              <p id="portsNote" class="hint"></p>
            </details>

            <div class="row mt16">
              <button id="setupBtn" type="button">Set up my Guard</button>
              <button id="step1SkipBtn" class="ghost" type="button">Skip to Step 2 →</button>
            </div>
            <div id="progress" class="progress"></div>
            <p id="setupMsg" class="msg"></p>
          </div>
        </div>

        <!-- 5-Step Health Chain Card right on Step 1 -->
        <div class="card">
          <div class="row between" style="margin-bottom:8px">
            <div>
              <h3 style="margin:0">5-Step System Health Chain</h3>
              <p class="hint" style="margin-top:2px">Live check of every link between this server and your Nest Guard.</p>
            </div>
            <button id="step1DiagBtn" class="ghost sm" type="button">Diagnostic Logs</button>
          </div>
          <ul id="chain" class="chain"></ul>
        </div>
      </section>

      <!-- STEP 2: MASTER PASSCODE & TIMEZONE -->
      <section id="step2Pane" class="hidden">
        <div class="card">
          <h2>Step 2: Set Your Timezone &amp; Master Passcode</h2>
          <p class="sub">Your timezone keeps Guard schedules and history timestamps accurate, and your Master Passcode lets you arm and disarm directly on the Nest Guard keypad.</p>

          <div class="grid2">
            <!-- Timezone Card -->
            <div class="card-soft">
              <div class="row between">
                <h3 style="margin:0">Home Timezone</h3>
                <span id="tzStatusPill" class="pill">Checking…</span>
              </div>
              <p id="tzDetectNote" class="hint" style="margin-top:6px">Detecting timezone from your browser…</p>
              <label for="tzSelect">Select Timezone</label>
              <select id="tzSelect"></select>
              <div class="row mt12">
                <button id="saveTzBtn" class="sm" type="button">Save Timezone</button>
              </div>
              <p id="tzMsg" class="msg"></p>
            </div>

            <!-- Master Passcode Card -->
            <div class="card-soft">
              <div class="row between">
                <h3 style="margin:0">Master Passcode</h3>
                <span id="pinStatusPill" class="pill">Checking…</span>
              </div>

              <div id="pinAlreadySet" class="hidden mt12">
                <div class="ok-banner" style="padding:12px 14px">
                  <div>
                    <strong>✓ Master Passcode is already configured</strong>
                    <div class="hint" style="margin-top:3px">You can manage family passcodes, schedules, and Nest Tags anytime in the Nest Guard phone app.</div>
                  </div>
                </div>
              </div>

              <div id="pinCreateForm">
                <p class="hint" style="margin-top:6px">Choose a 4–8 digit keypad code for the home owner.</p>
                <label for="ownerName">Owner Name</label>
                <input id="ownerName" type="text" value="Owner" maxlength="32" autocomplete="off">
                <div class="grid2">
                  <div>
                    <label for="masterPin">Passcode (4–8 digits)</label>
                    <input id="masterPin" type="password" inputmode="numeric" pattern="[0-9]{4,8}" maxlength="8" placeholder="••••" autocomplete="new-password">
                  </div>
                  <div>
                    <label for="masterPinConfirm">Confirm Passcode</label>
                    <input id="masterPinConfirm" type="password" inputmode="numeric" pattern="[0-9]{4,8}" maxlength="8" placeholder="••••" autocomplete="new-password">
                  </div>
                </div>
                <div class="row mt12">
                  <button id="createPinBtn" class="sm" type="button">Create Master Passcode</button>
                </div>
                <p id="pinMsg" class="msg"></p>
              </div>
            </div>
          </div>

          <div class="step-nav">
            <button id="step2BackBtn" class="ghost" type="button">← Back</button>
            <button id="step2NextBtn" type="button">Skip / Continue to Step 3 →</button>
          </div>
        </div>
      </section>

      <!-- STEP 3: ADD NEST DETECT SENSORS -->
      <section id="step3Pane" class="hidden">
        <div class="card">
          <h2>Step 3: Add Nest Detect Sensors (Optional)</h2>
          <p class="sub">Pair your door, window, and motion sensors directly to Nest Guard over Thread. You can also add or rename sensors anytime in the phone app.</p>

          <!-- Illustrated Nest Detect Guide -->
          <div class="hw-card" style="margin-bottom:16px">
            <svg viewBox="0 0 64 64" fill="none" aria-hidden="true" style="width:62px;height:62px">
              <!-- Detect sensor body -->
              <rect x="16" y="10" width="22" height="44" rx="11" fill="var(--card)" stroke="var(--blue)" stroke-width="2.2"/>
              <circle class="pulse-svg" cx="27" cy="40" r="6" stroke="var(--blue)" stroke-width="2.2"/>
              <circle cx="27" cy="22" r="3" fill="var(--line)"/>
              <!-- Battery pull tab arrow -->
              <path d="M40 31H54M50 27L54 31L50 35" stroke="var(--accent)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
              <rect x="38" y="28" width="6" height="6" rx="1.5" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.2"/>
            </svg>
            <div>
              <strong>Prepare Nest Detect for Pairing</strong>
              <p>Pull the battery tab on a new Detect — or to factory-reset a previously paired Detect, hold its button for <strong>~15 seconds</strong> until the ring turns <strong>solid yellow</strong> (releasing around 10s only restarts it), then wait for it to <strong>pulse blue</strong>. Keep Nest Detect near Nest Guard and enter its 6-character Entry Key below.</p>
            </div>
          </div>

          <div class="grid2">
            <div>
              <label for="detCode">6-Character Entry Key</label>
              <input id="detCode" type="text" maxlength="8" placeholder="ABC123" style="text-transform:uppercase;letter-spacing:.12em;font-weight:600" autocomplete="off">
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
              <input id="detRoom" type="text" list="roomSuggestions" value="Entryway" placeholder="Entryway">
              <datalist id="roomSuggestions">
                <option value="Entryway"></option>
                <option value="Living Room"></option>
                <option value="Kitchen"></option>
                <option value="Hallway"></option>
                <option value="Family Room"></option>
                <option value="Bedroom"></option>
                <option value="Master Bedroom"></option>
                <option value="Office"></option>
                <option value="Garage"></option>
                <option value="Basement"></option>
                <option value="Dining Room"></option>
                <option value="Upstairs"></option>
                <option value="Downstairs"></option>
              </datalist>
            </div>
            <div>
              <label for="detLabel">Sensor Name</label>
              <input id="detLabel" type="text" value="Front Door" placeholder="Front Door">
            </div>
          </div>
          <div class="row mt12">
            <button id="pairDetBtn" type="button">Pair Nest Detect</button>
          </div>
          <p id="pairDetMsg" class="msg"></p>

          <!-- Live Already-Paired Sensors -->
          <div class="mt16" style="padding-top:14px;border-top:1px solid var(--line)">
            <div class="row between">
              <h3 style="margin:0">Paired Sensors</h3>
              <span id="step3SensorCount" class="pill">0 sensors</span>
            </div>
            <div id="step3SensorGrid" class="sensor-grid"></div>
          </div>

          <div class="step-nav">
            <button id="step3BackBtn" class="ghost" type="button">← Back</button>
            <button id="step3NextBtn" type="button">Continue to Phone Setup →</button>
          </div>
        </div>
      </section>

      <!-- STEP 4: CONNECT YOUR PHONE & APPLE HOME -->
      <section id="step4Pane" class="hidden">
        <div class="grid2">
          <!-- Phone App QR Card -->
          <div class="card" style="margin-bottom:0">
            <h2>Connect Your Phone</h2>
            <p class="sub">Open the <strong>Nest Guard</strong> app on Android or iPhone and tap <strong>Scan Server QR Code</strong>. Your server address and access key fill in automatically.</p>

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
            <div class="row mt12">
              <button id="refreshQrBtn" class="sec sm" type="button">Update QR Code</button>
              <button id="copyTokenBtn" class="ghost sm" type="button">Copy access key</button>
            </div>
            <div id="appQrBox" class="qr-box"><span>Loading QR…</span></div>
            <p id="pairUriText" class="hint mono" style="text-align:center"></p>

            <!-- Direct App Downloads -->
            <div class="mt16" style="padding-top:12px;border-top:1px solid var(--line)">
              <h3>Download the Companion App</h3>
              <div class="dl-row">
                <a class="dl-card" href="https://github.com/osahum/nest-secure-resurrection/releases/latest" target="_blank" rel="noopener noreferrer">
                  <div>
                    <strong>Android App (APK)</strong>
                    <span>NestSecureResurrection-v1.1.4.apk</span>
                  </div>
                  <span class="pill accent">Download</span>
                </a>
                <a class="dl-card" href="https://github.com/osahum/nest-secure-resurrection/releases/latest" target="_blank" rel="noopener noreferrer">
                  <div>
                    <strong>iOS App (IPA)</strong>
                    <span>NestSecureResurrection-v1.1.4.ipa</span>
                  </div>
                  <span class="pill accent">Download</span>
                </a>
              </div>
            </div>
          </div>

          <!-- Apple HomeKit Card -->
          <div id="homekitCard" class="card" style="margin-bottom:0;display:flex;flex-direction:column;justify-content:space-between">
            <div>
              <div class="row between">
                <h2 style="margin:0">Apple HomeKit</h2>
                <span id="hkStatusPill" class="pill">Checking…</span>
              </div>
              <p id="hkDetail" class="sub" style="margin-top:8px">Checking Apple HomeKit bridge status…</p>
              <div id="hkQrBox" class="qr-box hidden"></div>
              <div id="hkPinContainer" class="hidden" style="text-align:center;margin-top:8px">
                <div class="hint" style="margin-bottom:6px">8-Digit HomeKit Setup Code</div>
                <span id="hkPinText" class="hk-pin"></span>
              </div>
              <div id="hkInstructions" class="card-soft hidden mt12"></div>
            </div>
            <p class="hint mt12">Works natively with Apple Home, Siri, and Apple Watch on your local network.</p>
          </div>
        </div>

        <div class="card mt16">
          <div class="step-nav" style="margin-top:0;padding-top:0;border-top:0">
            <button id="step4BackBtn" class="ghost" type="button">← Back to Sensors</button>
            <button id="step4FinishBtn" type="button">Open Live Dashboard ✓</button>
          </div>
        </div>
      </section>
    </div>
  </div>
</div>

<!-- ==================== BUILT-IN WEB BLUETOOTH WI-FI MODAL ==================== -->
<div id="bleModalBackdrop" class="backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="bleModalTitle">
  <div class="modal">
    <div class="row between" style="margin-bottom:6px">
      <div class="row">
        <svg width="26" height="26" viewBox="0 0 26 26" fill="none" aria-hidden="true">
          <circle cx="13" cy="13" r="12" fill="var(--blue-soft)" stroke="var(--blue)" stroke-width="1.5"/>
          <path d="M11 7L17 11.2L13 13.5L17 15.8L11 20V7Z" stroke="var(--blue)" stroke-width="1.6" stroke-linejoin="round"/>
        </svg>
        <h2 id="bleModalTitle" style="margin:0">Put Nest Guard on Wi-Fi</h2>
      </div>
      <button id="closeBleModalBtn" class="close-x" type="button" aria-label="Close">×</button>
    </div>
    <p class="sub">Configure Wi-Fi on a factory-reset Nest Guard (pulsing blue) over Bluetooth using encrypted Weave PASE.</p>

    <!-- Mode A: Native Browser Web Bluetooth -->
    <div id="bleWebSection" class="hidden">
      <div class="card-soft" style="margin-bottom:12px">
        <strong style="font-size:13px">Before you connect:</strong>
        <span class="hint" style="display:block;margin-top:2px">Make sure Nest Guard is plugged in, pulsing blue (factory-reset: hold <strong>2</strong> until it says “Release to erase all settings”), and within 10 feet of this computer or Android phone.</span>
      </div>

      <label for="bleEntryKey">6-Character Entry Key (bottom of Guard)</label>
      <input id="bleEntryKey" type="text" maxlength="8" placeholder="ABC123" autocomplete="off" autocapitalize="characters" spellcheck="false" style="text-transform:uppercase;letter-spacing:.14em;font-weight:600">

      <div class="grid2">
        <div>
          <label for="bleSsid">Home Wi-Fi Name (SSID)</label>
          <input id="bleSsid" type="text" maxlength="32" placeholder="MyHomeWiFi" autocomplete="off">
        </div>
        <div>
          <label for="bleWifiPass">Wi-Fi Password (WPA2)</label>
          <div class="pw-wrap">
            <input id="bleWifiPass" type="password" maxlength="63" placeholder="Wi-Fi password" autocomplete="off">
            <button id="bleTogglePassBtn" class="pw-toggle" type="button">Show</button>
          </div>
        </div>
      </div>

      <details id="bleAdvDetails">
        <summary>Optional: Guard Node ID / EUI-64 (auto-detected if left blank)</summary>
        <label for="bleNodeId">16-Character Guard Node ID</label>
        <input id="bleNodeId" type="text" class="mono" placeholder="Auto-detected over Bluetooth" autocomplete="off" spellcheck="false">
        <p class="hint">Only needed if your Guard does not respond to unsecured discovery over Bluetooth. Printed as the 16-hex EUI-64 on the bottom label.</p>
      </details>

      <div class="row mt16">
        <button id="bleStartBtn" class="ble-cta" type="button">Connect via Bluetooth &amp; Set Up Wi-Fi</button>
      </div>
      <div id="bleProgress" class="progress"></div>
      <p id="bleStatusMsg" class="msg"></p>
    </div>

    <!-- Mode B / C: Fallback when Web Bluetooth is unavailable -->
    <div id="bleFallbackSection" class="hidden">
      <div class="card-soft" style="border-color:rgba(180,83,9,0.3);background:var(--warn-soft);margin-bottom:14px">
        <strong style="font-size:13.5px;color:var(--warn)" id="bleFallbackReasonTitle">Browser Bluetooth is not available here</strong>
        <p id="bleFallbackReasonText" class="hint" style="color:var(--ink);margin-top:4px"></p>
      </div>

      <!-- Optional Server-Side Bluetooth Helper (shown when setupState.ble_available) -->
      <div id="bleServerSection" class="card-soft hidden" style="margin-bottom:14px">
        <div class="row between">
          <h3 style="margin:0">Option A: Use This Server's Bluetooth</h3>
          <span class="pill ok">Server BLE Ready</span>
        </div>
        <p class="hint">Your server has Bluetooth available and can provision your nearby Nest Guard directly.</p>
        <div class="row mt8">
          <button id="srvBleScanBtn" class="ble-cta sm" type="button">Scan Nearby Guards</button>
          <select id="srvBleSelect" style="flex:1;min-width:180px"><option value="">Click Scan Nearby Guards…</option></select>
        </div>
        <div class="grid3 mt8">
          <div>
            <label for="srvBleKey">Entry Key</label>
            <input id="srvBleKey" type="text" maxlength="8" placeholder="ABC123" style="text-transform:uppercase">
          </div>
          <div>
            <label for="srvBleSsid">Wi-Fi SSID</label>
            <input id="srvBleSsid" type="text" maxlength="32" placeholder="MyHomeWiFi">
          </div>
          <div>
            <label for="srvBlePass">Wi-Fi Password</label>
            <input id="srvBlePass" type="password" maxlength="63" placeholder="Password">
          </div>
        </div>
        <div class="row mt12">
          <button id="srvBleRunBtn" class="sm" type="button">Provision Wi-Fi via Server Bluetooth</button>
        </div>
        <p id="srvBleMsg" class="msg"></p>
      </div>

      <div class="card-soft" style="margin-bottom:12px">
        <h3 style="margin:0 0 4px">Use the Android or iOS Nest Guard App (Easiest)</h3>
        <p class="hint" style="margin:0">The Nest Guard mobile app has built-in <strong>Put Guard on Wi-Fi (Bluetooth)</strong> — no HTTPS, Chrome, or terminal needed. Open the app and tap <strong>Put Guard on Wi-Fi (Bluetooth)</strong> on the welcome screen.</p>
        <div class="row mt8">
          <button id="bleJumpDownloadsBtn" class="sec sm" type="button">View App Download Links</button>
        </div>
      </div>

      <div class="card-soft">
        <h3 style="margin:0 0 6px">Or Run the 1-Line Helper on a Laptop with Bluetooth</h3>
        <div class="cmd-box">
          <span id="bleFallbackCmd">python3 server/enrollment/guard_ble_provision.py</span>
          <button id="copyBleCmdBtn" class="ghost sm" type="button">Copy</button>
        </div>
        <p class="hint">Works on Mac or Linux (`pip install bleak`). Once Wi-Fi connects, close this window and click <strong>Search again</strong>.</p>
      </div>
    </div>
  </div>
</div>

<!-- ==================== DETECT OPEN & CLOSE CALIBRATION MODAL ==================== -->
<div id="calModalBackdrop" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="calModalTitle">
  <div class="modal">
    <div class="row between" style="margin-bottom:8px">
      <div class="row" style="gap:10px">
        <span class="pill ok">Open &amp; Close Setup</span>
        <h2 id="calModalTitle" style="margin:0">Set Up Open &amp; Close Sensing</h2>
      </div>
      <button id="closeCalModalBtn" class="close-x" type="button" aria-label="Close">×</button>
    </div>
    <p id="calSubtitle" class="sub" style="margin-bottom:10px">A freshly reset Door or Window Nest Detect needs a quick one-time calibration so it accurately reports Closed &amp; Open and chimes Nest Guard.</p>

    <div class="card-soft" style="margin-bottom:12px">
      <div class="row between">
        <strong id="calSensorName" style="font-size:14px">Nest Detect</strong>
        <span id="calLiveStatePill" class="pill warn">State: UNKNOWN</span>
      </div>
      <p id="calTipText" class="hint" style="margin-top:4px">Stand by the door or window. If a command retries while the Detect is asleep, press its button once to wake it up.</p>
    </div>

    <div id="calStepsList" class="progress" style="margin-bottom:12px"></div>
    <div id="calActionCard" class="card-soft" style="margin-bottom:12px">
      <strong id="calStepHeading" style="font-size:14px">Step 1 of 3 — Magnet Placement</strong>
      <p id="calStepBody" class="hint" style="margin-top:4px;color:var(--ink)">Close the door or window completely, then click <strong>Start Magnet Check</strong>.</p>
      <p id="calCountdown" class="hint" style="margin-top:6px;font-weight:600"></p>
      <div class="row mt12" style="gap:8px;flex-wrap:wrap">
        <button id="calPrimaryBtn" type="button">Start Magnet Check</button>
        <button id="calRetryBtn" class="sec sm hidden" type="button">Retry Step</button>
        <button id="calSkipBtn" class="ghost sm" type="button">Skip for now</button>
      </div>
    </div>
    <p id="calStatusMsg" class="msg"></p>
  </div>
</div>

<!-- ==================== NEST TAG (NFC) ENROLLMENT MODAL ==================== -->
<div id="nfcModalBackdrop" class="backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="nfcModalTitle">
  <div class="modal">
    <div class="row between" style="margin-bottom:8px">
      <div class="row" style="gap:10px">
        <span class="pill accent">NFC</span>
        <h2 id="nfcModalTitle" style="margin:0">Enroll a Nest Tag</h2>
      </div>
      <button id="closeNfcModalBtn" class="close-x" type="button" aria-label="Close">×</button>
    </div>
    <p class="sub" style="margin-bottom:12px">Register a physical Nest Tag so tapping it on top of Nest Guard arms or disarms the alarm. Read-only — never writes to your Tag.</p>

    <div class="card-soft" style="margin-bottom:12px">
      <div class="row between">
        <strong style="font-size:14px">Option 1: USB NFC Reader on This Server (1-Click)</strong>
        <div class="row" style="gap:6px">
          <span id="nfcReaderPill" class="pill">Checking…</span>
          <button id="nfcRefreshReadersBtn" class="ghost sm" type="button">Refresh</button>
        </div>
      </div>
      <p id="nfcReaderHint" class="hint" style="margin-top:4px">Checking for a plugged-in PC/SC USB NFC reader…</p>

      <div id="nfcUsbForm" class="hidden mt12">
        <div id="nfcReaderSelectWrap" class="hidden" style="margin-bottom:8px">
          <label for="nfcReaderSelect">USB Reader Slot</label>
          <select id="nfcReaderSelect"></select>
        </div>
        <div class="grid2">
          <div>
            <label for="nfcUserSelect">Assign to Person</label>
            <select id="nfcUserSelect"><option value="">Loading people…</option></select>
          </div>
          <div>
            <label for="nfcLabelInput">Tag Name</label>
            <input id="nfcLabelInput" type="text" maxlength="40" placeholder="Front Keys">
          </div>
        </div>
        <p class="hint" style="margin-top:8px">Place <strong>one</strong> Nest Tag flat on the contactless reader, hold it still, then click below.</p>
        <div class="row mt12">
          <button id="nfcScanEnrollBtn" type="button">Scan &amp; Enroll Nest Tag</button>
        </div>
        <p id="nfcEnrollMsg" class="msg"></p>
      </div>

      <div id="nfcUsbHelp" class="hidden mt8">
        <p class="hint" style="margin:0">Plug any inexpensive PC/SC contactless USB reader (e.g. ACR122U or AK9567) into this server, make sure <code>pcscd</code> is running (or enable <code>docker-compose.nfc.yml</code> in Docker), and click <strong>Refresh</strong>.</p>
      </div>
    </div>

    <div class="card-soft" style="margin-bottom:12px">
      <strong style="font-size:13.5px">Option 2: USB NFC Reader on Your Mac, Windows, or Linux Computer</strong>
      <p class="hint" style="margin:4px 0 8px">If your server is tucked away in a closet, plug the USB reader into your laptop and run our guided helper (interactive menu — no manual user IDs needed):</p>
      <div class="cmd-box">
        <span id="nfcLaptopCmd">python3 tools/nest_tag_enroll.py</span>
        <button id="copyNfcCmdBtn" class="ghost sm" type="button">Copy</button>
      </div>
    </div>

    <div class="card-soft">
      <strong style="font-size:13.5px">Option 3: Tap on Any Android Phone</strong>
      <p class="hint" style="margin:4px 0 0">Open the <strong>Nest Guard</strong> Android app → <strong>Settings</strong> → <strong>Add a Nest Tag</strong> and tap your Tag to the back of the phone. Even borrowing an Android phone for 30 seconds enrolls the Tag permanently on your server.</p>
    </div>
  </div>
</div>

<!-- ==================== TROUBLESHOOTING & DIAGNOSTICS DRAWER ==================== -->
<div id="diagDrawerBackdrop" class="drawer-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="diagDrawerTitle">
  <div class="drawer">
    <div class="row between" style="margin-bottom:10px">
      <h2 id="diagDrawerTitle" style="margin:0">Troubleshooting &amp; Diagnostics</h2>
      <button id="closeDiagBtn" class="close-x" type="button" aria-label="Close">×</button>
    </div>
    <p class="sub">All secrets, tokens, passcodes, and Wi-Fi passwords are automatically redacted from diagnostics.</p>

    <div id="diagMetaPills" class="row" style="margin-bottom:14px"></div>

    <div class="card-soft" style="margin-bottom:14px">
      <h3 style="margin:0 0 6px">5-Step Health Chain</h3>
      <ul id="diagChain" class="chain"></ul>
    </div>

    <div class="row between" style="margin-bottom:8px">
      <h3 style="margin:0">Recent Sanitized Logs</h3>
      <div class="row">
        <button id="refreshLogsBtn" class="ghost sm" type="button">Refresh</button>
        <button id="copyDiagBtn" class="sec sm" type="button">Copy diagnostics</button>
      </div>
    </div>
    <div id="diagLogBox" class="log-box"><div class="hint">Loading sanitized logs…</div></div>
    <p id="diagCopyMsg" class="msg"></p>
  </div>
</div>

<script>
"use strict";
let apiToken = "";
let setupState = null;
let homekitState = null;
let cachedDetects = [];
let cachedLogs = [];
let cachedDiagPayload = null;
let currentStep = 1;
let viewMode = "wizard"; // "wizard" | "dashboard"
let formForced = false;
let setupRunning = false;

const $ = (id) => document.getElementById(id);
const IPV4_RE = /^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$/;
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const DOT_TEXT = { ok: "✓", todo: "!", fail: "×", idle: "·" };

const COMMON_TIMEZONES = [
  "UTC",
  "America/New_York", "America/Chicago", "America/Denver", "America/Phoenix",
  "America/Los_Angeles", "America/Anchorage", "Pacific/Honolulu",
  "America/Toronto", "America/Vancouver", "America/Mexico_City", "America/Sao_Paulo",
  "Europe/London", "Europe/Dublin", "Europe/Paris", "Europe/Berlin",
  "Europe/Amsterdam", "Europe/Madrid", "Europe/Rome", "Europe/Zurich",
  "Europe/Stockholm", "Europe/Warsaw", "Europe/Athens", "Europe/Istanbul",
  "Asia/Dubai", "Asia/Riyadh", "Asia/Kolkata", "Asia/Bangkok",
  "Asia/Singapore", "Asia/Hong_Kong", "Asia/Shanghai", "Asia/Tokyo", "Asia/Seoul",
  "Australia/Sydney", "Australia/Melbourne", "Australia/Perth", "Pacific/Auckland"
];

/* ───────── API Helpers ───────── */

async function loadHealth() {
  const pill = $("healthPill");
  const detail = $("healthDetail");
  try {
    const r = await fetch("/api/v1/health");
    const j = await r.json();
    if (j.ok && j.guard_connected) {
      pill.className = "pill ok";
      pill.innerHTML = '<span class="pdot"></span>Guard online';
      if (detail) detail.textContent = (j.product || "Nest Guard") + " is connected and healthy. Unlock below to manage setup and phone pairing.";
    } else if (j.ok) {
      pill.className = "pill warn";
      pill.innerHTML = '<span class="pdot"></span>Server ready · waiting for Guard';
      if (detail) detail.textContent = "Server is running. Open the link printed by the installer, or paste your access key from accounts/api-token.";
    } else {
      pill.className = "pill err";
      pill.innerHTML = '<span class="pdot"></span>Server error';
      if (detail) detail.textContent = "The server returned an unhealthy status.";
    }
  } catch (e) {
    pill.className = "pill err";
    pill.innerHTML = '<span class="pdot"></span>Unreachable';
    if (detail) detail.textContent = String(e);
  }
}

async function authed(path, opts = {}) {
  const headers = Object.assign({ "Authorization": "Bearer " + apiToken }, opts.headers || {});
  const r = await fetch(path, Object.assign({}, opts, { headers }));
  const text = await r.text();
  let data = {};
  try { data = JSON.parse(text); } catch (_) {}
  if (!r.ok) {
    const err = new Error(data.error || ("HTTP " + r.status));
    err.hint = data.hint || "";
    err.code = data.code || "";
    err.status = r.status;
    throw err;
  }
  return data;
}

function postJson(path, body) {
  return authed(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {})
  });
}

function putJson(path, body) {
  return authed(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {})
  });
}

/* ───────── Helpers & Formatting ───────── */

function chainState(key) {
  const step = ((setupState && setupState.chain) || []).find((s) => s.key === key);
  return step ? step.state : "";
}

function defaultServerHost() {
  const cfg = (setupState && setupState.config) || {};
  if (cfg.advertise_host) return cfg.advertise_host;
  if (setupState && setupState.host_hint) return setupState.host_hint;
  return IPV4_RE.test(window.location.hostname) && window.location.hostname !== "127.0.0.1"
    ? window.location.hostname : "";
}

function formatArmMode(mode, state) {
  const m = String(mode || "").toUpperCase();
  const s = String(state || "").toUpperCase();
  if (s === "ARMING") return { label: "Arming…", cls: "pill warn", color: "#b45309" };
  if (m === "HOME_AND_GUARDING") return { label: "Home & Guarding", cls: "pill ok", color: "#15803d" };
  if (m === "AWAY_AND_GUARDING") return { label: "Away & Guarding", cls: "pill ok", color: "#15803d" };
  return { label: "Disarmed", cls: "pill accent", color: "#007d8c" };
}

function detectBrowserTimezone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch (_) {
    return "UTC";
  }
}

function renderChainInto(ul, chain) {
  ul.textContent = "";
  for (const step of chain || []) {
    const li = document.createElement("li");
    const dot = document.createElement("span");
    dot.className = "dot " + step.state;
    dot.textContent = DOT_TEXT[step.state] || "·";
    const body = document.createElement("div");
    const lbl = document.createElement("div"); lbl.className = "lbl"; lbl.textContent = step.label;
    const det = document.createElement("div"); det.className = "det"; det.textContent = step.detail || "";
    body.append(lbl, det);
    if (step.fix && step.state !== "ok") {
      const fix = document.createElement("div"); fix.className = "fix"; fix.textContent = step.fix;
      body.append(fix);
    }
    li.append(dot, body);
    ul.append(li);
  }
}

function renderSensorTiles(container, detects) {
  container.textContent = "";
  if (!detects || !detects.length) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = "No Nest Detect sensors paired yet.";
    container.append(empty);
    return;
  }
  for (const d of detects) {
    const tile = document.createElement("div");
    tile.className = "sensor-tile";
    const placementUpper = String(d.placement || "").toUpperCase();
    const isOpen = placementUpper !== "WALL" && String(d.open_close_state || "").toUpperCase() === "OPEN";
    const isOnline = d.online !== false;
    const ringColor = !isOnline ? "var(--err)" : (isOpen ? "var(--warn)" : "var(--ok)");
    const svgWrap = document.createElement("div");
    svgWrap.innerHTML =
      '<svg viewBox="0 0 36 36" fill="none" aria-hidden="true">' +
      '<rect x="10" y="4" width="16" height="28" rx="8" fill="var(--card)" stroke="' + ringColor + '" stroke-width="2"/>' +
      '<circle cx="18" cy="24" r="3.5" stroke="' + ringColor + '" stroke-width="1.8"/>' +
      '<circle cx="18" cy="12" r="1.8" fill="var(--line)"/>' +
      "</svg>";
    const info = document.createElement("div");
    info.style.flex = "1";
    info.style.minWidth = "0";
    const nameEl = document.createElement("div");
    nameEl.className = "s-name";
    nameEl.textContent = d.fixture_label || d.label || ("Detect " + String(d.node_id || "").slice(-4));
    const subEl = document.createElement("div");
    subEl.className = "s-sub";
    const parts = [];
    if (d.where_label) parts.push(d.where_label);
    if (d.placement) parts.push(String(d.placement).charAt(0) + String(d.placement).slice(1).toLowerCase());
    if (d.battery_health && String(d.battery_health).toUpperCase() !== "OK" && String(d.battery_health).toUpperCase() !== "GOOD") {
      parts.push("Battery: " + d.battery_health);
    }
    subEl.textContent = parts.join(" · ") || "Nest Detect";
    const badge = document.createElement("span");
    if (!isOnline) {
      badge.className = "pill err"; badge.textContent = "Offline";
    } else if (placementUpper === "WALL") {
      badge.className = "pill ok"; badge.textContent = "Motion";
    } else if (isOpen) {
      badge.className = "pill warn"; badge.textContent = "Open";
    } else {
      badge.className = "pill ok"; badge.textContent = "Closed";
    }
    info.append(nameEl, subEl);
    const rightCol = document.createElement("div");
    rightCol.className = "row";
    rightCol.style.gap = "6px";
    rightCol.append(badge);
    if (placementUpper !== "WALL" && d.node_id) {
      const calBtn = document.createElement("button");
      calBtn.type = "button";
      calBtn.className = (isOpen || String(d.open_close_state || "").toUpperCase() === "UNKNOWN") ? "sec sm" : "ghost sm";
      calBtn.textContent = (isOpen || String(d.open_close_state || "").toUpperCase() === "UNKNOWN") ? "Calibrate" : "Recalibrate";
      calBtn.title = "Set up open & close magnet sensing";
      calBtn.onclick = () => openCalModal(d);
      rightCol.append(calBtn);
    }
    tile.append(svgWrap.firstChild, info, rightCol);
    container.append(tile);
  }
}

/* ───────── View & Stepper Management ───────── */

function setViewMode(mode, step) {
  viewMode = mode;
  $("dashboardView").classList.toggle("hidden", mode !== "dashboard");
  $("wizardView").classList.toggle("hidden", mode !== "wizard");
  const paired = chainState("paired") === "ok";
  $("backToDashBar").classList.toggle("hidden", !paired);
  if (mode === "wizard" && step) {
    goToStep(step);
  }
  if (mode === "dashboard") {
    renderDashboard();
  }
}

function goToStep(step) {
  currentStep = Math.max(1, Math.min(4, Number(step) || 1));
  for (let i = 1; i <= 4; i++) {
    $("step" + i + "Pane").classList.toggle("hidden", i !== currentStep);
  }
  updateStepperBadges();
  if (currentStep === 2) populateStep2();
  if (currentStep === 3) refreshDetects();
  if (currentStep === 4) { renderAppQr(); loadHomeKit(); }
}

function updateStepperBadges() {
  const paired = chainState("paired") === "ok";
  const hasPin = Boolean(setupState && setupState.has_master_pin);
  const tzSaved = Boolean(setupState && setupState.timezone_name && setupState.timezone_name !== "UTC");
  const hasDetects = (cachedDetects || []).length > 0;
  const doneMap = {
    1: paired,
    2: hasPin && tzSaved,
    3: hasDetects,
    4: false
  };
  document.querySelectorAll(".step-tab").forEach((btn) => {
    const n = Number(btn.dataset.step);
    const isDone = Boolean(doneMap[n]);
    btn.classList.toggle("active", n === currentStep);
    btn.classList.toggle("done", isDone && n !== currentStep);
    const numEl = $("snum" + n);
    if (numEl) numEl.textContent = isDone && n !== currentStep ? "✓" : String(n);
  });
}

/* ───────── Dashboard Rendering ───────── */

function renderDashboard() {
  if (!setupState) return;
  const gs = setupState.guard_status || {};
  const cfg = setupState.config || {};
  const online = Boolean(gs.online || chainState("online") === "ok");
  const arm = formatArmMode(gs.arm_mode, gs.arm_state);
  const ringColor = !online ? "#b45309" : arm.color;

  $("dashGuardRing").innerHTML =
    '<svg viewBox="0 0 96 96" fill="none" width="92" height="92">' +
    '<circle cx="48" cy="48" r="44" fill="var(--card-soft)" stroke="' + ringColor + '" stroke-width="5"/>' +
    '<circle cx="48" cy="48" r="36" stroke="' + ringColor + '" stroke-opacity="0.28" stroke-width="2"/>' +
    '<path d="M48 28L33 40.5V61H43.5V49.5H52.5V61H63V40.5L48 28Z" fill="' + ringColor + '"/>' +
    "</svg>";

  $("dashGuardTitle").textContent = gs.guard_label || "Nest Guard";
  const armPill = $("dashArmPill");
  armPill.className = online ? arm.cls : "pill warn";
  armPill.textContent = online ? arm.label : "Waiting for Guard";

  const subParts = [];
  if (gs.guard_room) subParts.push(gs.guard_room);
  subParts.push(online ? "Live local connection active" : "Paired — waiting for live status");
  if (cfg.node_id) subParts.push("Node " + cfg.node_id);
  $("dashGuardSub").textContent = subParts.join(" · ");

  const pills = $("dashMetaPills");
  pills.textContent = "";
  const addPill = (text, cls) => {
    const sp = document.createElement("span");
    sp.className = "pill " + (cls || "");
    sp.textContent = text;
    pills.append(sp);
  };
  addPill(online ? "Online" : "Offline", online ? "ok" : "warn");
  if (gs.ac_present === true) {
    const pct = typeof gs.battery_pct === "number" ? (" · " + gs.battery_pct + "% backup") : "";
    addPill("Plugged in" + pct, "ok");
  } else if (gs.ac_present === false) {
    const pct = typeof gs.battery_pct === "number" ? (" · " + gs.battery_pct + "%") : "";
    addPill("On battery" + pct, "warn");
  }
  if (setupState.timezone_name) addPill(setupState.timezone_name, "");
  if (setupState.has_master_pin) addPill("Keypad PIN set ✓", "ok");
  else addPill("No keypad PIN yet", "warn");

  const detects = (gs.detects && gs.detects.length) ? gs.detects : cachedDetects;
  renderSensorTiles($("dashSensorGrid"), detects);
  $("dashDetectSub").textContent = detects.length
    ? (detects.length + " paired sensor" + (detects.length === 1 ? "" : "s") + " reporting over Thread.")
    : "No Nest Detect sensors paired yet. Click + Pair Sensor to add doors, windows, or motion sensors.";

  // Mini health chain summary
  const chain = setupState.chain || [];
  const okCount = chain.filter((s) => s.state === "ok").length;
  const chainPill = $("dashChainPill");
  if (okCount === chain.length && chain.length > 0) {
    chainPill.className = "pill ok";
    chainPill.textContent = okCount + "/" + chain.length + " Healthy";
  } else {
    chainPill.className = "pill warn";
    chainPill.textContent = okCount + "/" + chain.length + " Checks OK";
  }
  renderChainInto($("dashMiniChain"), chain.slice(-2));
  refreshNfcTags();
}

/* ───────── Step 1: Setup State & Pairing ───────── */

function applyState(firstLoad) {
  if (!setupState) return;
  renderChainInto($("chain"), setupState.chain);
  renderChainInto($("diagChain"), setupState.chain);
  const cfg = setupState.config || {};
  const paired = chainState("paired") === "ok";
  if (setupState.guard_status && Array.isArray(setupState.guard_status.detects)) {
    cachedDetects = setupState.guard_status.detects;
  }

  $("classicNote").classList.toggle("hidden", Boolean(setupState.can_configure));
  const showForm = Boolean(setupState.can_configure) && (!paired || formForced);
  $("setupForm").classList.toggle("hidden", !showForm);
  $("setupDone").classList.toggle("hidden", !(setupState.can_configure && paired && !formForced));

  if (firstLoad) {
    $("serverHost").value = defaultServerHost();
    $("nodeId").value = cfg.node_id || "";
    $("fabricId").value = cfg.fabric_id || "";
    if (cfg.account_id) $("accountId").value = cfg.account_id;
    if (cfg.guard_ip) $("guardIp").value = cfg.guard_ip;
    const p = setupState.ports || {};
    $("portsNote").textContent =
      "The Guard connects to this server on ports " +
      [p.directory, p.gateway, p.pairing].filter(Boolean).join(", ") + " (TCP and UDP).";
    setViewMode(paired ? "dashboard" : "wizard", 1);
  } else {
    $("backToDashBar").classList.toggle("hidden", !paired);
    if (viewMode === "dashboard") renderDashboard();
  }

  updateStepperBadges();
  populateStep2();
  renderSensorTiles($("step3SensorGrid"), cachedDetects);
  $("step3SensorCount").textContent = cachedDetects.length + " sensor" + (cachedDetects.length === 1 ? "" : "s");
  renderHomeKitCard();
}

async function refreshState(firstLoad) {
  try {
    setupState = await authed("/api/v1/setup/state");
    applyState(firstLoad);
  } catch (e) {
    if (firstLoad) $("setupMsg").textContent = "Could not read the setup status: " + e.message;
  }
  loadHealth();
}

function selectedGuardIp() {
  const sel = $("guardSelect").value;
  return (sel && sel !== "__manual__" ? sel : $("guardIp").value).trim();
}

function fillGuardSelect(devices, keepManual) {
  const sel = $("guardSelect");
  sel.textContent = "";
  for (const d of devices) {
    const o = document.createElement("option");
    o.value = d.ip;
    o.dataset.node = d.node_id || "";
    o.textContent = d.identified
      ? (d.is_nest ? "Nest Guard" : "Weave device") + " at " + d.ip + " · node " + d.node_id
      : "Device at " + d.ip + " (did not introduce itself)";
    sel.append(o);
  }
  const manual = document.createElement("option");
  manual.value = "__manual__";
  manual.textContent = devices.length ? "Enter an address myself…" : "Not found — enter the address myself";
  sel.append(manual);
  if (!devices.length || keepManual) sel.value = "__manual__";
  onGuardSelectChange();
}

function onGuardSelectChange() {
  const sel = $("guardSelect");
  const manual = sel.value === "__manual__";
  $("guardIpRow").classList.toggle("hidden", !manual);
  const opt = sel.selectedOptions[0];
  if (!manual && opt && opt.dataset.node) $("nodeId").value = opt.dataset.node;
}

async function scanForGuard() {
  const btn = $("scanBtn");
  const msg = $("scanMsg");
  const hint = $("serverHost").value.trim() || defaultServerHost();
  btn.disabled = true;
  $("guardSelect").textContent = "";
  const o = document.createElement("option"); o.value = ""; o.textContent = "Searching your network…";
  $("guardSelect").append(o);
  $("guardIpRow").classList.add("hidden");
  msg.textContent = "Scanning your LAN (~15 seconds). Press the Guard's Info (i) button to wake it.";
  try {
    const res = await postJson("/api/v1/setup/scan", { hint });
    const saved = ((setupState && setupState.config) || {}).guard_ip || "";
    fillGuardSelect(res.devices || [], false);
    if (saved && (res.devices || []).some((d) => d.ip === saved)) {
      $("guardSelect").value = saved;
      onGuardSelectChange();
    }
    msg.textContent = (res.devices || []).length
      ? "Found " + res.devices.length + " device" + (res.devices.length === 1 ? "" : "s") + " on " + res.network + "."
      : "Nothing answered on " + res.network + ". Press the Guard's Info (i) button and search again, or use Bluetooth Wi-Fi Setup above.";
  } catch (e) {
    fillGuardSelect([], true);
    msg.textContent = e.message + (e.hint ? " " + e.hint : "");
  } finally {
    btn.disabled = false;
  }
}

function progressLine(container, text, cls) {
  const d = document.createElement("div");
  d.className = cls || "now";
  d.textContent = text;
  container.append(d);
  return d;
}

async function runStep(container, label, fn) {
  const line = progressLine(container, "… " + label, "now");
  try {
    const out = await fn();
    line.className = "done"; line.textContent = "✓ " + label;
    return out;
  } catch (e) {
    line.className = "bad"; line.textContent = "× " + label;
    throw e;
  }
}

async function runSetup() {
  if (setupRunning) return;
  const msg = $("setupMsg");
  const prog = $("progress");
  msg.className = "msg"; msg.textContent = "";
  prog.textContent = "";
  const guardIp = selectedGuardIp();
  const entryKey = $("entryKey").value.replace(/[\\s-]/g, "").toUpperCase();
  const serverHost = $("serverHost").value.trim();
  if (!IPV4_RE.test(guardIp)) { msg.className = "msg err"; msg.textContent = "Choose your Guard from the list, or enter its IP address."; return; }
  if (!/^[A-Z0-9]{6}$/.test(entryKey)) { msg.className = "msg err"; msg.textContent = "Enter the 6-character Entry Key from the bottom of the Guard."; return; }
  if (!serverHost) { msg.className = "msg err"; msg.textContent = "Enter this server's LAN address."; return; }

  setupRunning = true;
  $("setupBtn").disabled = true;
  try {
    const ident = await runStep(prog, "Checking the Guard and its Entry Key", () =>
      postJson("/api/v1/setup/identify", { guard_ip: guardIp, entry_key: entryKey, node_id: $("nodeId").value.trim() }));
    $("nodeId").value = ident.node_id;
    $("fabricId").value = ident.fabric_id;
    const conf = await runStep(prog, "Starting this server's local Weave services", () =>
      postJson("/api/v1/setup/configure", {
        advertise_host: serverHost, guard_ip: guardIp, node_id: ident.node_id,
        fabric_id: ident.fabric_id, account_id: $("accountId").value.trim() || "my-home",
      }));
    const down = Object.entries(conf.services || {}).filter(([, up]) => !up).map(([name]) => name);
    if (down.length) {
      const err = new Error("The " + down.join(", ") + " service did not start.");
      err.hint = "Wait a few seconds and click Set up my Guard again, or open Diagnostic Logs.";
      throw err;
    }
    await runStep(prog, "Pairing the Guard with this server (up to a minute)", () =>
      postJson("/api/v1/setup/enroll", { entry_key: entryKey }));
    $("entryKey").value = "";
    formForced = false;
    msg.className = "msg ok";
    msg.textContent = "Paired! Waiting for the Guard to come online — you can already continue to Step 2.";
    await refreshState(false);
    waitForOnline();
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e.message + (e.hint ? " " + e.hint : "");
    if (e.code === "NODE_ID_NEEDED") $("advanced").open = true;
    await refreshState(false);
  } finally {
    setupRunning = false;
    $("setupBtn").disabled = false;
  }
}

async function waitForOnline() {
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 3000));
    await refreshState(false);
    if (chainState("online") === "ok") return;
  }
}

/* ───────── Step 2: Timezone & Master Passcode ───────── */

function populateStep2() {
  const browserTz = detectBrowserTimezone();
  const serverTz = (setupState && setupState.timezone_name) || "UTC";
  const sel = $("tzSelect");
  if (!sel.options.length) {
    const list = [browserTz];
    if (serverTz && !list.includes(serverTz)) list.push(serverTz);
    for (const tz of COMMON_TIMEZONES) {
      if (!list.includes(tz)) list.push(tz);
    }
    for (const tz of list) {
      const opt = document.createElement("option");
      opt.value = tz;
      opt.textContent = tz === browserTz ? (tz + " (Auto-detected)") : tz;
      sel.append(opt);
    }
    sel.value = serverTz !== "UTC" ? serverTz : browserTz;
  }
  $("tzDetectNote").textContent = "Browser detected: " + browserTz + " · Server currently set to: " + serverTz;
  const tzPill = $("tzStatusPill");
  if (serverTz === browserTz && serverTz !== "UTC") {
    tzPill.className = "pill ok"; tzPill.textContent = "Saved ✓";
  } else if (serverTz && serverTz !== "UTC") {
    tzPill.className = "pill ok"; tzPill.textContent = serverTz;
  } else {
    tzPill.className = "pill warn"; tzPill.textContent = "Needs timezone";
  }

  const hasPin = Boolean(setupState && setupState.has_master_pin);
  const pinPill = $("pinStatusPill");
  pinPill.className = hasPin ? "pill ok" : "pill warn";
  pinPill.textContent = hasPin ? "Set ✓" : "Not set yet";
  $("pinAlreadySet").classList.toggle("hidden", !hasPin);
  $("pinCreateForm").classList.toggle("hidden", hasPin);
  $("step2NextBtn").textContent = hasPin ? "Continue to Step 3 →" : "Skip / Continue to Step 3 →";
}

async function saveTimezone() {
  const tz = $("tzSelect").value.trim();
  const btn = $("saveTzBtn");
  const msg = $("tzMsg");
  if (!tz) return;
  btn.disabled = true;
  msg.className = "msg"; msg.textContent = "Saving timezone…";
  try {
    const res = await putJson("/api/v1/settings", { timezone_name: tz });
    if (setupState) setupState.timezone_name = res.timezone_name || tz;
    msg.className = "msg ok";
    msg.textContent = "✓ Saved timezone: " + (res.timezone_name || tz);
    populateStep2();
    updateStepperBadges();
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = "Could not save timezone: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

async function createMasterPin() {
  const name = $("ownerName").value.trim() || "Owner";
  const pin = $("masterPin").value.trim();
  const confirmPin = $("masterPinConfirm").value.trim();
  const btn = $("createPinBtn");
  const msg = $("pinMsg");
  if (!/^\\d{4,8}$/.test(pin)) {
    msg.className = "msg err"; msg.textContent = "Passcode must be 4 to 8 digits (numbers only)."; return;
  }
  if (pin !== confirmPin) {
    msg.className = "msg err"; msg.textContent = "Passcodes do not match."; return;
  }
  btn.disabled = true;
  msg.className = "msg"; msg.textContent = "Saving Master Passcode…";
  try {
    await postJson("/api/v1/users", { name, pin, role: "Owner" });
    $("masterPin").value = "";
    $("masterPinConfirm").value = "";
    if (setupState) setupState.has_master_pin = true;
    msg.className = "msg ok";
    msg.textContent = "✓ Master Passcode created for " + name + ".";
    populateStep2();
    updateStepperBadges();
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = "Could not create passcode: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

/* ───────── Step 3: Nest Detect Sensors ───────── */

async function refreshDetects() {
  try {
    const res = await authed("/api/v1/detects");
    if (Array.isArray(res.detects)) cachedDetects = res.detects;
  } catch (_) {}
  renderSensorTiles($("step3SensorGrid"), cachedDetects);
  $("step3SensorCount").textContent = cachedDetects.length + " sensor" + (cachedDetects.length === 1 ? "" : "s");
  if (viewMode === "dashboard") renderDashboard();
  updateStepperBadges();
}

/* ───────── Step 4: Phone App QR & Apple HomeKit ───────── */

async function renderAppQr() {
  const url = $("pairUrl").value.trim() || window.location.origin;
  const name = $("pairName").value.trim() || "Home";
  const box = $("appQrBox");
  const dashBox = $("dashQrBox");
  const uriEl = $("pairUriText");
  const dashUri = $("dashQrUri");
  box.innerHTML = "<span>Generating…</span>";
  try {
    const res = await postJson("/api/v1/pairing-qr", { url, home_name: name });
    box.innerHTML = res.svg;
    uriEl.textContent = url + " (" + name + ")";
    if (dashBox) dashBox.innerHTML = res.svg;
    if (dashUri) dashUri.textContent = url;
  } catch (e) {
    box.textContent = e.message;
    if (dashBox) dashBox.textContent = e.message;
  }
}

async function loadHomeKit() {
  try {
    homekitState = await authed("/api/v1/homekit/status");
    renderHomeKitCard();
  } catch (_) {}
}

async function renderHomeKitCard() {
  const hk = homekitState;
  if (!hk) return;
  const pill = $("hkStatusPill");
  const detail = $("hkDetail");
  const box = $("hkQrBox");
  const pinWrap = $("hkPinContainer");
  const pin = $("hkPinText");
  const instr = $("hkInstructions");
  const dashSum = $("dashHkSummary");
  const dashPinWrap = $("dashHkPinWrap");
  const dashPin = $("dashHkPin");

  const isCompose = (setupState && setupState.install) === "compose";

  if (!hk.enabled) {
    pill.className = "pill"; pill.textContent = "Disabled";
    detail.textContent = "Apple HomeKit bridge is optional and currently turned off.";
    box.classList.add("hidden");
    pinWrap.classList.add("hidden");
    instr.classList.remove("hidden");
    if (isCompose) {
      instr.innerHTML =
        '<strong style="font-size:13px">Enable in Docker Compose:</strong>' +
        '<p class="hint" style="margin-top:4px">Re-run <code>sudo ./install.sh</code> and answer <strong>y</strong> to Apple HomeKit, or add these lines to <code>.env</code> and run <code>docker compose up -d</code>:</p>' +
        '<div class="cmd-box mt8">COMPOSE_FILE=docker-compose.yml:docker-compose.homekit.yml<br>NSR_HOMEKIT_ENABLED=1</div>';
    } else {
      instr.innerHTML =
        '<strong style="font-size:13px">Enable on Classic Linux Install:</strong>' +
        '<p class="hint" style="margin-top:4px">Set <code>NSR_HOMEKIT_ENABLED=1</code> in <code>/etc/nest-secure-resurrection.env</code> and restart with:</p>' +
        '<div class="cmd-box mt8">sudo systemctl restart wyse-guard-api</div>';
    }
    if (setupState && setupState.homekit_supported === false) {
      instr.innerHTML += '<p class="hint" style="margin-top:6px;color:var(--warn)">Note: <code>HAP-python</code> is not installed in this runtime yet (included automatically in the latest Docker image).</p>';
    }
    if (dashSum) dashSum.textContent = isCompose
      ? "Apple HomeKit is disabled. Enable via docker-compose.homekit.yml."
      : "Apple HomeKit is disabled. Enable in /etc/nest-secure-resurrection.env.";
    if (dashPinWrap) dashPinWrap.classList.add("hidden");
    return;
  }

  instr.classList.add("hidden");
  if (hk.paired) {
    pill.className = "pill ok"; pill.textContent = "Paired ✓";
    const count = (hk.accessories || []).length;
    detail.textContent = "Paired with Apple Home (" + count + " accessor" + (count === 1 ? "y" : "ies") + ").";
    if (dashSum) dashSum.textContent = "Apple HomeKit paired (" + count + " accessories).";
  } else {
    pill.className = "pill accent"; pill.textContent = "Ready to Pair";
    detail.textContent = "Open Apple Home → + → Add Accessory → scan the QR code or tap More options → " + (hk.bridge_name || "Nest Guard Bridge") + ".";
    if (dashSum) dashSum.textContent = "Apple HomeKit ready to pair in Apple Home:";
  }
  if (hk.setup_code) {
    pin.textContent = hk.setup_code;
    pinWrap.classList.remove("hidden");
    if (dashPin && dashPinWrap) {
      dashPin.textContent = hk.setup_code;
      dashPinWrap.classList.remove("hidden");
    }
  }
  if (hk.setup_uri && !box.dataset.uriRendered) {
    try {
      const qr = await postJson("/api/v1/pairing-qr", { raw_uri: hk.setup_uri });
      box.innerHTML = qr.svg;
      box.dataset.uriRendered = hk.setup_uri;
      box.classList.remove("hidden");
    } catch (_) {}
  }
}

/* ───────── Troubleshooting & Diagnostics Drawer ───────── */

async function loadDiagnostics() {
  const box = $("diagLogBox");
  box.innerHTML = '<div class="hint">Loading sanitized logs…</div>';
  const pills = $("diagMetaPills");
  pills.textContent = "";
  if (setupState) {
    const mk = (t, c) => { const s = document.createElement("span"); s.className = "pill " + (c || ""); s.textContent = t; pills.append(s); };
    mk("Install: " + (setupState.install === "compose" ? "Docker Compose" : "Classic"), "");
    const p = setupState.ports || {};
    mk("Ports: " + [p.directory, p.gateway, p.pairing].filter(Boolean).join("/"), "");
    mk("HomeKit: " + (setupState.homekit_enabled ? "Enabled" : "Off"), setupState.homekit_enabled ? "ok" : "");
    mk("Server BLE: " + (setupState.ble_available ? "Available" : "Unavailable"), setupState.ble_available ? "ok" : "");
    renderChainInto($("diagChain"), setupState.chain);
  }
  try {
    const res = await authed("/api/v1/setup/logs");
    cachedDiagPayload = res;
    if (res.services) {
      for (const [role, info] of Object.entries(res.services)) {
        const s = document.createElement("span");
        s.className = "pill " + (info && info.reachable ? "ok" : "err");
        s.textContent = role + ": " + ((info && info.endpoint) || "?") + (info && info.reachable ? " ✓" : " ×");
        pills.append(s);
      }
    }
    const entries = res.entries || res.logs || res.events || [];
    cachedLogs = entries;
    box.textContent = "";
    if (!entries.length) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.textContent = "No recent diagnostic events recorded yet.";
      box.append(empty);
      return;
    }
    for (const item of entries) {
      const row = document.createElement("div");
      row.className = "log-line";
      const ts = document.createElement("span");
      ts.className = "log-ts";
      const rawTs = item.ts || item.timestamp || item.time || "";
      ts.textContent = typeof rawTs === "number"
        ? new Date(rawTs * 1000).toTimeString().slice(0, 8)
        : String(rawTs).slice(11, 19) || String(rawTs);
      const lvl = document.createElement("span");
      const lvlStr = String(item.level || "info").toLowerCase();
      lvl.className = "log-lvl " + (lvlStr.includes("err") ? "error" : (lvlStr.includes("warn") ? "warn" : "info"));
      lvl.textContent = lvlStr.slice(0, 5);
      const msg = document.createElement("span");
      msg.className = "log-msg";
      const src = item.source || item.component || "";
      const code = item.code ? (" (" + item.code + ")") : "";
      msg.textContent = (src ? "[" + src + "] " : "") + (item.message || item.msg || JSON.stringify(item)) + code;
      row.append(ts, lvl, msg);
      box.append(row);
    }
  } catch (e) {
    box.textContent = "Could not load logs: " + e.message;
  }
}

function openDiagnostics() {
  $("diagDrawerBackdrop").classList.remove("hidden");
  $("diagCopyMsg").textContent = "";
  loadDiagnostics();
}

function closeDiagnostics() {
  $("diagDrawerBackdrop").classList.add("hidden");
}

async function copyDiagnostics() {
  const lines = [
    "=== Nest Secure Resurrection Diagnostics (Sanitized) ===",
    "Timestamp: " + new Date().toISOString(),
    "Install: " + ((setupState && setupState.install) || "unknown"),
    "Ports: " + JSON.stringify((setupState && setupState.ports) || {}),
    "Timezone: " + ((setupState && setupState.timezone_name) || "unknown"),
    "HomeKit enabled: " + Boolean(setupState && setupState.homekit_enabled),
    "Server BLE available: " + Boolean(setupState && setupState.ble_available)
  ];
  if (cachedDiagPayload && cachedDiagPayload.services) {
    lines.push("Services: " + JSON.stringify(cachedDiagPayload.services));
  }
  lines.push("", "--- 5-Step Health Chain ---");
  for (const step of (setupState && setupState.chain) || []) {
    lines.push("[" + String(step.state).toUpperCase() + "] " + step.label + ": " + (step.detail || ""));
    if (step.fix && step.state !== "ok") lines.push("    Fix: " + step.fix);
  }
  lines.push("", "--- Recent Logs ---");
  for (const item of cachedLogs || []) {
    const ts = item.timestamp || item.ts || "";
    const lvl = item.level || "info";
    const src = item.source || item.component || "";
    lines.push(ts + " [" + lvl + "]" + (src ? " [" + src + "]" : "") + " " + (item.message || item.msg || ""));
  }
  try {
    await navigator.clipboard.writeText(lines.join("\\n"));
    $("diagCopyMsg").className = "msg ok";
    $("diagCopyMsg").textContent = "✓ Copied sanitized diagnostics to clipboard.";
  } catch (_) {
    $("diagCopyMsg").className = "msg err";
    $("diagCopyMsg").textContent = "Clipboard copy was blocked by the browser.";
  }
}

/* =====================================================================
 * BUILT-IN PURE-JS WEB BLUETOOTH WoBLE + PASE + WI-FI PROVISIONER
 * Matches server/enrollment/guard_ble_provision.py & pase_crypto.py
 * ===================================================================== */

const WOBLE_SVC_UUID = "0000feaf-0000-1000-8000-00805f9b34fb";
const WOBLE_C1_UUID = "18ee2ef5-263d-4559-959f-4f9c429f9d11"; // Client -> Guard (write)
const WOBLE_C2_UUID = "18ee2ef5-263d-4559-959f-4f9c429f9d12"; // Guard -> Client (notify/indicate)
const WOBLE_HANDSHAKE_REQ = new Uint8Array([0x6E, 0x6C, 0x23, 0x00, 0x00, 0x00, 0xF7, 0x00, 0x06]);

const PASE_P = 0xE0A67598CD1B763BC98C8ABB333E5DDA0CD3AA0E5E1FB5BA8A7B4EABC10BA338FAE06DD4B90FDA70D7CF0CB0C638BE3341BEC0AF8A7330A3307DED2299A0EE606DF035177A239C34A912C202AA5F83B9C4A7CF0235B5316BFC6EFB9A248411258B30B839AF172440F32563056CB67A861158DDD90E6A894C72A5BBEF9E286C6Bn;
const PASE_Q = 0xE950511EAB424B9A19A2AEB4E159B7844C589C4Fn;
const PASE_G = 0xD29D5121B0423C2769AB21843E5A3240FF19CACC792264E3BB6BE4F78EDD1B15C4DFF7F1D905431F0AB16790E1F773B5CE01C804E509066A9919F5195F4ABC58189FD9FF987389CB5BEDF21B4DAB4F8B76A055FFE2770988FE2EC2DE11AD92219F0B351869AC24DA3D7BA87011A701CE8EE7BFE49486ED4527B7186CA4610A75n;

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

function bytesEqualConstTime(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ^ b[i]);
  return diff === 0;
}

function modPos(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, mod) {
  let res = 1n;
  let b = modPos(base, mod);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

function bnToBe(n) {
  if (n === 0n) return new Uint8Array(0);
  let hex = n.toString(16);
  if (hex.length & 1) hex = "0" + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bnFromBe(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function bnToLeFixed(n, size) {
  const out = new Uint8Array(size);
  let v = n;
  for (let i = 0; i < size; i++) {
    out[i] = Number(v & 0xFFn);
    v >>= 8n;
  }
  return out;
}

function bnFromLe(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function randBelowQ(minVal = 0n) {
  const span = PASE_Q - minVal;
  const buf = new Uint8Array(20);
  while (true) {
    crypto.getRandomValues(buf);
    const cand = bnFromBe(buf);
    if (cand < span) return minVal + cand;
  }
}

function weaveBnHashBytes(n) {
  if (n === 0n) return new Uint8Array([0, 0]);
  return concatBytes(new Uint8Array([0]), bnToBe(n));
}

async function sha1(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-1", bytes));
}

async function hmacSha1(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}

async function hkdfSha1(salt, ikm, length) {
  const prk = await hmacSha1(salt, ikm);
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let pos = 0;
  let ctr = 1;
  while (pos < length) {
    t = await hmacSha1(prk, concatBytes(t, new Uint8Array([ctr++])));
    const take = Math.min(t.length, length - pos);
    out.set(t.subarray(0, take), pos);
    pos += take;
  }
  return out;
}

async function weaveAes128Ctr(key16, srcNode, msgId, data) {
  const iv = new Uint8Array(16);
  const dv = new DataView(iv.buffer);
  dv.setBigUint64(0, BigInt(srcNode), false);
  dv.setUint32(8, msgId >>> 0, false);
  dv.setUint32(12, 0, false);
  const key = await crypto.subtle.importKey("raw", key16, { name: "AES-CTR" }, false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CTR", counter: iv, length: 32 }, key, data));
}

async function jpakeZkpHash(zkpg, gr, gx, name) {
  const te = new TextEncoder();
  const parts = [bnToBe(zkpg), bnToBe(gr), bnToBe(gx), te.encode(name)];
  const chunks = [];
  for (const val of parts) {
    const lenBuf = new Uint8Array(2);
    new DataView(lenBuf.buffer).setUint16(0, val.length, false);
    chunks.push(lenBuf, val);
  }
  return bnFromBe(await sha1(concatBytes(...chunks)));
}

async function jpakeGenZkp(x, zkpg, name) {
  const gx = modPow(zkpg, x, PASE_P);
  const r = randBelowQ(0n);
  const gr = modPow(zkpg, r, PASE_P);
  const h = await jpakeZkpHash(zkpg, gr, gx, name);
  const b = modPos(r - x * h, PASE_Q);
  return { gx, gr, b };
}

async function jpakeVerifyZkp(gx, gr, b, zkpg, peerName) {
  if (!(gx > 1n && gx < PASE_P && gr > 0n && gr < PASE_P && b >= 0n && b < PASE_Q)) return false;
  if (modPow(gx, PASE_Q, PASE_P) !== 1n || modPow(gr, PASE_Q, PASE_P) !== 1n) return false;
  const h = await jpakeZkpHash(zkpg, gr, gx, peerName);
  const lhs = (modPow(zkpg, b, PASE_P) * modPow(gx, h % PASE_Q, PASE_P)) % PASE_P;
  return lhs === gr;
}

function hexPad(n, width) {
  return BigInt(n).toString(16).toUpperCase().padStart(width, "0");
}

function buildWifiNetworkInfoTlv(ssid, password) {
  const te = new TextEncoder();
  const ssidBytes = te.encode(ssid);
  const passBytes = te.encode(password);
  if (ssidBytes.length < 1 || ssidBytes.length > 32) throw new Error("Wi-Fi SSID must be 1–32 bytes.");
  if (passBytes.length < 8 || passBytes.length > 63) throw new Error("WPA2 Wi-Fi password must be 8–63 characters.");
  const prof = [0x00, 0x00, 0x03, 0x00]; // 0x00030000 LE (NetworkProvisioning)
  return concatBytes(
    new Uint8Array([0xD5, ...prof, 32, 0]),               // startStructure((0x00030000, 32))
    new Uint8Array([0xC4, ...prof, 34, 0, 1]),            // NetworkType = WiFi (1)
    new Uint8Array([0xCC, ...prof, 64, 0, ssidBytes.length]), ssidBytes, // WiFiSSID
    new Uint8Array([0xC4, ...prof, 65, 0, 2]),            // WiFiMode = Managed (2)
    new Uint8Array([0xC4, ...prof, 66, 0, 1]),            // WiFiRole = Station (1)
    new Uint8Array([0xC4, ...prof, 67, 0, 4]),            // WiFiSecurityType = WPA2Personal (4)
    new Uint8Array([0xD0, ...prof, 68, 0, passBytes.length]), passBytes, // WiFiKey (ByteString)
    new Uint8Array([0x18])                                // endContainer
  );
}

function parseIdentifyDescriptor(raw) {
  const expectedHdr = [0xD5, 0x00, 0x00, 0x0E, 0x00, 0x01, 0x00];
  if (raw.length < 7 || !expectedHdr.every((b, i) => raw[i] === b)) {
    throw new Error("Unexpected IdentifyResponse envelope.");
  }
  let off = 7;
  let deviceId = 0n;
  let fabricId = 0n;
  const lenMap = [1, 2, 4, 8];
  while (off < raw.length) {
    const ctrl = raw[off++];
    if (ctrl === 0x18) return { deviceId, fabricId };
    if ((ctrl & 0xE0) !== 0x20 || off >= raw.length) throw new Error("Malformed IdentifyResponse TLV.");
    const tag = raw[off++];
    const elem = ctrl & 0x1F;
    if (elem <= 0x07) {
      const sz = lenMap[elem & 0x03];
      if (off + sz > raw.length) throw new Error("Truncated IdentifyResponse TLV.");
      if (elem >= 0x04) {
        const val = bnFromLe(raw.subarray(off, off + sz));
        if (tag === 10) deviceId = val;
        if (tag === 11) fabricId = val;
      }
      off += sz;
    } else if (elem === 0x08 || elem === 0x09) {
      // bool
    } else if (elem >= 0x0C && elem <= 0x13) {
      const lsz = lenMap[elem & 0x03];
      if (off + lsz > raw.length) throw new Error("Truncated IdentifyResponse string.");
      const slen = Number(bnFromLe(raw.subarray(off, off + lsz)));
      off += lsz + slen;
      if (off > raw.length) throw new Error("Truncated IdentifyResponse string payload.");
    } else {
      throw new Error("Unsupported IdentifyResponse TLV type 0x" + elem.toString(16));
    }
  }
  return { deviceId, fabricId };
}

class WeaveSessionJS {
  constructor(localNode, peerNode, sessionKeyId = 0x2001) {
    this.localNode = BigInt(localNode);
    this.peerNode = BigInt(peerNode);
    this.sessionKeyId = sessionKeyId;
    this.dataKey = null;
    this.integrityKey = null;
    this.msgId = 100;
    this.exchId = 0x1000;
  }
  nextMid() { return ++this.msgId; }
  nextEid() { return ++this.exchId; }

  encodePlain(profile, messageType, payload, eid, dstOverride) {
    const e = eid == null ? this.nextEid() : eid;
    const mid = this.nextMid();
    const hdr = new Uint8Array(22);
    const dv = new DataView(hdr.buffer);
    dv.setUint16(0, 0x1300, true);
    dv.setUint32(2, mid >>> 0, true);
    dv.setBigUint64(6, this.localNode, true);
    dv.setBigUint64(14, dstOverride != null ? BigInt(dstOverride) : this.peerNode, true);
    const exch = new Uint8Array(8);
    const edv = new DataView(exch.buffer);
    edv.setUint8(0, 0x11);
    edv.setUint8(1, messageType);
    edv.setUint16(2, e & 0xFFFF, true);
    edv.setUint32(4, profile >>> 0, true);
    return concatBytes(hdr, exch, payload);
  }

  async encodeEncrypted(profile, messageType, payload, eid) {
    if (!this.dataKey || !this.integrityKey) throw new Error("Session keys not established.");
    const e = eid == null ? this.nextEid() : eid;
    const mid = this.nextMid();
    const hdr = new Uint8Array(24);
    const dv = new DataView(hdr.buffer);
    dv.setUint16(0, 0x1310, true);
    dv.setUint32(2, mid >>> 0, true);
    dv.setBigUint64(6, this.localNode, true);
    dv.setBigUint64(14, this.peerNode, true);
    dv.setUint16(22, this.sessionKeyId, true);
    const exch = new Uint8Array(8);
    const edv = new DataView(exch.buffer);
    edv.setUint8(0, 0x11);
    edv.setUint8(1, messageType);
    edv.setUint16(2, e & 0xFFFF, true);
    edv.setUint32(4, profile >>> 0, true);
    const inner = concatBytes(exch, payload);
    const nodes = new Uint8Array(16);
    const ndv = new DataView(nodes.buffer);
    ndv.setBigUint64(0, this.localNode, true);
    ndv.setBigUint64(8, this.peerNode, true);
    const mic = await hmacSha1(this.integrityKey, concatBytes(nodes, inner));
    const ct = await weaveAes128Ctr(this.dataKey, this.localNode, mid, concatBytes(inner, mic));
    return concatBytes(hdr, ct);
  }

  async decode(raw) {
    if (raw.length < 14) throw new Error("Truncated Weave message.");
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const headerField = dv.getUint16(0, true);
    const msgId = dv.getUint32(2, true);
    const encryption = (headerField >> 4) & 0xF;
    let off = 6;
    let src = this.peerNode;
    let dst = this.localNode;
    if (headerField & 0x0200) { src = dv.getBigUint64(off, true); off += 8; }
    if (headerField & 0x0100) { dst = dv.getBigUint64(off, true); off += 8; }
    let keyId = 0;
    if (encryption) { keyId = dv.getUint16(off, true); off += 2; }
    const rest = raw.subarray(off);
    let inner, micOk = false;
    if (encryption === 1) {
      if (rest.length < 28 || !this.dataKey || !this.integrityKey) {
        throw new Error("Encrypted response truncated or keys unavailable.");
      }
      const pt = await weaveAes128Ctr(this.dataKey, src, msgId, rest);
      inner = pt.subarray(0, pt.length - 20);
      const rxMic = pt.subarray(pt.length - 20);
      const nodes = new Uint8Array(16);
      const ndv = new DataView(nodes.buffer);
      ndv.setBigUint64(0, src, true);
      ndv.setBigUint64(8, dst, true);
      const expMic = await hmacSha1(this.integrityKey, concatBytes(nodes, inner));
      micOk = bytesEqualConstTime(rxMic, expMic);
    } else if (encryption === 0) {
      inner = rest;
    } else {
      throw new Error("Unsupported encryption type " + encryption);
    }
    const idv = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
    const exchFlags = idv.getUint8(0);
    const mtype = idv.getUint8(1);
    const eid = idv.getUint16(2, true);
    const prof = idv.getUint32(4, true);
    const bodyOff = (exchFlags & 0x02) ? 12 : 8;
    return { enc: encryption, keyId, mid: msgId, src, dst, prof, mtype, eid, body: inner.subarray(bodyOff), micOk };
  }

  async decodePase(raw, expectedEid, expectedTypes) {
    const d = await this.decode(raw);
    if (d.enc !== 0) throw new Error("PASE response must be plaintext.");
    if (d.src !== this.peerNode || d.dst !== this.localNode) throw new Error("PASE peer identity mismatch.");
    if (d.eid !== expectedEid) throw new Error("PASE exchange ID mismatch.");
    if (d.prof === 0 && d.mtype === 1) {
      throw new Error("Wrong 6-character Entry Key. Check the label on the bottom of your Nest Guard.");
    }
    if (d.prof !== 0x00000004 || !expectedTypes.includes(d.mtype)) {
      throw new Error("Unexpected PASE message (profile 0x" + d.prof.toString(16) + ", type " + d.mtype + ").");
    }
    return d;
  }

  async decodeAuthenticated(raw, expectedEid) {
    const d = await this.decode(raw);
    if (d.enc !== 1 || d.keyId !== this.sessionKeyId || !d.micOk) {
      throw new Error("Response failed authenticated MIC check.");
    }
    if (d.src !== this.peerNode || d.dst !== this.localNode) throw new Error("Response peer identity mismatch.");
    if (d.eid !== expectedEid) throw new Error("Unexpected exchange ID.");
    return d;
  }
}

class WoBleFramerJS {
  constructor(maxFrag = 120) {
    this.maxFrag = maxFrag;
    this.ready = false;
    this.remoteWin = 3;
    this.txSeq = 0;
    this.lastAckedTx = -1;
    this.rxChunks = [];
    this.rxExpected = 0;
    this.rxLastSeq = 0;
    this.hasUnackedRx = false;
    this.rxUnacked = 0;
  }

  buildFragment(msg, offset) {
    const first = offset === 0;
    const includeAck = this.hasUnackedRx;
    let flags = first ? 0x01 : 0x02;
    if (includeAck) flags |= 0x08;
    const hdrSize = 1 + (includeAck ? 1 : 0) + 1 + (first ? 2 : 0);
    const chunkLen = Math.min(this.maxFrag - hdrSize, msg.length - offset);
    if (offset + chunkLen >= msg.length) flags |= 0x04;
    const frag = new Uint8Array(hdrSize + chunkLen);
    let idx = 0;
    frag[idx++] = flags;
    if (includeAck) {
      frag[idx++] = this.rxLastSeq;
      this.hasUnackedRx = false;
      this.rxUnacked = 0;
    }
    const seq = this.txSeq;
    frag[idx++] = seq;
    this.txSeq = (this.txSeq + 1) & 0xFF;
    if (first) {
      new DataView(frag.buffer).setUint16(idx, msg.length, true);
      idx += 2;
    }
    frag.set(msg.subarray(offset, offset + chunkLen), idx);
    return { seq, pkt: frag, chunkLen };
  }

  encodeWeaveFrame(rawWeave) {
    const msg = new Uint8Array(2 + rawWeave.length);
    new DataView(msg.buffer).setUint16(0, rawWeave.length, true);
    msg.set(rawWeave, 2);
    const packets = [];
    let offset = 0;
    while (offset < msg.length) {
      const { seq, pkt, chunkLen } = this.buildFragment(msg, offset);
      packets.push({ seq, pkt });
      offset += chunkLen;
    }
    return packets;
  }

  buildStandaloneAck() {
    const seq = this.txSeq;
    this.txSeq = (this.txSeq + 1) & 0xFF;
    this.hasUnackedRx = false;
    this.rxUnacked = 0;
    return { seq, pkt: new Uint8Array([0x08, this.rxLastSeq, seq]) };
  }

  handleRxPacket(val) {
    if (!val || !val.length) return { event: "ack", payload: null, needsAck: false };
    if (!this.ready && val.length === 6 && val[0] === 0x6E && val[1] === 0x6C) {
      this.remoteWin = Math.max(val[5], 2);
      const selFrag = val[3] | (val[4] << 8);
      if (selFrag >= 20) this.maxFrag = selFrag;
      this.rxLastSeq = 0;
      this.hasUnackedRx = true;
      this.rxUnacked = 1;
      this.ready = true;
      return { event: "ready", payload: val, needsAck: false };
    }
    const flags = val[0];
    let idx = 1;
    if (flags & 0x08) {
      if (idx < val.length) {
        const acked = val[idx++];
        if (this.lastAckedTx < 0 || acked > this.lastAckedTx || (this.lastAckedTx - acked) > 128) {
          this.lastAckedTx = acked;
        }
      }
    }
    if (idx >= val.length) return { event: "ack", payload: null, needsAck: false };
    const seq = val[idx++];
    this.rxLastSeq = seq;
    this.hasUnackedRx = true;
    this.rxUnacked += 1;
    if ((flags & 0x07) === 0) return { event: "ack", payload: null, needsAck: false };
    if (flags & 0x01) {
      if (idx + 2 > val.length) return { event: "frag", payload: null, needsAck: false };
      this.rxExpected = new DataView(val.buffer, val.byteOffset, val.byteLength).getUint16(idx, true);
      idx += 2;
      this.rxChunks = [];
    }
    if (idx < val.length) this.rxChunks.push(val.slice(idx));
    if ((flags & 0x04) === 0) return { event: "frag", payload: null, needsAck: true };
    const full = concatBytes(...this.rxChunks);
    if (full.length >= 2) {
      const wlen = new DataView(full.buffer).getUint16(0, true);
      return { event: "frame", payload: full.subarray(2, Math.min(full.length, 2 + wlen)), needsAck: false };
    }
    return { event: "frame", payload: full, needsAck: false };
  }
}

class WebBleWoBleTransport {
  constructor(device) {
    this.device = device;
    this.framer = new WoBleFramerJS(120);
    this.c1 = null;
    this.c2 = null;
    this._writeChain = Promise.resolve();
    this._rxQueue = [];
    this._rxWaiters = [];
    this._ackWaiters = [];
    this._readyResolve = null;
    this._readyReject = null;
    this._readyTimer = null;
    this._disconnected = false;
    this._onC2Bound = (ev) => this._onC2(ev);
    this._onDiscBound = () => this._onDisconnect();
  }

  _onDisconnect() {
    this._disconnected = true;
    const discErr = new Error("Nest Guard disconnected over Bluetooth.");
    if (this._readyTimer) { clearTimeout(this._readyTimer); this._readyTimer = null; }
    if (this._readyReject) {
      const rej = this._readyReject;
      this._readyResolve = null;
      this._readyReject = null;
      rej(discErr);
    }
    while (this._ackWaiters.length) this._ackWaiters.shift()(discErr);
    while (this._rxWaiters.length) this._rxWaiters.shift()(null, discErr);
  }

  _enqueueWrite(bytes) {
    const run = async () => {
      if (this.c1.writeValueWithResponse) await this.c1.writeValueWithResponse(bytes);
      else await this.c1.writeValue(bytes);
    };
    this._writeChain = this._writeChain.then(run, run);
    return this._writeChain;
  }

  _sendAckNow() {
    if (!this.framer.hasUnackedRx || this._disconnected) return Promise.resolve();
    return this._enqueueWrite(this.framer.buildStandaloneAck().pkt);
  }

  _scheduleDelayedAck(expSeq) {
    setTimeout(() => {
      if (this.framer.hasUnackedRx && this.framer.rxLastSeq === expSeq && !this._disconnected) {
        this._enqueueWrite(this.framer.buildStandaloneAck().pkt).catch(() => {});
      }
    }, 150);
  }

  async connect() {
    if (this.device && this.device.addEventListener) {
      this.device.addEventListener("gattserverdisconnected", this._onDiscBound);
    }
    const server = await this.device.gatt.connect();
    const svc = await server.getPrimaryService(WOBLE_SVC_UUID);
    this.c1 = await svc.getCharacteristic(WOBLE_C1_UUID);
    this.c2 = await svc.getCharacteristic(WOBLE_C2_UUID);
    const readyPromise = new Promise((resolve, reject) => {
      this._readyResolve = () => {
        if (this._readyTimer) { clearTimeout(this._readyTimer); this._readyTimer = null; }
        this._readyResolve = null;
        this._readyReject = null;
        resolve();
      };
      this._readyReject = (err) => {
        if (this._readyTimer) { clearTimeout(this._readyTimer); this._readyTimer = null; }
        this._readyResolve = null;
        this._readyReject = null;
        reject(err);
      };
      this._readyTimer = setTimeout(() => {
        if (this._readyReject) this._readyReject(new Error("Timed out waiting for Nest Guard WoBLE handshake."));
      }, 15000);
    });
    // Prevent unhandled rejection if write/startNotifications throws before readyPromise is awaited.
    readyPromise.catch(() => {});
    this.c2.addEventListener("characteristicvaluechanged", this._onC2Bound);
    try {
      // BTP on Nest Guard 1.4-7 requires writing the capabilities request to C1
      // BEFORE enabling indications on C2.
      await this._enqueueWrite(WOBLE_HANDSHAKE_REQ);
      await this.c2.startNotifications();
      await readyPromise;
    } finally {
      if (this._readyTimer) { clearTimeout(this._readyTimer); this._readyTimer = null; }
      this._readyResolve = null;
      this._readyReject = null;
    }
    await this._sendAckNow();
  }

  async close() {
    try { if (this.device && this.device.removeEventListener) this.device.removeEventListener("gattserverdisconnected", this._onDiscBound); } catch (_) {}
    try { if (this.c2) this.c2.removeEventListener("characteristicvaluechanged", this._onC2Bound); } catch (_) {}
    try { if (this.device && this.device.gatt && this.device.gatt.connected) this.device.gatt.disconnect(); } catch (_) {}
  }

  _onC2(ev) {
    const dv = ev.target.value;
    const data = new Uint8Array(dv.buffer.slice(dv.byteOffset, dv.byteOffset + dv.byteLength));
    const res = this.framer.handleRxPacket(data);
    while (this._ackWaiters.length) this._ackWaiters.shift()(null);
    if (res.event === "ready") {
      if (this._readyResolve) { const r = this._readyResolve; this._readyResolve = null; r(); }
    } else if (res.event === "frame" && res.payload) {
      if (this._rxWaiters.length) this._rxWaiters.shift()(res.payload, null);
      else this._rxQueue.push(res.payload);
      this._scheduleDelayedAck(this.framer.rxLastSeq);
    } else if (res.needsAck) {
      this._sendAckNow().catch(() => {});
    } else if (res.event === "ack" && this.framer.hasUnackedRx && this.framer.rxUnacked >= Math.max(this.framer.remoteWin - 1, 1)) {
      this._scheduleDelayedAck(this.framer.rxLastSeq);
    }
  }

  async sendFrame(rawWeave) {
    const msg = new Uint8Array(2 + rawWeave.length);
    new DataView(msg.buffer).setUint16(0, rawWeave.length, true);
    msg.set(rawWeave, 2);
    let offset = 0;
    while (offset < msg.length) {
      const seq = this.framer.txSeq;
      while (true) {
        if (this._disconnected) throw new Error("Nest Guard disconnected over Bluetooth.");
        const unacked = this.framer.lastAckedTx < 0
          ? (seq + 1)
          : ((seq - this.framer.lastAckedTx) & 0xFF);
        if (unacked < this.framer.remoteWin) break;
        await new Promise((resolve, reject) => {
          const onAck = (err) => {
            clearTimeout(t);
            if (err) reject(err);
            else resolve();
          };
          const t = setTimeout(() => {
            const idx = this._ackWaiters.indexOf(onAck);
            if (idx >= 0) this._ackWaiters.splice(idx, 1);
            reject(new Error("Timed out waiting for Nest Guard BTP acknowledgement."));
          }, 10000);
          this._ackWaiters.push(onAck);
        });
      }
      const { pkt, chunkLen } = this.framer.buildFragment(msg, offset);
      offset += chunkLen;
      await this._enqueueWrite(pkt);
    }
  }

  waitRx(timeoutMs = 15000) {
    if (this._rxQueue.length) return Promise.resolve(this._rxQueue.shift());
    if (this._disconnected) return Promise.reject(new Error("Nest Guard disconnected over Bluetooth."));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this._rxWaiters.indexOf(onMsg);
        if (idx >= 0) this._rxWaiters.splice(idx, 1);
        reject(new Error("Timed out waiting for Nest Guard over Bluetooth."));
      }, timeoutMs);
      const onMsg = (payload, err) => {
        clearTimeout(timer);
        if (err) reject(err);
        else resolve(payload);
      };
      this._rxWaiters.push(onMsg);
    });
  }
}

function buildIdentifyRequestPayload() {
  const criteria = new Uint8Array(16);
  const cdv = new DataView(criteria.buffer);
  cdv.setBigUint64(0, 0xFFFFFFFFFFFFFFFFn, true);
  cdv.setUint32(8, 0, true);
  cdv.setUint16(12, 0xFFFF, true);
  cdv.setUint16(14, 0xFFFF, true);
  return criteria;
}

async function discoverNodeIdOverWoBle(transport) {
  const probe = new WeaveSessionJS(0x99n, 0xFFFFFFFFFFFFFFFFn, 0x2001);
  const criteria = buildIdentifyRequestPayload();
  const eid = probe.nextEid();
  await transport.sendFrame(probe.encodePlain(0x0000000E, 1, criteria, eid, 0xFFFFFFFFFFFFFFFFn));
  const raw = await transport.waitRx(6000);
  const dec = await probe.decode(raw);
  if (dec.prof === 0x0000000E && dec.mtype === 2) {
    try {
      const parsed = parseIdentifyDescriptor(dec.body);
      if (parsed.deviceId && parsed.deviceId !== 0n) return parsed.deviceId;
    } catch (_) {}
  }
  if (dec.src && dec.src !== 0n && dec.src !== 0xFFFFFFFFFFFFFFFFn) return dec.src;
  throw new Error("Could not read Guard Node ID automatically.");
}

async function establishPaseOverBle(transport, peerNode, entryKey) {
  const code = new TextEncoder().encode(entryKey.trim().toUpperCase());
  if (code.length !== 6) throw new Error("Entry Key must be 6 characters.");
  const localNode = 0x99n;
  const sessionKeyId = 0x2001;
  const protocolConfig = 0x235A0001;
  const session = new WeaveSessionJS(localNode, peerNode, sessionKeyId);
  const paseEid = session.nextEid();
  const localCtx = "I," + hexPad(localNode, 16) + "," + hexPad(peerNode, 16) + "," + hexPad(sessionKeyId, 4) + ",1,1,T," + hexPad(protocolConfig, 8) + ",00";
  const peerCtx = "R," + hexPad(peerNode, 16) + "," + hexPad(localNode, 16) + "," + hexPad(sessionKeyId, 4) + ",1,1,T," + hexPad(protocolConfig, 8) + ",00";

  const xa = randBelowQ(0n);
  const xb = randBelowQ(1n);
  const z1 = await jpakeGenZkp(xa, PASE_G, localCtx);
  const z2 = await jpakeGenZkp(xb, PASE_G, localCtx);
  const hdr1 = new Uint8Array(12);
  const h1dv = new DataView(hdr1.buffer);
  h1dv.setUint32(0, (sessionKeyId | (1 << 16) | (1 << 20) | 0x80000000) >>> 0, true);
  h1dv.setUint32(4, (32 | (32 << 8) | (5 << 16)) >>> 0, true);
  h1dv.setUint32(8, protocolConfig >>> 0, true);
  const step1 = concatBytes(
    hdr1,
    bnToLeFixed(z1.gx, 128), bnToLeFixed(z2.gx, 128),
    bnToLeFixed(z1.gr, 128), bnToLeFixed(z1.b, 20),
    bnToLeFixed(z2.gr, 128), bnToLeFixed(z2.b, 20)
  );
  await transport.sendFrame(session.encodePlain(0x00000004, 1, step1, paseEid));

  const r1 = await session.decodePase(await transport.waitRx(15000), paseEid, [2]);
  const r2 = await session.decodePase(await transport.waitRx(15000), paseEid, [3]);

  const take = (buf, st, len) => {
    if (len < 0 || st.off + len > buf.length) throw new Error("Truncated PASE payload.");
    const slice = buf.subarray(st.off, st.off + len);
    st.off += len;
    return bnFromLe(slice);
  };

  const b1 = r1.body;
  const s1 = new DataView(b1.buffer, b1.byteOffset, b1.byteLength).getUint32(0, true);
  const gxSz = (s1 & 0xFF) * 4, grSz = ((s1 >> 8) & 0xFF) * 4, zkpSz = ((s1 >> 16) & 0xFF) * 4;
  const st1 = { off: 4 };
  const gxc = take(b1, st1, gxSz), gxd = take(b1, st1, gxSz);
  const grc = take(b1, st1, grSz), bc = take(b1, st1, zkpSz);
  const grd = take(b1, st1, grSz), bd = take(b1, st1, zkpSz);

  const b2 = r2.body;
  const s2 = new DataView(b2.buffer, b2.byteOffset, b2.byteLength).getUint32(0, true);
  const gx2Sz = (s2 & 0xFF) * 4, gr2Sz = ((s2 >> 8) & 0xFF) * 4, zkp2Sz = ((s2 >> 16) & 0xFF) * 4;
  const st2 = { off: 4 };
  const xResp = take(b2, st2, gx2Sz), grResp = take(b2, st2, gr2Sz), bResp = take(b2, st2, zkp2Sz);

  const v1 = await jpakeVerifyZkp(gxc, grc, bc, PASE_G, peerCtx);
  const v2 = await jpakeVerifyZkp(gxd, grd, bd, PASE_G, peerCtx);
  const v3 = await jpakeVerifyZkp(xResp, grResp, bResp, (gxc * z1.gx * z2.gx) % PASE_P, peerCtx);
  if (!(v1 && v2 && v3)) throw new Error("PASE verification failed — double-check your 6-character Entry Key.");

  const secret = bnFromBe(code);
  const shared = modPow((xResp * modPow(modPow(gxd, xb, PASE_P), PASE_Q - secret, PASE_P)) % PASE_P, xb, PASE_P);
  const initZkp = await jpakeGenZkp((xb * secret) % PASE_Q, (z1.gx * gxc * gxd) % PASE_P, localCtx);
  const salt = concatBytes(await sha1(weaveBnHashBytes(initZkp.gr)), await sha1(weaveBnHashBytes(grResp)));
  const km = await hkdfSha1(salt, weaveBnHashBytes(shared), 56);
  session.dataKey = km.slice(0, 16);
  session.integrityKey = km.slice(16, 36);
  const confKey = km.slice(36, 56);
  const respConf = await sha1(confKey);
  const initConf = await sha1(respConf);

  const hdr2 = new Uint8Array(4);
  new DataView(hdr2.buffer).setUint32(0, (32 | (32 << 8) | (5 << 16) | (5 << 24)) >>> 0, true);
  const step2 = concatBytes(
    hdr2, bnToLeFixed(initZkp.gx, 128), bnToLeFixed(initZkp.gr, 128), bnToLeFixed(initZkp.b, 20), initConf
  );
  await transport.sendFrame(session.encodePlain(0x00000004, 4, step2, paseEid));
  const r3 = await session.decodePase(await transport.waitRx(15000), paseEid, [5]);
  if (!bytesEqualConstTime(r3.body, respConf)) {
    throw new Error("Entry Key rejected by Nest Guard (0 vs O, 1 vs I?).");
  }
  return session;
}

const WEAVE_EXPECTED = {
  Echo: [0x00000001, 2],
  Identify: [0x0000000E, 2],
  AddNetworkV2: [0x00000003, 4],
};

async function executeBleWeaveRequest(transport, session, name, profile, mtype, payload, timeoutMs = 15000) {
  const eid = session.nextEid();
  const frame = await session.encodeEncrypted(profile, mtype, payload, eid);
  await transport.sendFrame(frame);
  const dec = await session.decodeAuthenticated(await transport.waitRx(timeoutMs), eid);
  if (dec.prof === 0 && dec.mtype === 1) {
    if (dec.body.length < 6) throw new Error("Truncated Weave StatusReport.");
    const dv = new DataView(dec.body.buffer, dec.body.byteOffset, dec.body.byteLength);
    const sp = dv.getUint32(0, true);
    const sc = dv.getUint16(4, true);
    if (sp !== 0 || sc !== 0) {
      if (sp === 0x00000004) {
        throw new Error("Wrong 6-character Entry Key or authentication rejected. Check the label on the bottom of your Nest Guard.");
      }
      if (sp === 0x00000003 || name === "TestConnectivity") {
        if (sc === 0x0002) throw new Error("Wi-Fi network not found. Check your 2.4 GHz network name (SSID) and try again.");
        if (sc === 0x0003) throw new Error("Wrong Wi-Fi password or Nest Guard could not authenticate with your router.");
        if (sc === 0x0004) throw new Error("Nest Guard connected to Wi-Fi but did not receive an IP address from your router.");
        if (sc === 0x0008) throw new Error("Nest Guard's saved Wi-Fi list is full. Factory-reset the Guard and try again.");
        throw new Error("Guard could not join that Wi-Fi network (status 0x" + sc.toString(16) + "). Check the 2.4 GHz Wi-Fi name and password.");
      }
      throw new Error(name + " failed (Weave status 0x" + sp.toString(16) + " / 0x" + sc.toString(16) + ").");
    }
    return dec;
  }
  const exp = WEAVE_EXPECTED[name];
  if (!exp || dec.prof !== exp[0] || dec.mtype !== exp[1]) {
    throw new Error("Unexpected response to " + name + ".");
  }
  return dec;
}

/* ───────── BLE Modal UI Logic ───────── */

function openBleModal() {
  $("bleModalBackdrop").classList.remove("hidden");
  $("bleProgress").textContent = "";
  $("bleStatusMsg").textContent = "";
  const existingKey = $("entryKey").value.trim().toUpperCase();
  if (existingKey && !$("bleEntryKey").value) $("bleEntryKey").value = existingKey;
  if (existingKey && !$("srvBleKey").value) $("srvBleKey").value = existingKey;

  const hasWebBle = Boolean(typeof navigator !== "undefined" && navigator.bluetooth && window.isSecureContext && window.crypto && crypto.subtle);
  $("bleWebSection").classList.toggle("hidden", !hasWebBle);
  $("bleFallbackSection").classList.toggle("hidden", hasWebBle);

  if (!hasWebBle) {
    const title = $("bleFallbackReasonTitle");
    const text = $("bleFallbackReasonText");
    if (!window.isSecureContext) {
      title.textContent = "Browser Bluetooth requires HTTPS or localhost";
      text.textContent = "You opened this page over plain HTTP on your LAN (" + window.location.origin + "). Browsers only allow Web Bluetooth on HTTPS or http://localhost — use one of the easy options below instead:";
    } else {
      title.textContent = "Your current browser does not support Web Bluetooth";
      text.textContent = "Web Bluetooth is supported in Google Chrome and Microsoft Edge on Mac, Windows, Linux, and Android. You can switch to Chrome/Edge or use one of the options below:";
    }
    const srvAvail = Boolean(setupState && setupState.ble_available);
    $("bleServerSection").classList.toggle("hidden", !srvAvail);
  }
}

function closeBleModal() {
  $("bleModalBackdrop").classList.add("hidden");
}

async function runWebBleProvision() {
  const entryKey = $("bleEntryKey").value.replace(/[\\s-]/g, "").toUpperCase();
  const ssid = $("bleSsid").value.trim();
  const wifiPass = $("bleWifiPass").value;
  const manualNode = $("bleNodeId").value.trim().replace(/^0x/i, "");
  const prog = $("bleProgress");
  const msg = $("bleStatusMsg");
  prog.textContent = "";
  msg.className = "msg"; msg.textContent = "";

  if (!/^[A-Z0-9]{6}$/.test(entryKey)) { msg.className = "msg err"; msg.textContent = "Enter the 6-character Entry Key from the bottom of Nest Guard."; return; }
  if (!ssid) { msg.className = "msg err"; msg.textContent = "Enter your home Wi-Fi name (SSID)."; return; }
  if (wifiPass.length < 8) { msg.className = "msg err"; msg.textContent = "WPA2 Wi-Fi password must be at least 8 characters."; return; }
  if (manualNode && !HEX16_RE.test(manualNode)) { msg.className = "msg err"; msg.textContent = "Guard Node ID must be 16 hexadecimal characters."; return; }

  const btn = $("bleStartBtn");
  btn.disabled = true;
  let transport = null;
  try {
    const device = await runStep(prog, "Select Nest Guard in the Bluetooth picker", () =>
      navigator.bluetooth.requestDevice({ acceptAllDevices: true, optionalServices: [WOBLE_SVC_UUID] }));
    transport = new WebBleWoBleTransport(device);
    await runStep(prog, "Connect & complete WoBLE handshake", () => transport.connect());

    let peerNode = manualNode ? BigInt("0x" + manualNode) : 0n;
    if (peerNode === 0n) {
      peerNode = await runStep(prog, "Read Guard Node ID over Bluetooth", async () => {
        try {
          return await discoverNodeIdOverWoBle(transport);
        } catch (e) {
          $("bleAdvDetails").open = true;
          throw new Error("Could not auto-detect Guard Node ID over Bluetooth — expand Optional Node ID above and enter the 16-char EUI-64 printed on the bottom of Guard.");
        }
      });
    }

    const session = await runStep(prog, "Authenticate with 6-character Entry Key (PASE)", () =>
      establishPaseOverBle(transport, peerNode, entryKey));

    await executeBleWeaveRequest(transport, session, "Echo", 0x00000001, 1, new TextEncoder().encode("hello"));

    let fabricId = await runStep(prog, "Check Weave Fabric on Nest Guard", async () => {
      const ident = await executeBleWeaveRequest(transport, session, "Identify", 0x0000000E, 1, buildIdentifyRequestPayload());
      let fid = parseIdentifyDescriptor(ident.body).fabricId;
      if (fid === 0n) {
        await executeBleWeaveRequest(transport, session, "CreateFabric", 0x00000005, 1, new Uint8Array(0));
        const ident2 = await executeBleWeaveRequest(transport, session, "Identify", 0x0000000E, 1, buildIdentifyRequestPayload());
        fid = parseIdentifyDescriptor(ident2.body).fabricId;
      }
      return fid;
    });

    const netId = await runStep(prog, "Save Wi-Fi credentials on Nest Guard", async () => {
      const tlv = buildWifiNetworkInfoTlv(ssid, wifiPass);
      const addResp = await executeBleWeaveRequest(transport, session, "AddNetworkV2", 0x00000003, 14, tlv);
      if (addResp.body.length !== 4) throw new Error("Unexpected AddNetworkComplete response.");
      const id = new DataView(addResp.body.buffer, addResp.body.byteOffset, 4).getUint32(0, true);
      const idLe = new Uint8Array(4);
      new DataView(idLe.buffer).setUint32(0, id, true);
      await executeBleWeaveRequest(transport, session, "EnableNetwork", 0x00000003, 7, idLe);
      return id;
    });

    await runStep(prog, "Test Wi-Fi connectivity (up to 45 seconds)", async () => {
      const idLe = new Uint8Array(4);
      new DataView(idLe.buffer).setUint32(0, netId, true);
      try {
        return await executeBleWeaveRequest(transport, session, "TestConnectivity", 0x00000003, 9, idLe, 45000);
      } catch (err) {
        try { await executeBleWeaveRequest(transport, session, "RemoveNetwork", 0x00000003, 6, idLe, 6000); } catch (_) {}
        throw err;
      }
    });

    const nodeHex = peerNode.toString(16).padStart(16, "0");
    const fabHex = fabricId.toString(16).padStart(16, "0");
    $("entryKey").value = entryKey;
    $("nodeId").value = nodeHex;
    if (fabricId !== 0n) $("fabricId").value = fabHex;

    msg.className = "msg ok";
    msg.textContent = "✓ Nest Guard is now on Wi-Fi! Node " + nodeHex + ". Closing and searching your LAN…";
    setTimeout(() => { closeBleModal(); scanForGuard(); }, 1800);
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e && e.name === "NotFoundError" ? "Bluetooth picker cancelled." : (e.message || String(e));
  } finally {
    if (transport) await transport.close();
    btn.disabled = false;
  }
}

/* ───────── Optional Server-Side BLE Fallback ───────── */

async function runServerBleScan() {
  const btn = $("srvBleScanBtn");
  const sel = $("srvBleSelect");
  const msg = $("srvBleMsg");
  btn.disabled = true;
  msg.className = "msg"; msg.textContent = "Scanning nearby Bluetooth devices from the server (10s)…";
  try {
    const res = await postJson("/api/v1/setup/ble-scan", {});
    const guards = res.guards || res.devices || [];
    sel.textContent = "";
    if (!guards.length) {
      const o = document.createElement("option"); o.value = ""; o.textContent = "No pulsing-blue Guards found nearby";
      sel.append(o);
      msg.textContent = "No Guard found. Make sure it is pulsing blue and close to the server.";
    } else {
      for (const g of guards) {
        const o = document.createElement("option");
        o.value = g.address || "";
        o.dataset.node = g.node_id_hex || g.node_id || "";
        o.textContent = "Nest Guard " + (g.node_id_hex || g.node_id || g.address) + (g.rssi ? (" (" + g.rssi + " dBm)") : "");
        sel.append(o);
      }
      msg.className = "msg ok";
      msg.textContent = "Found " + guards.length + " Nest Guard(s) over server Bluetooth.";
    }
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e.message + (e.hint ? " " + e.hint : "");
  } finally {
    btn.disabled = false;
  }
}

async function runServerBleWifi() {
  const sel = $("srvBleSelect");
  const opt = sel.selectedOptions[0];
  const address = sel.value;
  const nodeId = (opt && opt.dataset.node) || "";
  const entryKey = $("srvBleKey").value.replace(/[\\s-]/g, "").toUpperCase();
  const ssid = $("srvBleSsid").value.trim();
  const password = $("srvBlePass").value;
  const msg = $("srvBleMsg");
  if (!address) { msg.className = "msg err"; msg.textContent = "Scan and select a Nest Guard first."; return; }
  if (!/^[A-Z0-9]{6}$/.test(entryKey)) { msg.className = "msg err"; msg.textContent = "Enter the 6-character Entry Key."; return; }
  if (!ssid || password.length < 8) { msg.className = "msg err"; msg.textContent = "Enter your Wi-Fi SSID and WPA2 password (8+ chars)."; return; }
  const btn = $("srvBleRunBtn");
  btn.disabled = true;
  msg.className = "msg"; msg.textContent = "Provisioning Wi-Fi via server Bluetooth (up to 60s)…";
  try {
    const res = await postJson("/api/v1/setup/ble-wifi", {
      address, node_id: nodeId, entry_key: entryKey, ssid, password
    });
    $("entryKey").value = entryKey;
    if (res.node_id) $("nodeId").value = res.node_id;
    if (res.fabric_id) $("fabricId").value = res.fabric_id;
    msg.className = "msg ok";
    msg.textContent = "✓ Guard connected to Wi-Fi! Returning to Step 1 and searching LAN…";
    setTimeout(() => { closeBleModal(); scanForGuard(); }, 1800);
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e.message + (e.hint ? " " + e.hint : "");
  } finally {
    btn.disabled = false;
  }
}

/* ───────── Auth & Event Wiring ───────── */

let pendingFragmentStep = null;

async function unlockWithToken(tok) {
  const msg = $("unlockMsg");
  apiToken = (tok || "").trim();
  if (!apiToken) { msg.textContent = "Enter the access key first."; return; }
  msg.textContent = "Checking the access key…";
  try {
    setupState = await authed("/api/v1/setup/state");
    $("unlockCard").classList.add("hidden");
    $("authedArea").classList.remove("hidden");
    $("openDiagBtn").classList.remove("hidden");
    const locHost = window.location.hostname;
    const hintHost = defaultServerHost();
    if ((locHost === "127.0.0.1" || locHost === "localhost") && hintHost) {
      const portPart = window.location.port ? (":" + window.location.port) : "";
      $("pairUrl").value = window.location.protocol + "//" + hintHost + portPart;
    } else {
      $("pairUrl").value = window.location.origin;
    }
    applyState(true);
    if (pendingFragmentStep) {
      const targetStep = pendingFragmentStep;
      pendingFragmentStep = null;
      setViewMode("wizard", targetStep);
    }
    renderAppQr();
    loadHomeKit();
    refreshDetects();
    if (setupState.can_configure && chainState("paired") !== "ok") scanForGuard();
    else fillGuardSelect([], true);
  } catch (e) {
    apiToken = "";
    msg.className = "msg err";
    msg.textContent = "Unlock failed: " + e.message;
  }
}

$("unlockBtn").onclick = () => unlockWithToken($("tokenInput").value);
$("tokenInput").addEventListener("keydown", (ev) => { if (ev.key === "Enter") unlockWithToken($("tokenInput").value); });

// Stepper clicks
document.querySelectorAll(".step-tab").forEach((btn) => {
  btn.onclick = () => goToStep(Number(btn.dataset.step));
});

// Dashboard quick actions
$("dashBtnQr").onclick = () => setViewMode("wizard", 4);
$("dashEditQrBtn").onclick = () => setViewMode("wizard", 4);
$("dashBtnSensor").onclick = () => setViewMode("wizard", 3);
$("dashAddSensorBtn").onclick = () => setViewMode("wizard", 3);
$("dashBtnHomeKit").onclick = () => setViewMode("wizard", 4);
$("dashBtnPasscode").onclick = () => setViewMode("wizard", 2);
$("dashBtnWizard").onclick = () => { formForced = false; setViewMode("wizard", 1); };
$("dashBtnDiag").onclick = openDiagnostics;
$("dashViewLogsBtn").onclick = openDiagnostics;
$("dashRefreshBtn").onclick = () => { refreshState(false); refreshDetects(); loadHomeKit(); };
$("backToDashBtn").onclick = () => setViewMode("dashboard");

// Step 1 controls
$("refreshStateBtn").onclick = () => refreshState(false);
$("scanBtn").onclick = scanForGuard;
$("guardSelect").onchange = onGuardSelectChange;
$("setupBtn").onclick = runSetup;
$("showFormBtn").onclick = () => { formForced = true; applyState(false); scanForGuard(); };
$("step1DoneNextBtn").onclick = () => goToStep(2);
$("step1SkipBtn").onclick = () => goToStep(2);
$("step1DiagBtn").onclick = openDiagnostics;
$("openBleBtn").onclick = openBleModal;

// Step 2 controls
$("saveTzBtn").onclick = saveTimezone;
$("createPinBtn").onclick = createMasterPin;
$("step2BackBtn").onclick = () => goToStep(1);
$("step2NextBtn").onclick = () => goToStep(3);

// Step 3 controls
$("step3BackBtn").onclick = () => goToStep(2);
$("step3NextBtn").onclick = () => goToStep(4);
$("pairDetBtn").onclick = async () => {
  const btn = $("pairDetBtn");
  const msg = $("pairDetMsg");
  const code = $("detCode").value.replace(/[\\s-]/g, "").toUpperCase();
  if (code.length !== 6) { msg.className = "msg err"; msg.textContent = "Enter the 6-character Entry Key."; return; }
  btn.disabled = true;
  msg.className = "msg"; msg.textContent = "Pairing Nest Detect over Thread (up to 60s)…";
  try {
    const res = await postJson("/api/v1/detects/pair", {
      setup_code: code,
      placement: $("detPlace").value,
      where_label: $("detRoom").value.trim() || "Entryway",
      fixture_label: $("detLabel").value.trim() || "Door Sensor"
    });
    if (res.paired) {
      msg.className = "msg ok";
      const detObj = res.detect || {};
      const placed = String(detObj.placement || $("detPlace").value || "DOOR").toUpperCase();
      msg.textContent = "✓ Paired! Node ID: " + (detObj.node_id || "");
      $("detCode").value = "";
      refreshDetects();
      if (placed !== "WALL" && detObj.node_id) {
        openCalModal(detObj);
      }
    } else {
      msg.className = "msg err";
      msg.textContent = res.error || "Pairing failed.";
    }
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = "Pairing error: " + e.message;
  } finally {
    btn.disabled = false;
  }
};

// Step 4 controls
$("refreshQrBtn").onclick = renderAppQr;
$("copyTokenBtn").onclick = async () => {
  try {
    await navigator.clipboard.writeText(apiToken);
    $("copyTokenBtn").textContent = "Copied!";
    setTimeout(() => { $("copyTokenBtn").textContent = "Copy access key"; }, 1800);
  } catch (_) {}
};
$("step4BackBtn").onclick = () => goToStep(3);
$("step4FinishBtn").onclick = () => setViewMode("dashboard");

// BLE Modal controls
$("closeBleModalBtn").onclick = closeBleModal;
$("bleModalBackdrop").addEventListener("click", (ev) => { if (ev.target === $("bleModalBackdrop")) closeBleModal(); });
$("bleStartBtn").onclick = runWebBleProvision;
$("bleTogglePassBtn").onclick = () => {
  const inp = $("bleWifiPass");
  const show = inp.type === "password";
  inp.type = show ? "text" : "password";
  $("bleTogglePassBtn").textContent = show ? "Hide" : "Show";
};

/* ───────── Guided Nest Detect Open & Close Calibration ───────── */

const calState = {
  open: false,
  runId: 0,
  detect: null,
  activeMode: "IDLE",
  phase: "intro",
  round: 1,
  goodChecks: 0,
  countdownTimer: null
};

function calNoun() {
  const p = String((calState.detect && calState.detect.placement) || "DOOR").toUpperCase();
  return p === "WINDOW" ? "window" : "door";
}

function setCalBadge(stateStr) {
  const pill = $("calLiveStatePill");
  const up = String(stateStr || "UNKNOWN").toUpperCase();
  pill.textContent = "State: " + up;
  pill.className = up === "CLOSED" ? "pill ok" : (up === "OPEN" ? "pill warn" : "pill");
}

function renderCalProgress(doneStep, activeStep, failedStep) {
  const names = [
    "1. Magnet placement (PLACEMENT_GUIDANCE)",
    "2. Open & close test — 2 rounds (OPEN_CLOSE_TEST)",
    "3. Return to normal mode & verify Closed (IDLE)"
  ];
  const el = $("calStepsList");
  el.textContent = "";
  names.forEach((txt, idx) => {
    const stepNo = idx + 1;
    const row = document.createElement("div");
    let cls = "pstep";
    let mark = "○ ";
    if (failedStep === stepNo) { cls += " err"; mark = "✕ "; }
    else if (stepNo <= doneStep) { cls += " done"; mark = "✓ "; }
    else if (stepNo === activeStep) { cls += " active"; mark = "● "; }
    row.className = cls;
    row.textContent = mark + txt;
    el.append(row);
  });
}

function clearCalTimers() {
  if (calState.countdownTimer) {
    clearInterval(calState.countdownTimer);
    calState.countdownTimer = null;
  }
}

async function fetchDetectOpenCloseState(nid) {
  const data = await authed("/api/v1/detects");
  const list = data.detects || [];
  cachedDetects = list;
  const hit = list.find((x) => String(x.node_id || "").toLowerCase() === String(nid || "").toLowerCase());
  const st = hit ? String(hit.open_close_state || "UNKNOWN").toUpperCase() : "UNKNOWN";
  setCalBadge(st);
  return st;
}

async function setDetectTestModeWithRetry(nid, mode, runId, maxAttempts = 5) {
  const msg = $("calStatusMsg");
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (calState.runId !== runId || !calState.open) return false;
    try {
      const res = await postJson("/api/v1/detects/" + encodeURIComponent(nid) + "/test-mode", { mode });
      if (res && res.ok) {
        calState.activeMode = mode;
        return true;
      }
    } catch (_) {}
    if (attempt < maxAttempts) {
      msg.className = "msg";
      msg.textContent = mode + " not acknowledged (attempt " + attempt + "/" + maxAttempts + ") — Detect may be asleep. Press its button once; retrying…";
      await new Promise((r) => setTimeout(r, 3000));
    }
  }
  return false;
}

async function waitForDetectState(nid, wanted, runId, timeoutSec = 30) {
  const deadline = Date.now() + timeoutSec * 1000;
  let last = "UNKNOWN";
  while (Date.now() < deadline) {
    if (calState.runId !== runId || !calState.open) return { matched: false, state: last, cancelled: true };
    try {
      last = await fetchDetectOpenCloseState(nid);
      if (last === wanted) return { matched: true, state: last, cancelled: false };
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 2000));
  }
  return { matched: false, state: last, cancelled: false };
}

function openCalModal(detect) {
  if (!detect || !detect.node_id) return;
  clearCalTimers();
  calState.runId += 1;
  calState.open = true;
  calState.detect = detect;
  calState.activeMode = "IDLE";
  calState.phase = "intro";
  calState.round = 1;
  calState.goodChecks = 0;

  const label = detect.fixture_label || detect.label || ("Detect " + String(detect.node_id).slice(-4));
  const room = detect.where_label ? (" · " + detect.where_label) : "";
  $("calSensorName").textContent = label + room;
  setCalBadge(detect.open_close_state || "UNKNOWN");
  renderCalProgress(0, 1, 0);

  const noun = calNoun();
  $("calStepHeading").textContent = "Step 1 of 3 — Magnet Placement";
  $("calStepBody").innerHTML = "Make sure the Detect is clipped onto its backplate and the <strong>" + noun + " is closed</strong>, then click <strong>Start Magnet Check</strong>.";
  $("calCountdown").textContent = "";
  $("calPrimaryBtn").textContent = "Start Magnet Check";
  $("calPrimaryBtn").disabled = false;
  $("calPrimaryBtn").classList.remove("hidden");
  $("calRetryBtn").classList.add("hidden");
  $("calSkipBtn").textContent = "Skip for now";
  $("calSkipBtn").classList.remove("hidden");
  $("calStatusMsg").className = "msg";
  $("calStatusMsg").textContent = "";

  $("calModalBackdrop").classList.remove("hidden");
}

function closeCalModal() {
  clearCalTimers();
  const nid = calState.detect && calState.detect.node_id;
  const needsIdle = calState.activeMode && calState.activeMode !== "IDLE" && nid;
  calState.open = false;
  calState.runId += 1;
  calState.activeMode = "IDLE";
  $("calModalBackdrop").classList.add("hidden");
  if (needsIdle) {
    postJson("/api/v1/detects/" + encodeURIComponent(nid) + "/test-mode", { mode: "IDLE" }).catch(() => {});
  }
  refreshDetects();
}

async function runCalPlacementStep() {
  const runId = calState.runId;
  const nid = calState.detect.node_id;
  const noun = calNoun();
  const btn = $("calPrimaryBtn");
  const retryBtn = $("calRetryBtn");
  const msg = $("calStatusMsg");

  btn.disabled = true;
  retryBtn.classList.add("hidden");
  renderCalProgress(0, 1, 0);
  msg.className = "msg";
  msg.textContent = "Entering PLACEMENT_GUIDANCE mode…";

  const ok = await setDetectTestModeWithRetry(nid, "PLACEMENT_GUIDANCE", runId, 5);
  if (calState.runId !== runId || !calState.open) return;
  if (!ok) {
    renderCalProgress(0, 0, 1);
    msg.className = "msg err";
    msg.textContent = "Detect did not acknowledge PLACEMENT_GUIDANCE. Press the Detect's button once to wake it and click Retry.";
    retryBtn.classList.remove("hidden");
    retryBtn.onclick = runCalPlacementStep;
    btn.disabled = false;
    return;
  }

  calState.phase = "placement_wait";
  $("calStepHeading").textContent = "Step 1 of 3 — Check Steady Green Ring";
  $("calStepBody").innerHTML = "Keep the <strong>" + noun + " closed</strong>. Confirm the Detect's ring turns <strong>steady green</strong> (magnet detected), then wait ~20 seconds before starting the open/close test.";
  msg.className = "msg ok";
  msg.textContent = "✓ Detect is in PLACEMENT_GUIDANCE mode.";
  btn.textContent = "Start Open & Close Test →";
  btn.disabled = false;

  let rem = 25;
  $("calCountdown").textContent = "Recommended settle time: " + rem + "s remaining…";
  clearCalTimers();
  calState.countdownTimer = setInterval(() => {
    if (calState.runId !== runId || !calState.open) { clearCalTimers(); return; }
    rem -= 1;
    if (rem <= 0) {
      clearCalTimers();
      $("calCountdown").textContent = "✓ Settle time complete — ready for Step 2!";
    } else {
      $("calCountdown").textContent = "Recommended settle time: " + rem + "s remaining…";
    }
  }, 1000);
}

async function runCalOpenCloseStep() {
  clearCalTimers();
  const runId = calState.runId;
  const nid = calState.detect.node_id;
  const noun = calNoun();
  const btn = $("calPrimaryBtn");
  const retryBtn = $("calRetryBtn");
  const msg = $("calStatusMsg");

  btn.disabled = true;
  retryBtn.classList.add("hidden");
  renderCalProgress(1, 2, 0);
  $("calCountdown").textContent = "";
  msg.className = "msg";
  msg.textContent = "Entering OPEN_CLOSE_TEST mode…";

  const ok = await setDetectTestModeWithRetry(nid, "OPEN_CLOSE_TEST", runId, 5);
  if (calState.runId !== runId || !calState.open) return;
  if (!ok) {
    renderCalProgress(1, 0, 2);
    msg.className = "msg err";
    msg.textContent = "Detect did not acknowledge OPEN_CLOSE_TEST. Press its button once and click Retry.";
    retryBtn.classList.remove("hidden");
    retryBtn.onclick = runCalOpenCloseStep;
    btn.disabled = false;
    return;
  }

  calState.goodChecks = 0;
  msg.className = "msg ok";
  msg.textContent = "✓ Detect is in OPEN_CLOSE_TEST mode.";

  for (let round = 1; round <= 2; round++) {
    if (calState.runId !== runId || !calState.open) return;
    calState.round = round;

    // Wait for OPEN
    $("calStepHeading").textContent = "Step 2 of 3 — Open the " + noun + " (Round " + round + " of 2)";
    $("calStepBody").innerHTML = "<strong>Open the " + noun + "</strong> and wait a few seconds for it to register…";
    $("calCountdown").textContent = "Listening for OPEN…";
    const openRes = await waitForDetectState(nid, "OPEN", runId, 30);
    if (openRes.cancelled) return;
    if (openRes.matched) {
      calState.goodChecks += 1;
      $("calCountdown").textContent = "✓ OPEN detected!";
    } else {
      $("calCountdown").textContent = "Still reading " + openRes.state + " — moving to close check…";
    }

    // Wait for CLOSED
    $("calStepHeading").textContent = "Step 2 of 3 — Close the " + noun + " (Round " + round + " of 2)";
    $("calStepBody").innerHTML = "Now <strong>close the " + noun + " completely</strong> and wait a few seconds…";
    $("calCountdown").textContent = "Listening for CLOSED…";
    const closeRes = await waitForDetectState(nid, "CLOSED", runId, 30);
    if (closeRes.cancelled) return;
    if (closeRes.matched) {
      calState.goodChecks += 1;
      $("calCountdown").textContent = "✓ CLOSED detected!";
    } else {
      $("calCountdown").textContent = "Still reading " + closeRes.state + ".";
    }
  }

  calState.phase = "finish_ready";
  renderCalProgress(2, 3, 0);
  $("calStepHeading").textContent = "Step 3 of 3 — Finish & Return to Normal";
  $("calStepBody").innerHTML = "Keep the <strong>" + noun + " closed</strong> and click <strong>Finish Calibration</strong> to return the Detect to normal mode.";
  $("calCountdown").textContent = "Open/close checks confirmed: " + calState.goodChecks + " of 4.";
  btn.textContent = "Finish Calibration";
  btn.disabled = false;
  retryBtn.textContent = "Repeat Open/Close Test";
  retryBtn.classList.remove("hidden");
  retryBtn.onclick = runCalOpenCloseStep;
}

async function runCalFinishStep() {
  clearCalTimers();
  const runId = calState.runId;
  const nid = calState.detect.node_id;
  const noun = calNoun();
  const btn = $("calPrimaryBtn");
  const retryBtn = $("calRetryBtn");
  const msg = $("calStatusMsg");

  btn.disabled = true;
  retryBtn.classList.add("hidden");
  renderCalProgress(2, 3, 0);
  msg.className = "msg";
  msg.textContent = "Returning Detect to IDLE (normal) mode…";

  const ok = await setDetectTestModeWithRetry(nid, "IDLE", runId, 5);
  if (calState.runId !== runId || !calState.open) return;
  if (!ok) {
    msg.className = "msg warn";
    msg.textContent = "IDLE was not acknowledged yet — press the Detect's button once or click Retry (it also returns to IDLE automatically).";
    retryBtn.textContent = "Retry IDLE";
    retryBtn.classList.remove("hidden");
    retryBtn.onclick = runCalFinishStep;
    btn.disabled = false;
    return;
  }

  $("calCountdown").textContent = "Verifying final closed state…";
  const finalCheck = await waitForDetectState(nid, "CLOSED", runId, 12);
  if (finalCheck.cancelled) return;
  refreshDetects();

  calState.phase = "done";
  $("calSkipBtn").classList.add("hidden");
  btn.textContent = "Done";
  btn.disabled = false;

  if (finalCheck.matched) {
    renderCalProgress(3, 0, 0);
    $("calStepHeading").textContent = "✓ Open & Close Sensing Ready";
    $("calStepBody").innerHTML = "Your Detect reports <strong>CLOSED</strong> in normal mode. Open the " + noun + " once to confirm Nest Guard chimes.";
    $("calCountdown").textContent = "";
    msg.className = "msg ok";
    msg.textContent = "✓ Calibration complete!";
  } else {
    renderCalProgress(2, 0, 3);
    $("calStepHeading").textContent = "Final State: " + finalCheck.state;
    $("calStepBody").innerHTML = "Detect is back in normal mode, but still reported <strong>" + finalCheck.state + "</strong> while closed. Check magnet alignment (the ring should be steady green in Step 1) and try again.";
    $("calCountdown").textContent = "";
    msg.className = "msg err";
    msg.textContent = "Magnet may need adjustment or a fresh CR123A battery.";
    retryBtn.textContent = "Run Calibration Again";
    retryBtn.classList.remove("hidden");
    retryBtn.onclick = () => openCalModal(calState.detect);
  }
}

$("closeCalModalBtn").onclick = closeCalModal;
$("calSkipBtn").onclick = closeCalModal;
$("calModalBackdrop").addEventListener("click", (ev) => { if (ev.target === $("calModalBackdrop")) closeCalModal(); });
$("calPrimaryBtn").onclick = () => {
  if (calState.phase === "intro") runCalPlacementStep();
  else if (calState.phase === "placement_wait") runCalOpenCloseStep();
  else if (calState.phase === "finish_ready") runCalFinishStep();
  else closeCalModal();
};
$("srvBleScanBtn").onclick = runServerBleScan;
$("srvBleRunBtn").onclick = runServerBleWifi;
$("bleJumpDownloadsBtn").onclick = () => { closeBleModal(); setViewMode("wizard", 4); };
$("copyBleCmdBtn").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("bleFallbackCmd").textContent);
    $("copyBleCmdBtn").textContent = "Copied!";
    setTimeout(() => { $("copyBleCmdBtn").textContent = "Copy"; }, 1800);
  } catch (_) {}
};

// Diagnostics Drawer controls
$("openDiagBtn").onclick = openDiagnostics;
$("closeDiagBtn").onclick = closeDiagnostics;
$("diagDrawerBackdrop").addEventListener("click", (ev) => { if (ev.target === $("diagDrawerBackdrop")) closeDiagnostics(); });
$("refreshLogsBtn").onclick = loadDiagnostics;
$("copyDiagBtn").onclick = copyDiagnostics;

/* ───────── Nest Tags (NFC) Card & 1-Click USB Enrollment Modal ───────── */

let cachedNfcTags = [];
let cachedNfcUsers = [];

function renderNfcTagTiles(tags) {
  const grid = $("dashNfcGrid");
  if (!grid) return;
  grid.innerHTML = "";
  const list = Array.isArray(tags) ? tags : [];
  $("dashNfcSub").textContent = list.length
    ? (list.length + " Nest Tag" + (list.length === 1 ? "" : "s") + " active for tap-to-arm/disarm on Nest Guard.")
    : "No Nest Tags enrolled yet. Click + Add Nest Tag to enroll with a USB NFC reader or Android phone.";
  if (!list.length) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = "No Nest Tags enrolled yet.";
    grid.append(empty);
    return;
  }
  for (const t of list) {
    const tile = document.createElement("div");
    tile.className = "sensor-tile";
    const active = Boolean(t.active !== false && t.enabled !== false);
    const ring = active ? "var(--ok)" : "var(--muted)";
    const icon = document.createElement("div");
    icon.innerHTML =
      '<svg viewBox="0 0 36 36" fill="none" aria-hidden="true">' +
      '<circle cx="18" cy="18" r="13" fill="var(--card)" stroke="' + ring + '" stroke-width="2"/>' +
      '<circle cx="18" cy="18" r="4.5" stroke="' + ring + '" stroke-width="1.8"/>' +
      "</svg>";
    const info = document.createElement("div");
    info.style.flex = "1";
    info.style.minWidth = "0";
    const nameEl = document.createElement("div");
    nameEl.className = "s-name";
    nameEl.textContent = t.label || "Nest Tag";
    const subEl = document.createElement("div");
    subEl.className = "s-sub";
    const parts = [];
    if (t.person_name) parts.push(t.person_name);
    if (t.token_id) parts.push("ID …" + String(t.token_id).slice(-4).toUpperCase());
    subEl.textContent = parts.join(" · ") || "Nest Tag";
    const badge = document.createElement("span");
    badge.className = active ? "pill ok" : "pill";
    badge.textContent = active ? "Active" : "Paused";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "ghost sm";
    delBtn.textContent = "Remove";
    delBtn.onclick = () => removeNfcTag(t);
    info.append(nameEl, subEl);
    tile.append(icon, info, badge, delBtn);
    grid.append(tile);
  }
}

async function refreshNfcTags() {
  if (!apiToken) return;
  try {
    const res = await authed("/api/v1/nfc-tags");
    cachedNfcTags = (res && res.tags) || [];
    renderNfcTagTiles(cachedNfcTags);
  } catch (_) {}
}

async function removeNfcTag(tag) {
  if (!tag || !tag.token_id) return;
  if (!confirm('Remove Nest Tag "' + (tag.label || tag.token_id) + '"?')) return;
  try {
    const res = await fetch("/api/v1/nfc-tags/" + encodeURIComponent(tag.token_id), {
      method: "DELETE",
      headers: { "Authorization": "Bearer " + apiToken }
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || ("HTTP " + res.status));
    cachedNfcTags = body.tags || [];
    renderNfcTagTiles(cachedNfcTags);
  } catch (e) {
    alert("Could not remove Nest Tag: " + e.message);
  }
}

async function loadNfcModalUsers() {
  const sel = $("nfcUserSelect");
  try {
    const res = await authed("/api/v1/users");
    cachedNfcUsers = (res && res.users) || [];
    sel.innerHTML = "";
    if (!cachedNfcUsers.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Create a Master Passcode / Person first (Step 2)";
      sel.append(opt);
      return;
    }
    for (const u of cachedNfcUsers) {
      const opt = document.createElement("option");
      opt.value = u.user_id || u.id || "";
      opt.textContent = (u.name || "Person") + (u.role ? " (" + u.role + ")" : "");
      sel.append(opt);
    }
  } catch (e) {
    sel.innerHTML = '<option value="">Could not load people</option>';
  }
}

async function loadNfcUsbReaders() {
  const pill = $("nfcReaderPill");
  const hint = $("nfcReaderHint");
  const form = $("nfcUsbForm");
  const help = $("nfcUsbHelp");
  const rWrap = $("nfcReaderSelectWrap");
  const rSel = $("nfcReaderSelect");
  pill.className = "pill";
  pill.textContent = "Checking…";
  try {
    const res = await authed("/api/v1/nfc-tags/usb-readers");
    const readers = (res && res.readers) || [];
    if (res && res.available && readers.length) {
      pill.className = "pill ok";
      pill.textContent = "USB Reader Ready";
      const pref = readers.find((r) => r.preferred) || readers[0];
      hint.textContent = "Detected: " + pref.name;
      rSel.innerHTML = "";
      for (const r of readers) {
        const opt = document.createElement("option");
        opt.value = String(r.index);
        opt.textContent = r.name + (r.preferred ? " (contactless)" : "");
        if (r.preferred) opt.selected = true;
        rSel.append(opt);
      }
      rWrap.classList.toggle("hidden", readers.length <= 1);
      form.classList.remove("hidden");
      help.classList.add("hidden");
    } else {
      pill.className = "pill warn";
      pill.textContent = "No USB Reader";
      hint.textContent = (res && res.error) || "No USB PC/SC NFC reader detected on this server.";
      form.classList.add("hidden");
      help.classList.remove("hidden");
    }
  } catch (e) {
    pill.className = "pill err";
    pill.textContent = "Unavailable";
    hint.textContent = "Could not check USB readers: " + e.message;
    form.classList.add("hidden");
    help.classList.remove("hidden");
  }
}

async function enrollNfcTagViaUsb() {
  const btn = $("nfcScanEnrollBtn");
  const msg = $("nfcEnrollMsg");
  const userId = $("nfcUserSelect").value;
  if (!userId) {
    msg.className = "msg err";
    msg.textContent = "Create a Master Passcode / person in Step 2 first.";
    return;
  }
  const label = $("nfcLabelInput").value.trim() || "Nest Tag";
  const rIdxRaw = $("nfcReaderSelect").value;
  const payload = { user_id: userId, label };
  if (rIdxRaw !== "") payload.reader_index = Number(rIdxRaw);
  btn.disabled = true;
  msg.className = "msg";
  msg.textContent = "Reading Nest Tag from USB NFC reader…";
  try {
    const res = await postJson("/api/v1/nfc-tags/enroll-usb", payload);
    const enrolled = res.tag || {};
    msg.className = "msg ok";
    msg.textContent = '✓ Enrolled "' + (enrolled.label || label) + '"! Tap it on Nest Guard to test.';
    $("nfcLabelInput").value = "";
    cachedNfcTags = res.tags || cachedNfcTags;
    renderNfcTagTiles(cachedNfcTags);
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e.message;
  } finally {
    btn.disabled = false;
  }
}

function openNfcModal() {
  $("nfcEnrollMsg").textContent = "";
  $("nfcEnrollMsg").className = "msg";
  const hostUrl = window.location.origin;
  $("nfcLaptopCmd").textContent = "python3 tools/nest_tag_enroll.py --url " + hostUrl;
  $("nfcModalBackdrop").classList.remove("hidden");
  loadNfcModalUsers();
  loadNfcUsbReaders();
}

function closeNfcModal() {
  $("nfcModalBackdrop").classList.add("hidden");
}

$("dashAddNfcBtn").onclick = openNfcModal;
$("closeNfcModalBtn").onclick = closeNfcModal;
$("nfcModalBackdrop").addEventListener("click", (ev) => { if (ev.target === $("nfcModalBackdrop")) closeNfcModal(); });
$("nfcRefreshReadersBtn").onclick = loadNfcUsbReaders;
$("nfcScanEnrollBtn").onclick = enrollNfcTagViaUsb;
$("copyNfcCmdBtn").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("nfcLaptopCmd").textContent);
    $("copyNfcCmdBtn").textContent = "Copied!";
    setTimeout(() => { $("copyNfcCmdBtn").textContent = "Copy"; }, 1800);
  } catch (_) {}
};

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") {
    closeBleModal();
    closeCalModal();
    closeNfcModal();
    closeDiagnostics();
  }
});

// Auto-unlock if opened from the installer's client-side #token=... fragment, then scrub the URL bar
function unlockFromFragment() {
  if (!window.location.hash || !window.location.hash.includes("token=")) return;
  const params = new URLSearchParams(window.location.hash.slice(1));
  const fragTok = params.get("token");
  const fragStep = Number(params.get("step") || "0");
  if (fragStep >= 1 && fragStep <= 4) pendingFragmentStep = fragStep;
  if (fragTok) {
    history.replaceState(null, "", window.location.pathname);
    if (!apiToken) unlockWithToken(fragTok);
    else if (pendingFragmentStep) {
      const s = pendingFragmentStep;
      pendingFragmentStep = null;
      setViewMode("wizard", s);
    }
  }
}

loadHealth();
unlockFromFragment();
window.addEventListener("hashchange", unlockFromFragment);
</script>
</body>
</html>
"""
