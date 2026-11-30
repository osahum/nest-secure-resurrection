# Architecture Overview

## Core Principle: Zero Firmware Modification

Nest Secure Resurrection works entirely with **stock, unmodified Nest Guard and Nest Detect firmware**. It implements a private, owner-operated **OpenWeave** backend using the open-source [`openweave/openweave-core`](https://github.com/openweave/openweave-core) stack (Apache-2.0, commit `e3c8ca3d416a2e1687d6f5b7cec0b7d0bf1e590e`).

---

## Component Breakdown

### 1. OpenWeave Container Stack (`server/owner-service/wyse_owner_service_v2.cpp`)
Three hardened Docker containers run the compiled `owner-service-v2` binary on three static LAN IPs (all listening on standard Weave port `11095`):

| Container | Role | Service Endpoint ID | Responsibility |
| --- | --- | --- | --- |
| `wyse-owner-directory` | Directory | `18b4300200000001` | Responds to Nest Guard's Service Directory lookups, advertising the local Pairing and Gateway IPs. |
| `wyse-owner-pairing` | Pairing | `18b4300200000010` | Validates the device's factory certificate chain and one-time pairing token, recording bindings in `accounts.sqlite`. |
| `wyse-owner-gateway` | Gateway / Tunnel / WDM | `18b4300200000011`, `..0012`, `..0003`, `..0005` | Terminates Nest Guard's encrypted Weave Tunnel (`service-tun0` IPv6 ULA), handles TimeSync, maintains mutual WDM subscriptions with Guard and all Thread-connected Detects, and executes arm/disarm/settings/passcode commands. |

### 2. Local PKI & Device Authentication (`server/owner-service/create_owner_pki_v2.py`)
- Generates a dedicated local **secp224r1** Weave Root CA and endpoint certificates for Directory, Tunnel, Router, Pairing, WDM, and TimeSync, packaged into a signed binary `service-config.weave`.
- During initial enrollment (`server/enrollment/guard_enroll.py`), the controller authenticates to Nest Guard via **PASE** using the physical 6-character Entry Key printed on your device and provisions `service-config.weave`.
- Thereafter, all operational sessions use mutual certificate authentication (**CASE**) inside the encrypted Weave Tunnel.

### 3. Local REST + SSE Bridge API (`server/owner-service/wyse_guard_api.py`)
A lightweight, dependency-free Python `ThreadingHTTPServer` managed by `systemd` (`nest-guard-api.service`):
- **Authentication:** Constant-time Bearer token validation (`api-token`, 256-bit random hex, `chmod 600`).
- **Live State Decoding:** Parses raw WDM notifications (`guard-wdm-state.json` & `detects-wdm-state.json`) into clean normalized JSON (`/api/v1/status`).
- **Real-Time Push (SSE):** Streams state updates over `/api/v1/events` so the Android and iOS apps react immediately to door/window openings, motion, countdowns, and alarms.
- **Persistent Event History:** Deduplicates and indexes security, door/window, motion, and device-health events into `guard-history.sqlite`.
- **Command Bridge:** Writes signed/validated command requests (arm, disarm, user passcodes, NFC tags, Guard options, Detect settings, sensor test mode) to `wyse-owner-gateway` and awaits WDM status responses.
- **Built-In Web Setup Portal & QR Pairing (`wyse_setup_ui.py` & `nsr_pair_qr.py`):** Zero-dependency pure-Python ISO QR encoder (`nsr://connect?...`) and browser dashboard at `GET /setup` for 1-scan mobile app pairing, live Guard health checks, browser Nest Detect pairing, and Apple HomeKit QR viewing.
- **Optional Local Apple HomeKit Bridge (`wyse_homekit.py`):** Opt-in (`NSR_HOMEKIT_ENABLED=1`) `HAP-python` bridge exposing Nest Guard (`SecuritySystem` + `MotionSensor` + `BatteryService`) and each Nest Detect (`ContactSensor` + `MotionSensor` + `BatteryService`) natively to Apple Home & Siri over local LAN mDNS (`_hap._tcp`).

### 4. CR123A Battery Degradation Detection
Nest Detect's stock `BatteryPowerSourceTrait` (`0x0000001c`) often continues reporting `NOMINAL` even when an aging CR123A lithium cell's internal resistance (ESR) climbs above `1 Ω` — causing voltage sag during Thread/Weave radio transmissions that can trigger phantom PIR motion events.

`wyse_guard_api.py` decodes Nest Detect's internal `BatteryAlgoLogTrait` (`0x235a0240`) measurements:
- **Voltage:** `raw_v / 16384` (Q14 fixed-point, Volts)
- **Internal Resistance (ESR):** `raw_r / 4096` (Q12 fixed-point, Ohms)
- **Sensor Temperature:** `raw_t / 100` (°C)

Cells are classified as `OK`, `DEGRADED` (`≥ 0.85 Ω` or `< 2.85 V`), `LOW`, or `CRITICAL` (`≥ 1.50 Ω` or `< 2.60 V`), surfaced as health alerts and 24h-deduplicated history events, and automatically cleared when the sensor emits a cold-boot event (`0x235a0501`, type `2`) after a battery swap.

### 5. Native Android & iOS Apps (`android/` & `ios/`)
- **Android (`android/`):** Built with **Kotlin**, **Jetpack Compose (Material 3)**, **OkHttp + OkHttp-SSE**, **Kotlinx Serialization**, and offline **ZXing** QR scanning (zero Google Play Services required).
  - Encrypts API tokens at rest via **Android Keystore (AES-256-GCM)** and enforces HTTPS for non-private hosts.
  - Supports direct NFC reading of physical **Nest Tags** (`ISO-DEP` / `NestAuth` applet) for local enrollment.
  - Foreground background monitor service keeps SSE connected for alarm and pre-alarm notifications.
- **iOS (`ios/` + `NestGuardCore` Swift package):** Built with **Swift** and **SwiftUI** (iOS 17+), polished for both full-size and compact iPhone SE (`375×667 pt`) screens.
  - Encrypts API tokens in the **iOS Keychain**, includes a native **AVFoundation** camera QR scanner for 1-scan server pairing, a built-in Apple HomeKit pairing QR screen, and unsigned `.ipa` CI builds for SideStore / Sideloadly / AltStore.
- Zero hardcoded server URLs, tokens, or cloud analytics on either platform.

### 6. Why Onboard Google Assistant Cannot Be Revived Locally (Without Firmware Modification)
During reverse-engineering and live testing on stock firmware (`1.4-7`), we verified the exact boundary between Nest Guard's security stack and its onboard Google Assistant daemon (`nlassistant` / `libassistant.so`):
- **Security (OpenWeave):** Provisionable server addresses + provisionable Root CA (`service-config.weave`) + open-source protocol (`openweave-core`). Fully revivable locally on stock firmware.
- **Onboard Google Assistant (`nlassistant`):**
  - Exposes **zero local TCP/gRPC ports** on the LAN.
  - Its Weave trait (`0x235a0802` / `GoogleAssistantSettingsTrait`) only exposes enable/available/setup flags and `ActivateAssistantDiscoverabilityRequest` — there are no Weave fields to inject a custom endpoint URL, OAuth token, or custom CA.
  - Pairing relies on outbound TLS to `mtalk.google.com:5228` and a cloud-mediated `_gasetup._udp` mDNS handoff that validates the device's `obfuscated_device_id` against Google's retired Nest Secure cloud.
  - Guard also does not implement Nest's `AudioPlaybackTrait`, so custom audio cannot be streamed to its speaker over Weave.
- **Local mic & speaker capabilities that DO work:** Built-in voice announcements, door chimes, countdowns, siren, and **on-device Glass Break detection** (running locally on Guard's DSP/microphone).
- **Optional Cloud-to-Cloud Google Home Bridge (`server/owner-service/wyse_ghome.py`):** Separate from Guard's onboard Assistant, an optional experimental Smart Home Fulfillment bridge (OAuth2 + `SYNC`/`QUERY`/`EXECUTE` + HomeGraph `reportStateAndNotification`) is included for users who want to experiment with connecting their home server to their own Google Home Developer Console project.
