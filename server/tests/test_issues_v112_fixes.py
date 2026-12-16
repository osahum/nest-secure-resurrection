"""Unit tests covering GitHub Issues #1, #2, and #3 (Part 1) server fixes."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
ENROLL_DIR = ROOT / "enrollment"
OWNER_DIR = ROOT / "owner-service"
for p in (str(ENROLL_DIR), str(OWNER_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import detect_enroll  # type: ignore
import guard_alarm  # type: ignore
import nsr_setup  # type: ignore
import wyse_setup_ui  # type: ignore


class IssuesV112ServerFixesTests(unittest.TestCase):
    def test_guard_enrollment_cpp_uses_sqlite337_compatible_epoch(self) -> None:
        cpp = (ROOT / "patches" / "GuardEnrollment.cpp").read_text(encoding="utf-8")
        self.assertNotIn("unixepoch(", cpp)
        self.assertIn("CAST(strftime('%s','now') AS INTEGER)", cpp)

        # Execute the exact SQL against an in-memory SQLite database.
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute(detect_enroll.ENROLLMENT_SCHEMA)
            digest = b"\xab" * 32
            conn.execute(
                "INSERT INTO enrollment VALUES(?,?,?,?,?,?,NULL)",
                ("18b4300000a1b2c3", "00112233445566aa", "18b4300100000001", "my-home", digest, 9999999999),
            )
            sql = (
                "UPDATE enrollment SET bound_at=coalesce(bound_at,CAST(strftime('%s','now') AS INTEGER)) "
                "WHERE node=?1 AND fabric=?2 AND service=?3 AND account=?4 AND digest=?5 "
                "AND (bound_at IS NOT NULL OR expires_at>CAST(strftime('%s','now') AS INTEGER))"
            )
            cur = conn.execute(
                sql,
                ("18b4300000a1b2c3", "00112233445566aa", "18b4300100000001", "my-home", digest),
            )
            self.assertEqual(cur.rowcount, 1)
            bound_at = conn.execute("SELECT bound_at FROM enrollment").fetchone()[0]
            self.assertIsInstance(bound_at, int)
            self.assertGreater(bound_at, 1_700_000_000)

            # Retry preserves original bound_at
            cur2 = conn.execute(
                sql,
                ("18b4300000a1b2c3", "00112233445566aa", "18b4300100000001", "my-home", digest),
            )
            self.assertEqual(cur2.rowcount, 1)
            self.assertEqual(conn.execute("SELECT bound_at FROM enrollment").fetchone()[0], bound_at)
        finally:
            conn.close()

    def test_dockerfile_and_openweave_patch_integrity(self) -> None:
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        runtime_stage = dockerfile.split("# 4. Lean runtime image", 1)[1]
        self.assertIn("python3-six", runtime_stage)
        self.assertIn("openweave.pth", runtime_stage)
        self.assertIn("ConnectDirectWithAccessToken", runtime_stage)

        patch_text = (ROOT / "patches" / "openweave-core.patch").read_text(encoding="utf-8")
        self.assertIn("nl_Weave_DeviceManager_ConnectDirect_AccessToken", patch_text)
        self.assertIn("def ConnectDirectWithAccessToken(", patch_text)
        self.assertIn("from collections.abc import Mapping, Sequence", patch_text)
        self.assertIn("#define WEAVE_CONFIG_DEVICE_MGR_DEMAND_ENABLE_UDP     1", patch_text)

        # Verify every unified diff hunk header matches its body line counts exactly.
        lines = patch_text.splitlines()
        i = 0
        hunks = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("@@ "):
                m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
                self.assertIsNotNone(m, f"Bad hunk header at line {i + 1}: {line}")
                assert m is not None
                old_n = int(m.group(2) or 1)
                new_n = int(m.group(4) or 1)
                i += 1
                got_old = got_new = 0
                while i < len(lines) and not lines[i].startswith(("diff --git ", "@@ ")):
                    c = lines[i][:1]
                    if c == " ":
                        got_old += 1
                        got_new += 1
                    elif c == "-":
                        got_old += 1
                    elif c == "+":
                        got_new += 1
                    elif not lines[i].startswith("\\"):
                        self.fail(f"Unexpected diff line {i + 1}: {lines[i]!r}")
                    i += 1
                self.assertEqual((got_old, got_new), (old_n, new_n), f"Hunk mismatch near line {i}")
                hunks += 1
                continue
            i += 1
        self.assertGreater(hunks, 30)

    def test_pase_worker_reports_real_import_error_and_identify_logs_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            install_dir = Path(td) / "install"
            pkg = install_dir / "openweave"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "WeaveDeviceMgr.py").write_text(
                "import nonexistent_six_dependency_xyz\n",
                encoding="utf-8",
            )
            mgr = nsr_setup.SetupManager(
                Path(td) / "data",
                install_dir,
                environ={"NSR_RUNTIME": "compose"},
            )
            res = mgr._run_pase_worker("192.168.1.77", "ABC123", "18b4300000a1b2c3")
            self.assertEqual(res["error"], "MissingLibrary")
            self.assertIn("ModuleNotFoundError", res.get("detail", ""))
            self.assertIn("nonexistent_six_dependency_xyz", res.get("detail", ""))

            with mock.patch.object(nsr_setup, "wake_device", return_value=True), \
                    mock.patch.object(mgr, "_run_pase_worker", return_value=res):
                with self.assertRaises(nsr_setup.SetupError) as raised:
                    mgr.identify("192.168.1.77", "ABC123", "18b4300000a1b2c3")
            self.assertEqual(raised.exception.code, "NO_OPENWEAVE")
            self.assertIn("nonexistent_six_dependency_xyz", raised.exception.hint)
            logs_dump = json.dumps(mgr.log_buffer.entries())
            self.assertIn("nonexistent_six_dependency_xyz", logs_dump)

    def test_run_pase_worker_captures_stderr_on_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = nsr_setup.SetupManager(Path(td) / "data", Path(td) / "install", environ={"NSR_RUNTIME": "compose"})
            fake_proc = subprocess.CompletedProcess(
                [], 1, stdout="", stderr="Traceback...\nImportError: libfoo.so missing ABC123\n"
            )
            with mock.patch.object(nsr_setup.subprocess, "run", return_value=fake_proc):
                res = mgr._run_pase_worker("192.168.1.77", "ABC123", "18b4300000a1b2c3")
            self.assertEqual(res["error"], "NoReply")
            self.assertIn("libfoo.so missing", res.get("detail", ""))
            self.assertNotIn("ABC123", res.get("detail", ""))

    def test_guard_alarm_merge_fabric_secret_preserves_existing_settings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            settings_path = Path(td) / "guard-settings.json"
            existing = {
                "pin": "4829",
                "user_id": "18b4300000000001",
                "users": [{"id": "user_1", "name": "Owner", "pin": "4829"}],
                "detects": [{"node_id": "18b4300000000002", "fixture_label": "Front Door"}],
                "guard_label": "Hallway Guard",
                "entry_delay_sec": 30,
                "timezone_name": "America/Chicago",
                "version": 7,
            }
            settings_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")

            secret_hex = "ab" * 36
            summary = guard_alarm.merge_fabric_secret(settings_path, fabric_secret_hex=secret_hex)
            self.assertEqual(summary["status"], "saved")
            self.assertEqual(summary["version"], 8)
            self.assertTrue(summary["fabric_secret_configured"])

            saved = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["fabric_secret_hex"], secret_hex)
            self.assertEqual(saved["version"], 8)
            self.assertEqual(saved["users"], existing["users"])
            self.assertEqual(saved["detects"], existing["detects"])
            self.assertEqual(saved["guard_label"], "Hallway Guard")
            self.assertEqual(saved["entry_delay_sec"], 30)
            self.assertEqual(saved["timezone_name"], "America/Chicago")
            for k in guard_alarm._APP_KEY_NAMES:
                self.assertEqual(len(saved[k]), 64)
            self.assertEqual(settings_path.stat().st_mode & 0o777, 0o600)

            # Also works on a fresh install before any PIN/users exist
            fresh_path = Path(td) / "fresh-settings.json"
            fresh_summary = guard_alarm.merge_fabric_secret(fresh_path, fabric_secret_hex=secret_hex)
            self.assertEqual(fresh_summary["version"], 1)
            fresh_saved = json.loads(fresh_path.read_text(encoding="utf-8"))
            self.assertEqual(fresh_saved["fabric_secret_hex"], secret_hex)

    def test_guard_alarm_connect_prefers_direct_and_imports_only_device_mgr(self) -> None:
        calls: list[tuple[str, int, str, bytes]] = []

        class DirectMgr:
            def ConnectDirectWithAccessToken(self, node_id, deviceAddr=None, accessToken=None):
                calls.append(("direct", node_id, deviceAddr, accessToken))

        class FallbackMgr:
            def ConnectDevice(self, node_id, deviceAddr=None, accessToken=None):
                calls.append(("device", node_id, deviceAddr, accessToken))

        guard_alarm._connect_device_with_access_token(DirectMgr(), 0x1234, "192.168.1.50", b"tok")
        guard_alarm._connect_device_with_access_token(FallbackMgr(), 0x1234, "192.168.1.50", b"tok")
        self.assertEqual(
            calls,
            [
                ("direct", 0x1234, "192.168.1.50", b"tok"),
                ("device", 0x1234, "192.168.1.50", b"tok"),
            ],
        )

        # Ensure _import_weave_device_mgr does NOT import broken WdmClient
        fake_dm = types.SimpleNamespace(WeaveDeviceManager=DirectMgr)
        fake_pkg = types.ModuleType("openweave")
        fake_pkg.WeaveDeviceMgr = fake_dm  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"openweave": fake_pkg, "openweave.WeaveDeviceMgr": fake_dm}):
            imported = guard_alarm._import_weave_device_mgr()
            self.assertIs(imported, fake_dm)

    def test_detect_enroll_repair_replaces_existing_bound_row(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "accounts.sqlite"
            tok1 = detect_enroll.issue_token_for_node(
                db, "18b4300000000099", fabric_id_hex="00112233445566aa", account_id="my-home"
            )
            self.assertEqual(len(tok1), 64)
            # Mark row as already bound (simulating a previously paired Detect)
            conn = sqlite3.connect(str(db))
            with conn:
                conn.execute("UPDATE enrollment SET bound_at=1700000000 WHERE node='18b4300000000099'")
            conn.close()

            # Re-pairing the same Detect must replace the row cleanly without UNIQUE conflict
            tok2 = detect_enroll.issue_token_for_node(
                db, "18b4300000000099", fabric_id_hex="00112233445566aa", account_id="my-home"
            )
            self.assertEqual(len(tok2), 64)
            self.assertNotEqual(tok1, tok2)
            row = detect_enroll.query_db_binding(db, "18b4300000000099")
            self.assertIsNotNone(row)
            assert row is not None
            self.assertIsNone(row["bound_at"])

    def test_detect_enroll_connect_guard_and_address_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok_path = Path(td) / "access-token.bin"
            tok_path.write_bytes(b"secret-access-token")

            seen: list[tuple[str, int, str]] = []

            class FakeDirectDM:
                def ConnectDirectWithAccessToken(self, node, deviceAddr=None, accessToken=None):
                    seen.append(("direct_token", node, deviceAddr))

            class FakeFallbackDM:
                def ConnectDevice(self, node, deviceAddr=None, accessToken=None):
                    seen.append(("connect_device_token", node, deviceAddr))

            with mock.patch.object(detect_enroll, "GUARD_NODE_ID", "18b4300000a1b2c3"):
                m1 = detect_enroll.connect_guard(FakeDirectDM(), "192.168.1.50", tok_path, "ABC123")
                m2 = detect_enroll.connect_guard(FakeFallbackDM(), "192.168.1.50", tok_path, None)
            self.assertEqual(m1, "access_token")
            self.assertEqual(m2, "access_token")
            self.assertEqual(
                seen,
                [
                    ("direct_token", 0x18B4300000A1B2C3, "192.168.1.50"),
                    ("connect_device_token", 0x18B4300000A1B2C3, "192.168.1.50"),
                ],
            )

        # Address resolution: explicit wins > ULA override > LAN IP + derived ULA fallback
        self.assertEqual(detect_enroll.resolve_guard_addresses("10.0.0.5"), ["10.0.0.5"])
        self.assertEqual(
            detect_enroll.resolve_guard_addresses(
                "", guard_ula="192.168.1.99", guard_lan_ip="192.168.1.50",
                fabric_id="00112233445566aa", guard_node_id="18b4300000a1b2c3",
            ),
            ["192.168.1.99"],
        )
        addrs = detect_enroll.resolve_guard_addresses(
            "", guard_ula="", guard_lan_ip="192.168.1.50",
            fabric_id="00112233445566aa", guard_node_id="18b4300000a1b2c3",
        )
        self.assertEqual(addrs[0], "192.168.1.50")
        self.assertEqual(len(addrs), 2)
        self.assertTrue(addrs[1].startswith("fd"))

    def test_nsr_setup_enroll_auto_syncs_fabric_secret_safely(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            install_dir = Path(td) / "install"
            install_dir.mkdir(parents=True)
            (install_dir / "guard_alarm.py").write_text("# stub\n", encoding="utf-8")
            mgr = nsr_setup.SetupManager(
                Path(td) / "data",
                install_dir,
                environ={"NSR_RUNTIME": "compose", "NSR_HOST_IP": "192.168.1.50"},
            )
            mgr.identity_dir.mkdir(parents=True, exist_ok=True)
            (mgr.identity_dir / "access-token.bin").write_bytes(b"tok")
            with mock.patch.object(mgr, "_generate_identity"), mock.patch.object(mgr, "_stage_files"), \
                    mock.patch.object(mgr, "wait_for_services", return_value={"directory": True, "pairing": True, "gateway": True}):
                mgr.configure(
                    advertise_host="192.168.1.50",
                    guard_ip="192.168.1.77",
                    node_id="18b4300000a1b2c3",
                    fabric_id="00112233445566aa",
                )

            enroll_ok = json.dumps({"enroll_ok": True, "db_row": {"bound_at": 123}, "elapsed_s": 2.1})
            sync_ok = json.dumps({"status": "saved", "fabric_secret_configured": True})
            up = {"directory": True, "pairing": True, "gateway": True}

            # Case 1: enroll succeeds AND fabric secret sync succeeds
            calls = [
                subprocess.CompletedProcess([], 0, stdout=enroll_ok, stderr=""),
                subprocess.CompletedProcess([], 0, stdout=sync_ok, stderr=""),
            ]
            with mock.patch.object(mgr, "wait_for_services", return_value=up), \
                    mock.patch.object(nsr_setup.subprocess, "run", side_effect=calls) as run_mock:
                res = mgr.enroll("ABC123")
            self.assertTrue(res["paired"])
            self.assertTrue(res["fabric_secret_synced"])
            self.assertIn("sync-fabric-secret", run_mock.call_args_list[1].args[0])

            # Case 2: fabric secret sync fails — enroll MUST still succeed (non-blocking)
            calls_fail = [
                subprocess.CompletedProcess([], 0, stdout=enroll_ok, stderr=""),
                subprocess.CompletedProcess([], 1, stdout="", stderr="guard unreachable"),
                subprocess.CompletedProcess([], 1, stdout="", stderr="guard unreachable"),
            ]
            with mock.patch.object(mgr, "wait_for_services", return_value=up), \
                    mock.patch.object(nsr_setup.time, "sleep"), \
                    mock.patch.object(nsr_setup.subprocess, "run", side_effect=calls_fail):
                res2 = mgr.enroll("ABC123")
            self.assertTrue(res2["paired"])
            self.assertFalse(res2["fabric_secret_synced"])

    def test_portal_web_bluetooth_btp_and_identify_in_node(self) -> None:
        html = wyse_setup_ui.SETUP_PORTAL_HTML
        self.assertIn("solid yellow", html)
        self.assertIn("buildIdentifyRequestPayload()", html)
        self.assertNotIn('executeBleWeaveRequest(transport, session, "Identify", 0x0000000E, 1, new Uint8Array(0))', html)

        if not shutil.which("node"):
            return

        # Extract WoBLE JS classes/functions and execute real BTP tests in Node.js!
        m = re.search(
            r"(const WOBLE_SVC_UUID = .*?)(?=async function establishPaseOverBle)",
            html,
            re.S,
        )
        self.assertIsNotNone(m)
        assert m is not None
        js_harness = m.group(1) + r"""
(async () => {
  // 1. IdentifyRequest payload is 16 bytes (<QIHH: -1, 0, 0xFFFF, 0xFFFF)
  const ident = buildIdentifyRequestPayload();
  if (ident.length !== 16) throw new Error("Identify payload length " + ident.length);
  const exp = [0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0,0,0,0,0xff,0xff,0xff,0xff];
  for (let i = 0; i < 16; i++) if (ident[i] !== exp[i]) throw new Error("Identify byte mismatch at " + i);

  // 2. Handshake honors frag=128, marks seq 0 unacked, piggybacks ACK on continuation fragments
  const f = new WoBleFramerJS(120);
  const hs = f.handleRxPacket(new Uint8Array([0x6e, 0x6c, 0x03, 0x80, 0x00, 0x03]));
  if (hs.event !== "ready" || f.maxFrag !== 128 || f.remoteWin !== 3 || !f.hasUnackedRx || f.rxLastSeq !== 0) {
    throw new Error("Handshake state mismatch");
  }
  f.maxFrag = 24;
  const msg = new Uint8Array(42);
  const p0 = f.buildFragment(msg, 0);
  if ((p0.pkt[0] & 0x08) === 0 || p0.pkt[1] !== 0) throw new Error("Frag 0 missing piggybacked ACK 0");
  f.handleRxPacket(new Uint8Array([0x08, 0x00, 0x01]));
  const p1 = f.buildFragment(msg, p0.chunkLen);
  if ((p1.pkt[0] & 0x08) === 0 || p1.pkt[1] !== 1) throw new Error("Frag 1 missing piggybacked ACK 1");

  // 3. WebBleWoBleTransport writes C1 BEFORE startNotifications on C2, then ACKs handshake seq 0
  const ops = [];
  let c2Listener = null;
  const fakeC1 = {
    async writeValueWithResponse(bytes) { ops.push(["write", Array.from(bytes)]); }
  };
  const fakeC2 = {
    addEventListener(ev, fn) { if (ev === "characteristicvaluechanged") c2Listener = fn; },
    removeEventListener() {},
    async startNotifications() {
      ops.push(["startNotifications"]);
      const hsBytes = new Uint8Array([0x6e, 0x6c, 0x03, 0x80, 0x00, 0x03]);
      c2Listener({ target: { value: new DataView(hsBytes.buffer) } });
    }
  };
  const fakeDevice = {
    gatt: {
      connected: true,
      async connect() {
        return {
          async getPrimaryService() {
            return {
              async getCharacteristic(uuid) { return uuid === WOBLE_C1_UUID ? fakeC1 : fakeC2; }
            };
          }
        };
      },
      disconnect() {}
    }
  };
  const tr = new WebBleWoBleTransport(fakeDevice);
  await tr.connect();
  if (ops[0][0] !== "write") throw new Error("Expected C1 write first, got " + JSON.stringify(ops));
  if (ops[1][0] !== "startNotifications") throw new Error("Expected C2 startNotifications second");
  if (ops[2][0] !== "write" || JSON.stringify(ops[2][1]) !== "[8,0,0]") {
    throw new Error("Expected standalone ACK [8,0,0] third, got " + JSON.stringify(ops[2]));
  }
  console.log("WEB_BLE_JS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run(["node", "-e", js_harness], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        self.assertIn("WEB_BLE_JS_OK", proc.stdout)

    def test_wyse_owner_service_splits_guard_settings_into_3plus_parts_and_logs_build_errors(self) -> None:
        cpp = (OWNER_DIR / "wyse_owner_service_v2.cpp").read_text(encoding="utf-8")
        # Extract BuildServiceSettingsNotification body
        start = cpp.index("static WEAVE_ERROR BuildServiceSettingsNotification(")
        end = cpp.index("static WEAVE_ERROR BuildWdmSubscribeRequestForTraits(", start)
        fn = cpp[start:end]
        # Must NOT stuff 0x235a030c / per-Detect traits back into part == 1 (caused PacketBuffer overflow with 3+ Detects)
        self.assertEqual(fn.count("if (part == 0 || part == 1)"), 1)
        self.assertIn("if (part == 0 || part == 2)", fn)
        self.assertIn("if (part == 0 || part == 3)", fn)
        self.assertIn("if (part == 0 || part >= 3)", fn)
        self.assertIn("GetServiceSettingsPartCount", cpp)
        self.assertIn("build FAILED", cpp)

    def test_portal_guided_detect_open_close_calibration(self) -> None:
        html = (OWNER_DIR / "wyse_setup_ui.py").read_text(encoding="utf-8")
        self.assertIn('id="calModalBackdrop"', html)
        self.assertIn("openCalModal(detObj)", html)
        self.assertIn('if (placed !== "WALL" && detObj.node_id)', html)
        self.assertIn('"PLACEMENT_GUIDANCE"', html)
        self.assertIn('"OPEN_CLOSE_TEST"', html)
        self.assertIn('"IDLE"', html)
        self.assertIn("setDetectTestModeWithRetry", html)
        self.assertIn("waitForDetectState", html)
        # Ensure closing modal while in test mode sends IDLE cleanup
        self.assertIn('calState.activeMode !== "IDLE"', html)

    def test_issue8_detect_room_self_heal_and_portal_no_hardcoded_where_id(self) -> None:
        import wyse_guard_api

        html = (OWNER_DIR / "wyse_setup_ui.py").read_text(encoding="utf-8")
        # Step 3 Detect pairing must not hardcode where_id: 0 (Entryway)
        pair_start = html.index('postJson("/api/v1/detects/pair"')
        pair_block = html[pair_start : pair_start + 300]
        self.assertNotIn("where_id: 0", pair_block)

        # Server normalize_detect_entry self-heals saved Detects with where_id=0 and a predefined room label
        fixed_mb = wyse_guard_api.normalize_detect_entry(
            {"node_id": "18b4300000001234", "where_id": 0, "where_label": "Master Bedroom"}
        )
        self.assertEqual(fixed_mb["where_id"], 5)
        self.assertEqual(fixed_mb["where_label"], "Master Bedroom")

        fixed_office = wyse_guard_api.normalize_detect_entry(
            {"node_id": "18b4300000001234", "where_id": 0, "where_label": "office"}
        )
        self.assertEqual(fixed_office["where_id"], 14)
        self.assertEqual(fixed_office["where_label"], "Office")

        # Custom room names not in PREDEFINED_WHERES remain intact
        custom = wyse_guard_api.normalize_detect_entry(
            {"node_id": "18b4300000001234", "where_id": 0, "where_label": "Living Room Door"}
        )
        self.assertEqual(custom["where_id"], 0)
        self.assertEqual(custom["where_label"], "Living Room Door")

    def test_issue7_nest_tag_pcsc_and_portal_usb_enrollment(self) -> None:
        import nest_tag_pcsc
        import wyse_guard_api

        # Combo readers prefer contactless / PICC slot over contact slot
        idx = nest_tag_pcsc.choose_preferred_reader_index(
            ["Alcor Link AK9567 Contact 00 00", "Alcor Link AK9567 Contactless 00 01"]
        )
        self.assertEqual(idx, 1)

        # Generate a real P-256 keypair & DER signature via openssl to exercise the full APDU + API verification path
        with tempfile.TemporaryDirectory() as tmp:
            priv_pem = Path(tmp) / "priv.pem"
            subprocess.run(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_pem)],
                check=True,
                capture_output=True,
            )
            pub_text = subprocess.check_output(
                ["openssl", "ec", "-in", str(priv_pem), "-pubout", "-text", "-noout"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            # Extract uncompressed 65-byte pub key hex from `pub:` block
            pub_lines = []
            in_pub = False
            for ln in pub_text.splitlines():
                if ln.strip().startswith("pub:"):
                    in_pub = True
                    continue
                if in_pub:
                    if ln.startswith(" ") and ":" in ln:
                        pub_lines.append(ln.strip())
                    else:
                        break
            pub_bytes = bytes.fromhex("".join(pub_lines).replace(":", ""))
            self.assertEqual(len(pub_bytes), 65)
            self.assertEqual(pub_bytes[0], 0x04)

            token_id = "18b4300000cafe01"
            challenge = bytes.fromhex("00112233445566778899aabbccddeeff")
            msg_path = Path(tmp) / "msg.bin"
            sig_path = Path(tmp) / "sig.der"
            # Nest Tag signs SHA-256(challenge || token_id_be_8B) or SHA-256(challenge)
            msg_path.write_bytes(challenge + bytes.fromhex(token_id))
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(priv_pem), "-out", str(sig_path), str(msg_path)],
                check=True,
            )
            sig_der = sig_path.read_bytes()

            class FakeConn:
                def transmit(self, apdu):
                    raw = bytes(apdu)
                    if raw == nest_tag_pcsc.APDU_SELECT:
                        # Force Le=00 fallback test
                        return [], 0x67, 0x00
                    if raw == nest_tag_pcsc.APDU_SELECT_LE:
                        serial = b"TAG12345"
                        desc = bytes(10) + bytes.fromhex(token_id) + bytes([len(serial)]) + serial
                        return list(desc), 0x90, 0x00
                    if raw == nest_tag_pcsc.APDU_GET_PUBKEY:
                        return list(pub_bytes), 0x90, 0x00
                    if raw.startswith(nest_tag_pcsc.APDU_SIGN_PREFIX):
                        return list(sig_der), 0x90, 0x00
                    return [], 0x6D, 0x00

            scanned = nest_tag_pcsc.read_nest_tag_from_connection(FakeConn(), challenge=challenge)
            self.assertEqual(scanned["token_id"], token_id)
            self.assertEqual(scanned["serial"], "TAG12345")
            self.assertEqual(scanned["public_key_hex"], pub_bytes.hex())
            self.assertTrue(
                wyse_guard_api.nfc_verify_tag_proof(
                    bytes.fromhex(scanned["public_key_hex"]),
                    scanned["token_id"],
                    bytes.fromhex(scanned["challenge_hex"]),
                    bytes.fromhex(scanned["signature_hex"]),
                )
            )

        # Portal UI exposes 1-click USB NFC Nest Tag card & modal
        html = (OWNER_DIR / "wyse_setup_ui.py").read_text(encoding="utf-8")
        self.assertIn('id="dashNfcGrid"', html)
        self.assertIn('id="nfcModalBackdrop"', html)
        self.assertIn("/api/v1/nfc-tags/usb-readers", html)
        self.assertIn("/api/v1/nfc-tags/enroll-usb", html)
        repo_root = OWNER_DIR.parent.parent
        self.assertTrue((repo_root / "tools" / "nest_tag_enroll.py").is_file())
        self.assertTrue((repo_root / "docker-compose.nfc.yml").is_file())

    def test_issue9_and_10_community_tools(self) -> None:
        import importlib.util

        repo_root = OWNER_DIR.parent.parent
        wd_path = repo_root / "tools" / "guard_watchdog.py"
        sk_path = repo_root / "tools" / "starling_keypad_disarm.py"
        self.assertTrue(wd_path.is_file())
        self.assertTrue(sk_path.is_file())
        self.assertTrue((repo_root / "docs" / "COMMUNITY_TOOLS.md").is_file())

        # Load guard_watchdog.py
        spec = importlib.util.spec_from_file_location("guard_watchdog", wd_path)
        wd = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(wd)

        # Debounce requires `need` consecutive checks
        db = wd.Debounce(3, True)
        self.assertIsNone(db.update(False))
        self.assertIsNone(db.update(False))
        self.assertIs(db.update(False), False)
        self.assertIsNone(db.update(False))  # already reported
        self.assertIsNone(db.update(True))
        self.assertIsNone(db.update(True))
        self.assertIs(db.update(True), True)

        # detect_states skips offline+last_seen_utc=None right after restart and prefers fixture_label
        states = wd.detect_states(
            {
                "detects": [
                    {"fixture_label": "Front Door", "online": False, "last_seen_utc": None},
                    {"fixture_label": "Back Door", "online": False, "last_seen_utc": "2026-12-10T01:00:00Z"},
                    {"where_label": "Office", "online": True, "last_seen_utc": "2026-12-10T01:05:00Z"},
                ]
            }
        )
        self.assertEqual(states, {"Back Door": False, "Office": True})

        # build_ntfy_request adds optional Bearer token and rejects full URLs in NTFY_TOPIC
        old_env = {k: os.environ.get(k) for k in ("NTFY_TOPIC", "NTFY_SERVER", "NTFY_TOKEN")}
        try:
            os.environ["NTFY_TOPIC"] = "my-secret-topic"
            os.environ["NTFY_SERVER"] = "https://ntfy.example.com"
            os.environ["NTFY_TOKEN"] = "tk_test123"
            req = wd.build_ntfy_request("Test", "Hello", priority="high", tags="warning")
            self.assertEqual(req.full_url, "https://ntfy.example.com/my-secret-topic")
            self.assertEqual(req.get_header("Authorization"), "Bearer tk_test123")
            self.assertEqual(req.get_header("Priority"), "high")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        # Load starling_keypad_disarm.py
        spec2 = importlib.util.spec_from_file_location("starling_keypad_disarm", sk_path)
        sk = importlib.util.module_from_spec(spec2)
        assert spec2 and spec2.loader
        spec2.loader.exec_module(sk)

        # Only transitions into unlocked + keypad should trigger disarm
        self.assertTrue(sk.should_disarm_on_transition(("locked", "app"), ("unlocked", "keypad")))
        self.assertFalse(sk.should_disarm_on_transition(None, ("unlocked", "keypad")))  # initial state
        self.assertFalse(sk.should_disarm_on_transition(("unlocked", "keypad"), ("unlocked", "keypad")))  # no change
        self.assertFalse(sk.should_disarm_on_transition(("locked", "keypad"), ("unlocked", "app")))
        self.assertFalse(sk.should_disarm_on_transition(("locked", "keypad"), ("unlocked", "thumbturn")))
        self.assertFalse(sk.should_disarm_on_transition(("locked", "keypad"), ("unlocked", "homekit")))
        self.assertFalse(sk.should_disarm_on_transition(("unlocked", "keypad"), ("locked", "keypad")))


if __name__ == "__main__":
    unittest.main()
