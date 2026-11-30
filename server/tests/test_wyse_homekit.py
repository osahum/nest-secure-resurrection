from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
OWNER_DIR = ROOT / "owner-service"
if str(OWNER_DIR) not in sys.path:
    sys.path.insert(0, str(OWNER_DIR))


def _load(name: str, rel: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hk = _load("wyse_homekit", "owner-service/wyse_homekit.py")
api = _load("wyse_guard_api", "owner-service/wyse_guard_api.py")


class HomeKitBridgeTests(unittest.TestCase):
    def test_setup_code_and_uri_encoding(self) -> None:
        self.assertFalse(hk.is_valid_setup_code("123-45-678"))
        self.assertFalse(hk.is_valid_setup_code("000-00-000"))
        self.assertFalse(hk.is_valid_setup_code("12-34-5678"))
        self.assertTrue(hk.is_valid_setup_code("031-45-154"))

        generated = hk.generate_setup_code()
        self.assertTrue(hk.is_valid_setup_code(generated))

        # Verify Apple HAP R2 X-HM:// setup URI format (X-HM:// + 9 base36 + 4 setup_id = 20 chars)
        uri = hk.build_homekit_setup_uri("031-45-154", "ABCD", category=2, flags=2)
        self.assertTrue(uri.startswith("X-HM://"))
        self.assertEqual(len(uri), len("X-HM://") + 13)
        self.assertTrue(uri.endswith("ABCD"))

    def test_guard_and_detect_state_mapping(self) -> None:
        sample_status = {
            "online": True,
            "arm_mode": "AWAY_AND_GUARDING",
            "arm_state": "ARMED",
            "combined_alarm_state": "ALARMING",
            "tamper_state": "TAMPERED",
            "ambient_motion_detected": True,
            "blocking_issues": [],
            "power": {"ac_present": False, "charging": False, "battery_pct": 18, "battery_health": "LOW"},
            "device": {"guard_label": "Hallway Guard", "serial_number": "GUARD001", "sw_version": "1.3-9"},
            "detects": [
                {
                    "node_id": "18b4300000000002",
                    "placement": "DOOR",
                    "fixture_label": "Front Door",
                    "open_close_state": "OPEN",
                    "motion_detected": True,
                    "tamper_state": "CLEAR",
                    "online": True,
                    "battery_health": "OK",
                    "battery_voltage_v": 2.95,
                },
                {
                    "node_id": "18b4300000000003",
                    "placement": "WALL",
                    "fixture_label": "Living Room",
                    "open_close_state": "UNKNOWN",
                    "motion_detected": False,
                    "tamper_state": "TAMPERED",
                    "online": True,
                    "battery_health": "DEGRADED",
                    "battery_degraded": True,
                },
            ],
        }
        gm = hk.map_guard_status_to_homekit(sample_status)
        self.assertEqual(gm["name"], "Hallway Guard")
        self.assertEqual(gm["target_state"], hk.HAP_SEC_AWAY_ARM)
        self.assertEqual(gm["current_state"], hk.HAP_SEC_ALARM_TRIGGERED)
        self.assertEqual(gm["status_tampered"], 1)
        self.assertEqual(gm["status_low_battery"], 1)
        self.assertEqual(gm["charging_state"], hk.HAP_BATTERY_NOT_CHARGING)
        self.assertTrue(gm["motion_detected"])

        door = hk.map_detect_to_homekit(sample_status["detects"][0])
        self.assertTrue(door["has_contact_sensor"])
        self.assertEqual(door["contact_state"], 1)  # OPEN -> CONTACT_NOT_DETECTED
        self.assertTrue(door["motion_detected"])
        self.assertEqual(door["status_low_battery"], 0)

        wall = hk.map_detect_to_homekit(sample_status["detects"][1])
        self.assertFalse(wall["has_contact_sensor"])
        self.assertEqual(wall["status_tampered"], 1)
        self.assertEqual(wall["status_low_battery"], 1)
        self.assertEqual(wall["battery_level"], 25)

    def test_hap_target_state_mapping(self) -> None:
        self.assertEqual(hk.hap_target_state_to_arm_mode(hk.HAP_SEC_DISARMED), 1)
        self.assertEqual(hk.hap_target_state_to_arm_mode(hk.HAP_SEC_STAY_ARM), 2)
        self.assertEqual(hk.hap_target_state_to_arm_mode(hk.HAP_SEC_NIGHT_ARM), 2)
        self.assertEqual(hk.hap_target_state_to_arm_mode(hk.HAP_SEC_AWAY_ARM), 3)
        self.assertIsNone(hk.hap_target_state_to_arm_mode(99))

    def test_homekit_api_endpoints_and_reset_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_f = root / "guard-wdm-state.json"
            settings_f = root / "guard-settings.json"
            token_f = root / "api-token"
            history_db = root / "history.sqlite"
            cmd_f = root / "cmd.json"
            res_f = root / "cmd-res.json"
            hk_cfg = root / "homekit-config.json"
            hk_state = root / "homekit-state.json"

            state_f.write_text(json.dumps({"subscription": {}, "initial_notifys": [], "recent_deltas": []}), encoding="utf-8")
            settings_f.write_text(json.dumps({"version": 1, "users": [], "detects": []}), encoding="utf-8")

            ctx = api.GuardApiContext(
                state_file=state_f,
                settings_file=settings_f,
                token_file=token_f,
                history_db=history_db,
                command_file=cmd_f,
                command_result_file=res_f,
                homekit_config_file=hk_cfg,
                homekit_state_file=hk_state,
                ghome_enabled=False,
                homekit_enabled=False,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), api.make_handler(ctx))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Unauthenticated access must be rejected with 401
                with self.assertRaises(urllib.error.HTTPError) as unauth:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/homekit/status")
                self.assertEqual(unauth.exception.code, 401)

                # Authenticated status reports disabled by default without leaking setup code
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/homekit/status",
                    headers={"Authorization": f"Bearer {ctx.token}"},
                )
                with urllib.request.urlopen(req) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(payload["enabled"])
                self.assertFalse(payload["running"])
                self.assertIsNone(payload["setup_code"])
                self.assertEqual(len(payload["accessories"]), 1)

                # Reset pairing rotates setup_code & setup_id
                old_code = ctx.homekit.setup_code
                old_id = ctx.homekit.setup_id
                reset_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/homekit/reset-pairing",
                    method="POST",
                    headers={"Authorization": f"Bearer {ctx.token}", "Content-Length": "0"},
                )
                with urllib.request.urlopen(reset_req) as resp:
                    self.assertEqual(resp.status, 200)
                self.assertTrue(
                    ctx.homekit.setup_code != old_code or ctx.homekit.setup_id != old_id
                )
                self.assertTrue(hk.is_valid_setup_code(ctx.homekit.setup_code))

                # Built-in Setup Portal serves static HTML unauthenticated with zero token leakage
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/setup") as resp:
                    html_body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("Nest Secure Resurrection", html_body)
                self.assertNotIn(ctx.token, html_body)

                # Authenticated /api/v1/pairing-qr returns a valid SVG QR code & nsr://connect URI
                qr_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/pairing-qr",
                    method="POST",
                    headers={
                        "Authorization": f"Bearer {ctx.token}",
                        "Content-Type": "application/json",
                    },
                    data=json.dumps({"url": "http://192.168.1.50:8420", "home_name": "My Home"}).encode("utf-8"),
                )
                with urllib.request.urlopen(qr_req) as resp:
                    qr_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(qr_data["ok"])
                self.assertTrue(qr_data["uri"].startswith("nsr://connect?"))
                self.assertIn("<svg", qr_data["svg"])
            finally:
                ctx.stop()
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
