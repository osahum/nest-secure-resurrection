import base64
from datetime import datetime, timedelta, timezone
import http.client
from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


api_mod = load_module("wyse_guard_api", "owner-service/wyse_guard_api.py")


class WyseGuardApiTests(unittest.TestCase):
    def _sample_snapshot(self) -> dict:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Verified real batch0 structure (0x0017 Identity + 0x0019 AC Power + 0x001c Battery 4178mV)
        # plus 0x235a0303 (fields 1=1,3=1,5=60) and 0x235a0301 (fields 1=1,4=30)
        notif_hex = (
            "1525010110360a"
            # 0x0017 DeviceIdentity
            "15370135012402172701010000000030b4181818270267eb5fcae238c160350a"
            "25015a232c02044e65737424030c2c041b4e6573742047756172642028317374204765"
            "6e65726174696f6e292405132c0610303041413030414130303030303030312c0705312e34"
            "2d372c0807323031372d3131270a77665544332211001818"
            # 0x0019 ACPowerSource
            "15370135012402192701010000000030b418181827024385a75be6990be2350a2005012006011818"
            # 0x001c BatteryPowerSource (4178 mV)
            "153701350124021c2701010000000030b418181827027bcb892abe2a108f350a"
            "2502521020050120060229071818"
            # 0x235a0303 SecurityArm (1=1, 3=1, 5=60)
            "1537013501260203035a232701010000000030b418181827021000000000000000350a"
            "20010120030120053c1818"
            # 0x235a0301 SecurityAlarming (1=1, 4=30)
            "1537013501260201035a232701010000000030b418181827021100000000000000350a"
            "20010120041e1818"
            "1818"
        )
        # Disarm + Arm events inside initial notify
        return {
            "guard_node_id": "18b4300000000001",
            "service_endpoint_id": "18b4300200000003",
            "subscription_id": "0000000000001001",
            "key_id": "0x2e2f",
            "timeout_sec": 120,
            "subscribed_at_utc": now_str,
            "last_notify_utc": now_str,
            "counter_sub_confirmed": True,
            "initial_notifys": [{"seq": 1, "ts_utc": now_str, "hex": notif_hex}],
            "recent_deltas": [],
            "settings_push": {
                "pushed_at_utc": now_str,
                "ack_profile": "0x00000000",
                "ack_code": "0x0000",
                "data_version": 4,
                "pincodes_configured": True,
                "config_done": True,
                "timezone_name": "UTC",
            },
        }

    def test_token_generation_auth_and_users_crud(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            token_file = tdir / "api-token"
            settings_file = tdir / "guard-settings.json"
            state_file = tdir / "guard-wdm-state.json"
            history_db = tdir / "history.sqlite"
            cmd_file = tdir / "cmd.json"
            res_file = tdir / "cmd-res.json"

            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "pin": "5566",
                        "user_id": "18b4300000000001",
                        "fabric_secret_hex": "aa" * 36,
                        "epoch_key_hex": "bb" * 32,
                        "master_key_physical_hex": "cc" * 32,
                        "master_key_structure_hex": "dd" * 32,
                        "master_key_control_hex": "ee" * 32,
                        "timezone_name": "UTC",
                        "utc_offset_minutes": 180,
                        "version": 1,
                    }
                ),
                encoding="utf-8",
            )

            t1 = api_mod.ensure_api_token(token_file)
            self.assertEqual(len(t1), 64)
            self.assertEqual(token_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(api_mod.ensure_api_token(token_file), t1)

            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                settings_file=settings_file,
                token_file=token_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # 1. /api/v1/health unauthenticated
                with urllib.request.urlopen(f"{base}/api/v1/health") as resp:
                    health = json.loads(resp.read().decode())
                self.assertTrue(health["ok"])
                self.assertTrue(health["guard_connected"])

                # 2. /api/v1/status requires Bearer token
                with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                    urllib.request.urlopen(f"{base}/api/v1/status")
                self.assertEqual(err_ctx.exception.code, 401)

                req = urllib.request.Request(f"{base}/api/v1/status", headers={"Authorization": f"Bearer {t1}"})
                with urllib.request.urlopen(req) as resp:
                    status = json.loads(resp.read().decode())
                self.assertEqual(status["arm_mode"], "DISARMED")
                self.assertEqual(status["alarm_state"], "NOT_ALARMING")
                self.assertEqual(status["combined_alarm_state"], "NOT_ALARMING")
                self.assertTrue(status["power"]["ac_present"])
                self.assertEqual(status["power"]["battery_mv"], 4178)
                self.assertEqual(status["power"]["battery_health"], "OK")
                self.assertEqual(status["health_badge"], "")
                self.assertEqual(status["device"]["model_label"], "Nest Guard-1 (Rev 19)")

                # 2b. Settings PUT supports guard_room and guard_label
                req_set = urllib.request.Request(
                    f"{base}/api/v1/settings",
                    method="PUT",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps({"guard_room": "Entryway", "guard_label": "Front Door Guard"}).encode(),
                )
                with urllib.request.urlopen(req_set) as resp:
                    set_res = json.loads(resp.read().decode())
                self.assertEqual(set_res["guard_room"], "Entryway")
                self.assertEqual(set_res["guard_label"], "Front Door Guard")

                # 3. Users CRUD preserves fabric_secret_hex, schedules work, and never exposes PINs
                off_hours_schedule = {
                    "mode": "scheduled",
                    "days": [1, 2, 3, 4, 5],
                    "start_min": 60,
                    "end_min": 65,
                    "start_date": "2020-01-01",
                    "end_date": "2020-01-02",
                }
                req_add = urllib.request.Request(
                    f"{base}/api/v1/users",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps(
                        {
                            "name": "Guest",
                            "role": "Guest",
                            "pin": "9876",
                            "auth_pin": "5566",
                            "schedule": off_hours_schedule,
                        }
                    ).encode(),
                )
                with urllib.request.urlopen(req_add) as resp:
                    created_text = resp.read().decode()
                self.assertNotIn("9876", created_text)
                self.assertNotIn("5566", created_text)
                created = json.loads(created_text)
                self.assertEqual(created["user"]["name"], "Guest")
                self.assertEqual(created["user"]["pin_length"], 4)
                self.assertFalse(created["user"]["schedule_active"])
                self.assertIn("Mon–Fri", created["user"]["schedule_label"])

                saved = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertEqual(saved["fabric_secret_hex"], "aa" * 36)
                self.assertEqual(settings_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(len(saved["users"]), 2)

                # 4. Disarm rejects wrong PIN (403) and out-of-schedule guest PIN (OUTSIDE_SCHEDULE)
                req_bad = urllib.request.Request(
                    f"{base}/api/v1/command/disarm",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps({"pin": "0000"}).encode(),
                )
                with self.assertRaises(urllib.error.HTTPError) as bad_ctx:
                    urllib.request.urlopen(req_bad)
                self.assertEqual(bad_ctx.exception.code, 403)

                req_sched_bad = urllib.request.Request(
                    f"{base}/api/v1/command/disarm",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps({"pin": "9876"}).encode(),
                )
                with self.assertRaises(urllib.error.HTTPError) as sched_ctx:
                    urllib.request.urlopen(req_sched_bad)
                self.assertEqual(sched_ctx.exception.code, 403)
                self.assertEqual(json.loads(sched_ctx.exception.read().decode())["outcome"], "OUTSIDE_SCHEDULE")

                # 4b. Passcode-to-arm rejects wrong PIN, and valid Owner disarm while already off -> ALREADY_APPLIED
                req_arm_bad_pin = urllib.request.Request(
                    f"{base}/api/v1/command/arm",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps({"mode": "HOME_AND_GUARDING", "pin": "0000"}).encode(),
                )
                with self.assertRaises(urllib.error.HTTPError) as arm_bad_ctx:
                    urllib.request.urlopen(req_arm_bad_pin)
                self.assertEqual(arm_bad_ctx.exception.code, 403)

                req_disarm_already = urllib.request.Request(
                    f"{base}/api/v1/command/disarm",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps({"pin": "5566"}).encode(),
                )
                with urllib.request.urlopen(req_disarm_already) as resp:
                    already_res = json.loads(resp.read().decode())
                self.assertTrue(already_res["ok"])
                self.assertEqual(already_res["outcome"], "ALREADY_APPLIED")

                # 5. History dedup + days query param + Test Alarm SSE broadcast
                hstore = ctx.history
                now_ms = int(time.time() * 1000)
                old_ms = now_ms - 40 * 86400 * 1000
                ev_sample = {
                    "recent_security_events": [
                        {
                            "profile_id": "0x235a0303",
                            "event_type": 5,
                            "timestamp_ms": now_ms,
                            "data": {"1": 1, "3": {"1": 3, "2": "0200010000000030b418"}, "5": 1},
                        },
                        {
                            "profile_id": "0x235a0303",
                            "event_type": 5,
                            "timestamp_ms": old_ms,
                            "data": {"1": 2, "3": {"1": 1, "2": "0200010000000030b418"}, "5": 3},
                        },
                    ]
                }
                hstore.ingest_from_state(ev_sample, saved["users"])
                hstore.ingest_from_state(ev_sample, saved["users"])
                req_hist_all = urllib.request.Request(f"{base}/api/v1/history", headers={"Authorization": f"Bearer {t1}"})
                with urllib.request.urlopen(req_hist_all) as resp:
                    hist_all = json.loads(resp.read().decode())
                self.assertEqual(len(hist_all["events"]), 2)

                req_hist_10d = urllib.request.Request(
                    f"{base}/api/v1/history?days=10", headers={"Authorization": f"Bearer {t1}"}
                )
                with urllib.request.urlopen(req_hist_10d) as resp:
                    hist_10d = json.loads(resp.read().decode())
                self.assertEqual(len(hist_10d["events"]), 1)
                self.assertEqual(hist_10d["events"][0]["kind"], "DISARMED")

                q = ctx.register_sse()
                req_test = urllib.request.Request(
                    f"{base}/api/v1/test-alarm",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps({"level": "ALARMING"}).encode(),
                )
                with urllib.request.urlopen(req_test) as resp:
                    res = json.loads(resp.read().decode())
                self.assertTrue(res["dispatched"])
                ev_name, ev_data = q.get(timeout=2.0)
                self.assertEqual(ev_name, "alarm")
                self.assertEqual(ev_data["level"], "ALARMING")
                ctx.unregister_sse(q)

                # 6. Guard options GET / PUT / reset preserve fabric_secret_hex & users
                req_opts_get = urllib.request.Request(
                    f"{base}/api/v1/guard-options", headers={"Authorization": f"Bearer {t1}"}
                )
                with urllib.request.urlopen(req_opts_get) as resp:
                    opts_body = json.loads(resp.read().decode())
                self.assertEqual(opts_body["guard_options"]["exit_allowance_sec"], 60)
                self.assertTrue(any(w["id"] == 12 and w["name"] == "Living Room" for w in opts_body["predefined_wheres"]))

                req_opts_put = urllib.request.Request(
                    f"{base}/api/v1/guard-options",
                    method="PUT",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=json.dumps(
                        {
                            "exit_allowance_sec": 120,
                            "prealarm_away_sec": 45,
                            "arming_requires_auth": True,
                            "where_id": 12,
                            "microphone_enabled": False,
                            "away_glass_break_enabled": True,
                        }
                    ).encode(),
                )
                with urllib.request.urlopen(req_opts_put) as resp:
                    opts_saved = json.loads(resp.read().decode())["guard_options"]
                self.assertEqual(opts_saved["exit_allowance_sec"], 120)
                self.assertEqual(opts_saved["prealarm_away_sec"], 45)
                self.assertTrue(opts_saved["arming_requires_auth"])
                self.assertEqual(opts_saved["where_id"], 12)
                self.assertEqual(opts_saved["guard_room"], "Living Room")
                # Microphone off automatically turns off glass break
                self.assertFalse(opts_saved["microphone_enabled"])
                self.assertFalse(opts_saved["away_glass_break_enabled"])

                saved_after_opts = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertEqual(saved_after_opts["fabric_secret_hex"], "aa" * 36)
                self.assertEqual(len(saved_after_opts["users"]), 2)

                req_opts_reset = urllib.request.Request(
                    f"{base}/api/v1/guard-options/reset",
                    method="POST",
                    headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                    data=b"{}",
                )
                with urllib.request.urlopen(req_opts_reset) as resp:
                    opts_reset = json.loads(resp.read().decode())["guard_options"]
                self.assertEqual(opts_reset["exit_allowance_sec"], 60)
                self.assertEqual(opts_reset["prealarm_away_sec"], 30)
                self.assertEqual(opts_reset["guard_room"], "Living Room")

                # 7. Mock command responder for panic (0x235a0307) & motion-test (0x235a0305)
                seen_cmds: list[dict] = []
                stop_responder = threading.Event()

                def _responder():
                    last_id = None
                    while not stop_responder.is_set():
                        if ctx.command_file.exists():
                            try:
                                c = json.loads(ctx.command_file.read_text(encoding="utf-8"))
                                if c.get("id") and c["id"] != last_id:
                                    last_id = c["id"]
                                    seen_cmds.append(c)
                                    ctx.command_result_file.write_text(
                                        json.dumps({"id": last_id, "ok": True, "detail": "ACK"}) + "\n",
                                        encoding="utf-8",
                                    )
                            except Exception:
                                pass
                        time.sleep(0.02)

                rthread = threading.Thread(target=_responder, daemon=True)
                rthread.start()
                try:
                    req_panic = urllib.request.Request(
                        f"{base}/api/v1/command/panic",
                        method="POST",
                        headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                        data=json.dumps({"action": "TRIGGER"}).encode(),
                    )
                    with urllib.request.urlopen(req_panic) as resp:
                        panic_res = json.loads(resp.read().decode())
                    self.assertTrue(panic_res["ok"])
                    self.assertEqual(panic_res["action"], "TRIGGER")

                    req_motion = urllib.request.Request(
                        f"{base}/api/v1/command/motion-test",
                        method="POST",
                        headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/json"},
                        data=json.dumps({"enabled": True}).encode(),
                    )
                    with urllib.request.urlopen(req_motion) as resp:
                        motion_res = json.loads(resp.read().decode())
                    self.assertTrue(motion_res["ok"])
                    self.assertEqual(motion_res["mode"], "PIR_TEST")
                finally:
                    stop_responder.set()
                    rthread.join(timeout=1.0)

                self.assertEqual(seen_cmds[0]["profile_id"], "0x235a0307")
                self.assertEqual(seen_cmds[0]["schema_version"], 3)
                self.assertTrue(seen_cmds[0]["args_tlv_hex"].startswith("15240103"))
                self.assertEqual(seen_cmds[1]["profile_id"], "0x235a0305")
                self.assertEqual(seen_cmds[1]["schema_version"], 1)
                self.assertEqual(seen_cmds[1]["args_tlv_hex"], "1524010218")
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_build_tlv_and_status_distinguishes_panic_from_install_mode(self):
        self.assertEqual(api_mod._build_motion_test_args_hex(True), "1524010218")
        self.assertEqual(api_mod._build_motion_test_args_hex(False), "1524010118")
        self.assertTrue(api_mod._build_panic_command_args_hex(True, "18b4300000000001").startswith("15240103"))
        self.assertTrue(api_mod._build_panic_command_args_hex(False, "18b4300000000001").startswith("15240101"))

    def test_detects_decode_settings_crud_and_armed_delete_guard(self):
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            token_file = tdir / "api-token"
            settings_file = tdir / "guard-settings.json"
            state_file = tdir / "guard-wdm-state.json"
            detects_file = tdir / "detects-wdm-state.json"
            history_db = tdir / "history.sqlite"
            cmd_file = tdir / "cmd.json"
            res_file = tdir / "cmd-res.json"

            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "pin": "5566",
                        "user_id": "18b4300000000001",
                        "fabric_secret_hex": "aa" * 36,
                        "epoch_key_hex": "bb" * 32,
                        "master_key_physical_hex": "cc" * 32,
                        "master_key_structure_hex": "dd" * 32,
                        "master_key_control_hex": "ee" * 32,
                        "timezone_name": "UTC",
                        "utc_offset_minutes": 180,
                        "version": 1,
                    }
                ),
                encoding="utf-8",
            )
            # Real Detect TLV Notification payload with 0x0017 Identity, 0x001c Battery, 0x0e07 Tamper, 0x235a020a OpenClose=2 (OPEN), 0x235a0214 Button=UP(2), presses=3 + motion event
            det_hex = (
                "1525010110360a"
                # 0x0017 DeviceIdentity (vendor=9050, product=8, rev=16, serial='00AA00AA00000002', sw='1.3-2')
                "1537013501240217181827020100000000000000350a"
                "25015a232403082405102c0610303041413030414130303030303030322c0705312e332d321818"
                # 0x001c Battery (cond=1, present=true)
                "153701350124021c181827020200000000000000350a20050129071818"
                # 0x000e07 Tamper (1=CLEAR)
                "15370135012502070e181827020300000000000000350a2001011818"
                # 0x235a020a OpenClose (1=2 OPEN)
                "153701350126020a025a23181827020400000000000000350a2001021818"
                # 0x235a0214 Button (1=2 UP, 3=3)
                "1537013501260214025a23181827020500000000000000350a2001022003031818"
                "18"
                "361715240201240301260f01025a23241101353224010118181818"
            )
            detects_file.write_text(
                json.dumps(
                    {
                        "detects": {
                            "18b4300000000002": {
                                "node_id": "18b4300000000002",
                                "subscription_id": "0000000000001005",
                                "timeout_sec": 1200,
                                "subscribed_at_utc": now_str,
                                "last_notify_utc": now_str,
                                "counter_sub_confirmed": True,
                                "settings_ack_code": "0x0000",
                                "initial_notifys": [{"seq": 1, "ts_utc": now_str, "hex": det_hex}],
                                "recent_deltas": [],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            token = api_mod.ensure_api_token(token_file)
            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=detects_file,
                settings_file=settings_file,
                token_file=token_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # 1. /api/v1/status includes decoded detect
                req = urllib.request.Request(f"{base}/api/v1/status", headers={"Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req) as resp:
                    status = json.loads(resp.read().decode())
                self.assertEqual(len(status["detects"]), 1)
                det = status["detects"][0]
                self.assertEqual(det["node_id"], "18b4300000000002")
                self.assertTrue(det["online"])
                self.assertEqual(det["serial_number"], "00AA00AA00000002")
                self.assertEqual(det["sw_version"], "1.3-2")
                self.assertEqual(det["open_close_state"], "OPEN")
                self.assertEqual(det["tamper_state"], "CLEAR")
                self.assertEqual(det["battery_status"], "OK")
                self.assertEqual(det["button_presses"], 3)
                self.assertTrue(det["motion_detected"])

                # 2. PUT /api/v1/detects/<id>/settings persists & preserves users & fabric_secret_hex
                req_put = urllib.request.Request(
                    f"{base}/api/v1/detects/18b4300000000002/settings",
                    method="PUT",
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    data=json.dumps(
                        {
                            "placement": "WINDOW",
                            "where_id": 10,
                            "where_label": "Kitchen",
                            "fixture_label": "Kitchen Window",
                            "pathlight_mode": "HIGH",
                            "chime_mode": "DOUBLE",
                            "quiet_open_enabled": False,
                            "motion_enabled": False,
                            "home_enabled": True,
                            "away_enabled": False,
                        }
                    ).encode(),
                )
                with urllib.request.urlopen(req_put) as resp:
                    put_res = json.loads(resp.read().decode())["detect"]
                self.assertEqual(put_res["placement"], "WINDOW")
                self.assertEqual(put_res["major_fixture_type"], 2)
                self.assertEqual(put_res["where_id"], 10)
                self.assertEqual(put_res["where_label"], "Kitchen")
                self.assertEqual(put_res["fixture_label"], "Kitchen Window")
                self.assertEqual(put_res["pathlight_brightness"], 4)
                self.assertEqual(put_res["chime_sound"], 2)
                self.assertFalse(put_res["quiet_open_enabled"])
                self.assertFalse(put_res["motion_enabled"])
                self.assertFalse(put_res["away_enabled"])

                saved_cfg = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertEqual(saved_cfg["fabric_secret_hex"], "aa" * 36)
                self.assertEqual(len(saved_cfg["detects"]), 1)

                # 3. Updating Guard options later preserves detects list
                req_opts = urllib.request.Request(
                    f"{base}/api/v1/guard-options",
                    method="PUT",
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    data=json.dumps({"exit_allowance_sec": 45}).encode(),
                )
                with urllib.request.urlopen(req_opts) as resp:
                    json.loads(resp.read().decode())
                saved_after = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertEqual(len(saved_after["detects"]), 1)

                # 4. GET /api/v1/detects returns updated detect
                req_get = urllib.request.Request(f"{base}/api/v1/detects", headers={"Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req_get) as resp:
                    detects_list = json.loads(resp.read().decode())["detects"]
                self.assertEqual(detects_list[0]["fixture_label"], "Kitchen Window")

                # 5. DELETE refused with 409 when armed; allowed when disarmed
                snap_armed = self._sample_snapshot()
                snap_armed["initial_notifys"][0]["hex"] = snap_armed["initial_notifys"][0]["hex"].replace(
                    "200101200301", "200103200303"
                )
                state_file.write_text(json.dumps(snap_armed), encoding="utf-8")
                req_del_armed = urllib.request.Request(
                    f"{base}/api/v1/detects/18b4300000000002",
                    method="DELETE",
                    headers={"Authorization": f"Bearer {token}"},
                )
                with self.assertRaises(urllib.error.HTTPError) as conflict_ctx:
                    urllib.request.urlopen(req_del_armed)
                self.assertEqual(conflict_ctx.exception.code, 409)

                state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
                req_del_ok = urllib.request.Request(
                    f"{base}/api/v1/detects/18b4300000000002",
                    method="DELETE",
                    headers={"Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(req_del_ok) as resp:
                    del_res = json.loads(resp.read().decode())
                self.assertEqual(del_res["deleted"], "18b4300000000002")
                saved_deleted = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertEqual(saved_deleted["detects"], [])
                detects_state_after = json.loads(detects_file.read_text(encoding="utf-8"))
                self.assertNotIn("18b4300000000002", detects_state_after.get("detects", {}))

                req_get_after = urllib.request.Request(f"{base}/api/v1/detects", headers={"Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req_get_after) as resp:
                    self.assertEqual(json.loads(resp.read().decode())["detects"], [])
                req_status_after = urllib.request.Request(f"{base}/api/v1/status", headers={"Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req_status_after) as resp:
                    self.assertEqual(json.loads(resp.read().decode())["detects"], [])
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_build_detect_pair_command_uses_gateway_netns(self) -> None:
        script = Path("/opt/nest-guard-enrollment/detect_enroll.py")
        with mock.patch.object(api_mod.shutil, "which", return_value="/usr/bin/tool"), mock.patch.object(
            api_mod.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["docker"], 0, stdout="424242\n", stderr=""),
        ):
            cmd = api_mod._build_detect_pair_command(script, "wyse-owner-gateway")
        self.assertEqual(
            cmd[:5],
            ["nsenter", "-t", "424242", "-n", sys.executable],
        )
        self.assertEqual(cmd[5:], [str(script), "--mode", "pair", "--stdin", "--rendezvous-timeout", "60"])

        with mock.patch.object(api_mod.shutil, "which", return_value="/usr/bin/tool"), mock.patch.object(
            api_mod.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["docker"], 0, stdout="0\n", stderr=""),
        ):
            with self.assertRaises(RuntimeError):
                api_mod._build_detect_pair_command(script, "wyse-owner-gateway")

    def test_detect_test_mode_dispatches_installation_state_trait(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "guard-wdm-state.json"
            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file = root / "guard-settings.json"
            settings_file.write_text(json.dumps({"version": 1, "users": [], "detects": []}), encoding="utf-8")
            token_file = root / "api-token.json"
            token = api_mod.ensure_api_token(token_file)
            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=root / "detects-wdm-state.json",
                settings_file=settings_file,
                token_file=token_file,
                history_db=root / "guard-history.sqlite3",
                command_file=root / "guard-command.json",
                command_result_file=root / "guard-command-result.json",
                remote_control_supported=True,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                captured = {}

                def fake_dispatch(*args, **kwargs):
                    captured.update(kwargs)
                    return {"ok": True, "detail": "command_accepted", "status_code": "0x0000"}

                with mock.patch.object(api_mod, "dispatch_guard_command", side_effect=fake_dispatch):
                    req = urllib.request.Request(
                        f"{base}/api/v1/detects/18b4300000000002/test-mode",
                        method="POST",
                        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                        data=json.dumps({"mode": "PLACEMENT_GUIDANCE"}).encode(),
                    )
                    with urllib.request.urlopen(req) as resp:
                        res = json.loads(resp.read().decode())
                self.assertTrue(res["ok"])
                self.assertEqual(res["mode"], "PLACEMENT_GUIDANCE")
                self.assertEqual(captured["profile_id"], "0x235a0205")
                self.assertEqual(captured["command_type"], 1)
                self.assertEqual(captured["args_tlv_hex"], "1524010218")
                self.assertEqual(captured["target_node_id"], "18b4300000000002")
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_nfc_tags_crypto_crud_cascade_and_activity_label(self):
        # Verified real Nest Tag (Nevis) P-256 public key + challenge + DER signature vector
        token_id = "18b43004000577bf"
        pub_hex = (
            "0423387ecc7a91be7aac5d8f5a0138f3e6cdb236068641e472108aa258f90a6194"
            "6fd529ea065d2a0320f6660178e9432a4fd1e26affd978a7e7c54f2ba423e729"
        )
        chal_hex = "0102030405060708090a0b0c0d0e0f10"
        sig_hex = (
            "3045022033cf7e7d654802c39dbf54fbb836ebecd2a1b88ceece4f0a424cd02ad5207d76"
            "022100da53c7417cc50956b05d906d7ff8eac6f3fc8e1693558659de25e82914213c21"
        )
        self.assertTrue(api_mod.nfc_public_key_valid(bytes.fromhex(pub_hex)))
        self.assertFalse(api_mod.nfc_public_key_valid(b"\x04" + b"\x00" * 64))
        self.assertTrue(
            api_mod.nfc_verify_tag_proof(
                bytes.fromhex(pub_hex), token_id, bytes.fromhex(chal_hex), bytes.fromhex(sig_hex)
            )
        )
        self.assertFalse(
            api_mod.nfc_verify_tag_proof(
                bytes.fromhex(pub_hex), token_id, bytes.fromhex("ff" * 16), bytes.fromhex(sig_hex)
            )
        )

        # Method code 4 in 0x235a0303 SecurityArm events maps to "Nest Tag"
        ev = {
            "profile_id": "0x235a0303",
            "event_type": 1,
            "timestamp_ms": int(time.time() * 1000),
            "data": {"1": 1, "3": {"1": 4, "2": "0200010000000030b418"}, "5": 1},
        }
        rec = api_mod._format_event_record(ev, {"18b4300000000001": "Owner"})
        self.assertIsNotNone(rec)
        self.assertEqual(rec["subtitle"], "Disarmed by Owner via Nest Tag")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "guard-wdm-state.json"
            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file = root / "guard-settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "pin": "5566",
                        "user_id": "18b4300000000001",
                        "version": 1,
                    }
                ),
                encoding="utf-8",
            )
            token_file = root / "api-token"
            tok = api_mod.ensure_api_token(token_file)
            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=root / "detects-wdm-state.json",
                settings_file=settings_file,
                token_file=token_file,
                history_db=root / "guard-history.sqlite3",
                command_file=root / "guard-command.json",
                command_result_file=root / "guard-command-result.json",
                remote_control_supported=True,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            headers = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
            try:
                # Create second person so we can test reassignment & cascade
                req_u2 = urllib.request.Request(
                    f"{base}/api/v1/users",
                    method="POST",
                    headers=headers,
                    data=json.dumps({"name": "Guest", "role": "Guest", "pin": "7788", "auth_pin": "5566"}).encode(),
                )
                with urllib.request.urlopen(req_u2) as resp:
                    u2 = json.loads(resp.read().decode())["user"]

                # Reject invalid proof
                req_bad = urllib.request.Request(
                    f"{base}/api/v1/nfc-tags",
                    method="POST",
                    headers=headers,
                    data=json.dumps(
                        {
                            "token_id": token_id,
                            "public_key_hex": pub_hex,
                            "challenge_hex": "00" * 16,
                            "signature_hex": sig_hex,
                        }
                    ).encode(),
                )
                with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                    urllib.request.urlopen(req_bad)
                self.assertEqual(err_ctx.exception.code, 400)

                # Create valid tag with proof
                req_add = urllib.request.Request(
                    f"{base}/api/v1/nfc-tags",
                    method="POST",
                    headers=headers,
                    data=json.dumps(
                        {
                            "token_id": token_id,
                            "public_key_hex": pub_hex,
                            "serial": "16AA01AD491709KJ",
                            "label": "Front Keys",
                            "user_id": u2["user_id"],
                            "challenge_hex": chal_hex,
                            "signature_hex": sig_hex,
                        }
                    ).encode(),
                )
                with urllib.request.urlopen(req_add) as resp:
                    self.assertEqual(resp.status, 201)
                    added = json.loads(resp.read().decode())
                self.assertFalse(added["updated"])
                self.assertEqual(added["tag"]["label"], "Front Keys")
                self.assertEqual(added["tag"]["person_name"], "Guest")
                self.assertTrue(added["tag"]["active"])

                # Pause person -> tag becomes inactive while tag.enabled stays True
                req_pause = urllib.request.Request(
                    f"{base}/api/v1/users/{u2['id']}",
                    method="PUT",
                    headers=headers,
                    data=json.dumps({"enabled": False, "auth_pin": "5566"}).encode(),
                )
                with urllib.request.urlopen(req_pause) as resp:
                    self.assertEqual(resp.status, 200)
                with urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/nfc-tags", headers=headers)) as resp:
                    listed = json.loads(resp.read().decode())["tags"]
                self.assertEqual(len(listed), 1)
                self.assertTrue(listed[0]["enabled"])
                self.assertFalse(listed[0]["active"])

                # PUT reassign back to Owner + rename + disable tag
                req_put = urllib.request.Request(
                    f"{base}/api/v1/nfc-tags/{token_id}",
                    method="PUT",
                    headers=headers,
                    data=json.dumps({"label": "Alex Keys", "user_id": "18b4300000000001", "enabled": False}).encode(),
                )
                with urllib.request.urlopen(req_put) as resp:
                    upd = json.loads(resp.read().decode())["tag"]
                self.assertEqual(upd["label"], "Alex Keys")
                self.assertEqual(upd["person_name"], "Owner")
                self.assertFalse(upd["enabled"])
                self.assertFalse(upd["active"])

                # DELETE tag
                req_del = urllib.request.Request(
                    f"{base}/api/v1/nfc-tags/{token_id}",
                    method="DELETE",
                    headers=headers,
                )
                with urllib.request.urlopen(req_del) as resp:
                    del_res = json.loads(resp.read().decode())
                self.assertEqual(del_res["deleted"], token_id)
                self.assertEqual(del_res["tags"], [])
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_ghome_oauth_and_smart_home_fulfillment(self):
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        no_redirect_opener = urllib.request.build_opener(_NoRedirect())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "guard-wdm-state.json"
            detects_file = root / "detects-wdm-state.json"
            settings_file = root / "guard-settings.json"
            token_file = root / "api-token"
            ghome_cfg_file = root / "ghome-config.json"
            history_db = root / "history.sqlite"
            cmd_file = root / "cmd.json"
            res_file = root / "cmd-res.json"

            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "pin": "5566",
                        "user_id": "18b4300000000001",
                        "guard_room": "Entryway",
                        "guard_label": "Front Door Guard",
                        "users": [
                            {
                                "id": "user_1",
                                "dict_key": 1,
                                "user_id": "18b4300000000001",
                                "name": "Owner",
                                "role": "Owner",
                                "pin": "5566",
                                "user_enabled": True,
                                "enabled": True,
                            },
                            {
                                "id": "user_2",
                                "dict_key": 2,
                                "user_id": "18b4300000000002",
                                "name": "Family Member",
                                "role": "Family",
                                "pin": "4321",
                                "user_enabled": True,
                                "enabled": True,
                            },
                            {
                                "id": "user_3",
                                "dict_key": 3,
                                "user_id": "18b4300000000003",
                                "name": "Paused Guest",
                                "role": "Guest",
                                "pin": "9999",
                                "user_enabled": False,
                                "enabled": False,
                            },
                        ],
                        "detects": [
                            {
                                "node_id": "18b4300000000002",
                                "placement": "DOOR",
                                "where_id": 0,
                                "where_label": "Entryway",
                                "fixture_label": "Front Door",
                            }
                        ],
                        "timezone_name": "UTC",
                        "utc_offset_minutes": 180,
                        "version": 1,
                    }
                ),
                encoding="utf-8",
            )
            det_hex = (
                "1525010110360a"
                "1537013501240217181827020100000000000000350a"
                "25015a232403082405102c0610303041413030414130303030303030322c0705312e332d321818"
                "153701350126020a025a23181827020400000000000000350a2001021818"
                "18"
                "361715240201240301260f01025a23241101353224010118181818"
            )
            detects_file.write_text(
                json.dumps(
                    {
                        "detects": {
                            "18b4300000000002": {
                                "node_id": "18b4300000000002",
                                "timeout_sec": 1200,
                                "subscribed_at_utc": now_str,
                                "last_notify_utc": now_str,
                                "counter_sub_confirmed": True,
                                "initial_notifys": [{"seq": 1, "ts_utc": now_str, "hex": det_hex}],
                                "recent_deltas": [],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=detects_file,
                settings_file=settings_file,
                token_file=token_file,
                ghome_config_file=ghome_cfg_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
                ghome_enabled=True,
            )
            ctx.ghome._pin_fail_delay_sec = 0.0
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            redirect_uri = "https://oauth-redirect.googleusercontent.com/r/nest-guard-proj"

            def _fulfill(access_token: str, payload: dict) -> dict:
                req = urllib.request.Request(
                    f"{base}/ghome/fulfillment",
                    method="POST",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Content-Type": "application/json",
                    },
                    data=json.dumps(payload).encode("utf-8"),
                )
                with urllib.request.urlopen(req) as resp:
                    self.assertEqual(resp.status, 200)
                    return json.loads(resp.read().decode("utf-8"))

            try:
                # 1. Config file auto-created with mode 0600 and random per-install client_id
                self.assertTrue(ghome_cfg_file.exists())
                self.assertEqual(ghome_cfg_file.stat().st_mode & 0o777, 0o600)
                cfg = json.loads(ghome_cfg_file.read_text(encoding="utf-8"))
                client_id = cfg["client_id"]
                self.assertTrue(client_id.startswith("nsr-"))
                self.assertGreaterEqual(len(client_id), 20)
                self.assertNotEqual(client_id, "nest-guard-wyse")
                self.assertEqual(cfg["agent_user_id"], "nest-guard-home-owner")
                self.assertEqual(len(cfg["client_secret"]), 64)
                client_secret = cfg["client_secret"]

                # 2. GET /ghome/oauth/authorize rejects bad redirect_uri & bad client_id
                for bad_qs in (
                    {"client_id": "wrong", "redirect_uri": redirect_uri, "state": "s1", "response_type": "code"},
                    {"client_id": client_id, "redirect_uri": "https://evil.example/cb", "state": "s1", "response_type": "code"},
                    {"client_id": client_id, "redirect_uri": redirect_uri, "state": "s1", "response_type": "token"},
                ):
                    with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                        urllib.request.urlopen(f"{base}/ghome/oauth/authorize?{urllib.parse.urlencode(bad_qs)}")
                    self.assertEqual(err_ctx.exception.code, 400)

                # 3. GET /ghome/oauth/authorize renders HTML page with hidden inputs & passcode input
                auth_qs = urllib.parse.urlencode(
                    {
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "state": "xyz123",
                        "response_type": "code",
                    }
                )
                req_get_auth = urllib.request.Request(
                    f"{base}/ghome/oauth/authorize?{auth_qs}",
                    headers={"X-Forwarded-Prefix": "/nestguard"},
                )
                with urllib.request.urlopen(req_get_auth) as resp:
                    self.assertEqual(resp.status, 200)
                    page_html = resp.read().decode("utf-8")
                self.assertIn("Link Nest Guard to Google Home", page_html)
                self.assertIn('name="link_code"', page_html)
                self.assertIn('action="/nestguard/ghome/oauth/authorize"', page_html)
                self.assertIn('name="state" value="xyz123"', page_html)
                self.assertNotIn(client_secret, page_html)

                # 4. POST /ghome/oauth/authorize rejects raw keypad PIN & invalid link codes
                for bad_code in ("5566", "XXXX-0000-YYYY-9999"):
                    form_data = urllib.parse.urlencode(
                        {
                            "client_id": client_id,
                            "redirect_uri": redirect_uri,
                            "state": "xyz123",
                            "link_code": bad_code,
                        }
                    ).encode("utf-8")
                    req_bad_auth = urllib.request.Request(
                        f"{base}/ghome/oauth/authorize",
                        method="POST",
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        data=form_data,
                    )
                    with no_redirect_opener.open(req_bad_auth) as resp:
                        self.assertEqual(resp.status, 200)
                        err_html = resp.read().decode("utf-8")
                    self.assertIn("Link Nest Guard to Google Home", err_html)
                    self.assertIn('role="alert"', err_html)
                    self.assertNotIn("5566", err_html)

                # 5. Mint a single-use link code via POST /api/v1/ghome/link-code -> 302 with code & state
                req_lc = urllib.request.Request(
                    f"{base}/api/v1/ghome/link-code",
                    method="POST",
                    headers={"Authorization": f"Bearer {ctx.token}", "Content-Type": "application/json"},
                    data=b"{}",
                )
                with urllib.request.urlopen(req_lc) as resp:
                    self.assertEqual(resp.status, 200)
                    lc_body = json.loads(resp.read().decode("utf-8"))
                link_code = lc_body["link_code"]
                self.assertTrue(len(link_code) >= 16)

                ok_form = urllib.parse.urlencode(
                    {
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "state": "xyz123",
                        "link_code": link_code,
                    }
                ).encode("utf-8")
                req_ok_auth = urllib.request.Request(
                    f"{base}/ghome/oauth/authorize",
                    method="POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    data=ok_form,
                )
                with self.assertRaises(urllib.error.HTTPError) as redir_ctx:
                    no_redirect_opener.open(req_ok_auth)
                self.assertEqual(redir_ctx.exception.code, 302)
                loc = redir_ctx.exception.headers["Location"]
                self.assertTrue(loc.startswith(redirect_uri))
                redir_qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
                self.assertEqual(redir_qs["state"], ["xyz123"])
                auth_code = redir_qs["code"][0]
                self.assertTrue(len(auth_code) >= 20)

                # Reusing the single-use link code must fail
                req_reuse = urllib.request.Request(
                    f"{base}/ghome/oauth/authorize",
                    method="POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    data=ok_form,
                )
                with no_redirect_opener.open(req_reuse) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn('role="alert"', resp.read().decode("utf-8"))

                # 6. POST /ghome/oauth/token rejects wrong client secret
                req_bad_secret = urllib.request.Request(
                    f"{base}/ghome/oauth/token",
                    method="POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    data=urllib.parse.urlencode(
                        {
                            "grant_type": "authorization_code",
                            "client_id": client_id,
                            "client_secret": "bad-secret",
                            "code": auth_code,
                            "redirect_uri": redirect_uri,
                        }
                    ).encode("utf-8"),
                )
                with self.assertRaises(urllib.error.HTTPError) as bad_tok_ctx:
                    urllib.request.urlopen(req_bad_secret)
                self.assertIn(bad_tok_ctx.exception.code, (400, 401))

                # 7. POST /ghome/oauth/token with HTTP Basic auth exchanges code for access + refresh tokens
                basic_creds = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")
                req_tok = urllib.request.Request(
                    f"{base}/ghome/oauth/token",
                    method="POST",
                    headers={
                        "Authorization": f"Basic {basic_creds}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    data=urllib.parse.urlencode(
                        {
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "redirect_uri": redirect_uri,
                        }
                    ).encode("utf-8"),
                )
                with urllib.request.urlopen(req_tok) as resp:
                    tok_body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(tok_body["token_type"], "Bearer")
                self.assertEqual(tok_body["expires_in"], 3600)
                access_token = tok_body["access_token"]
                refresh_token = tok_body["refresh_token"]

                # Reusing single-use auth code must fail
                with self.assertRaises(urllib.error.HTTPError) as reuse_ctx:
                    urllib.request.urlopen(req_tok)
                self.assertEqual(reuse_ctx.exception.code, 400)

                # 8. POST /ghome/oauth/token refresh_token via JSON body issues fresh access token
                req_refresh = urllib.request.Request(
                    f"{base}/ghome/oauth/token",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                    data=json.dumps(
                        {
                            "grant_type": "refresh_token",
                            "client_id": client_id,
                            "client_secret": client_secret,
                            "refresh_token": refresh_token,
                        }
                    ).encode("utf-8"),
                )
                with urllib.request.urlopen(req_refresh) as resp:
                    ref_body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(ref_body["token_type"], "Bearer")
                self.assertEqual(ref_body["expires_in"], 3600)
                self.assertNotEqual(ref_body["access_token"], access_token)
                access_token = ref_body["access_token"]
                self.assertEqual(ghome_cfg_file.stat().st_mode & 0o777, 0o600)

                # 9. Fulfillment without Bearer token or with wrong token -> 401
                for hdrs in ({"Content-Type": "application/json"}, {"Authorization": "Bearer wrong", "Content-Type": "application/json"}):
                    req_unauth = urllib.request.Request(
                        f"{base}/ghome/fulfillment",
                        method="POST",
                        headers=hdrs,
                        data=json.dumps({"requestId": "req-0", "inputs": [{"intent": "action.devices.SYNC"}]}).encode(),
                    )
                    with self.assertRaises(urllib.error.HTTPError) as unauth_ctx:
                        urllib.request.urlopen(req_unauth)
                    self.assertEqual(unauth_ctx.exception.code, 401)

                # Verify HTTP/1.1 keep-alive connection stays clean after 401 POST with body
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(
                        "POST",
                        "/ghome/fulfillment",
                        body=json.dumps({"requestId": "ka-1", "inputs": [{"intent": "action.devices.SYNC"}]}),
                        headers={"Content-Type": "application/json"},
                    )
                    r1 = conn.getresponse()
                    self.assertEqual(r1.status, 401)
                    r1.read()
                    conn.request("GET", "/api/v1/health")
                    r2 = conn.getresponse()
                    self.assertEqual(r2.status, 200)
                    h_data = json.loads(r2.read().decode("utf-8"))
                    self.assertTrue(h_data["ok"])
                    self.assertTrue(h_data["guard_connected"])
                finally:
                    conn.close()

                # 10. SYNC returns Nest Guard + House Motion + Nest Detect with exact traits & attributes
                sync_res = _fulfill(
                    access_token,
                    {"requestId": "req-sync", "inputs": [{"intent": "action.devices.SYNC"}]},
                )
                self.assertEqual(sync_res["requestId"], "req-sync")
                self.assertEqual(sync_res["payload"]["agentUserId"], "nest-guard-home-owner")
                devs = {d["id"]: d for d in sync_res["payload"]["devices"]}
                self.assertIn("nest-guard", devs)
                self.assertIn("nest-house-motion", devs)
                self.assertIn("nest-detect-18b4300000000002", devs)
                guard_dev = devs["nest-guard"]
                self.assertEqual(guard_dev["type"], "action.devices.types.AIRPURIFIER")
                self.assertEqual(
                    guard_dev["traits"],
                    [
                        "action.devices.traits.OnOff",
                        "action.devices.traits.Modes",
                        "action.devices.traits.Toggles",
                        "action.devices.traits.EnergyStorage",
                    ],
                )
                self.assertEqual(guard_dev["name"]["name"], "Front Door Guard")
                self.assertEqual(
                    guard_dev["name"]["nicknames"],
                    [
                        "Nest Guard",
                        "Guard",
                        "Security",
                        "Home Security",
                        "Alarm",
                        "House Alarm",
                        "Home Alarm",
                    ],
                )
                self.assertEqual(guard_dev["roomHint"], "Entryway")
                self.assertFalse(guard_dev["willReportState"])
                self.assertEqual(
                    [m["name"] for m in guard_dev["attributes"]["availableModes"]],
                    ["guard_mode", "exit_delay"],
                )
                self.assertEqual(
                    [tg["name"] for tg in guard_dev["attributes"]["availableToggles"]],
                    ["home_motion", "away_motion", "passcode_to_arm"],
                )
                self.assertNotIn("occupancySensorConfiguration", guard_dev["attributes"])
                self.assertNotIn("availableArmLevels", guard_dev["attributes"])

                hm_dev = devs["nest-house-motion"]
                self.assertEqual(hm_dev["type"], "action.devices.types.SENSOR")
                self.assertEqual(hm_dev["traits"], ["action.devices.traits.OccupancySensing"])
                self.assertEqual(hm_dev["name"]["name"], "House Motion")
                self.assertIn("Movement in the house", hm_dev["name"]["nicknames"])
                self.assertEqual(hm_dev["roomHint"], "Entryway")
                self.assertFalse(hm_dev["willReportState"])
                self.assertEqual(
                    hm_dev["attributes"]["occupancySensorConfiguration"][0]["occupiedToUnoccupiedDelaySec"],
                    15,
                )

                det_dev = devs["nest-detect-18b4300000000002"]
                self.assertEqual(det_dev["type"], "action.devices.types.SENSOR")
                self.assertEqual(
                    det_dev["traits"],
                    [
                        "action.devices.traits.OpenClose",
                        "action.devices.traits.OccupancySensing",
                        "action.devices.traits.Modes",
                        "action.devices.traits.Toggles",
                        "action.devices.traits.EnergyStorage",
                    ],
                )
                self.assertEqual(det_dev["name"]["name"], "Front Door")
                self.assertEqual(
                    det_dev["name"]["nicknames"],
                    ["Front Door", "Front Door sensor", "Entryway Door", "Entryway sensor"],
                )
                self.assertEqual(det_dev["roomHint"], "Entryway")
                self.assertTrue(det_dev["attributes"]["discreteOnlyOpenClose"])
                self.assertTrue(det_dev["attributes"]["queryOnlyOpenClose"])
                self.assertEqual(
                    [m["name"] for m in det_dev["attributes"]["availableModes"]],
                    ["door_chime", "pathlight"],
                )
                self.assertEqual(
                    [tg["name"] for tg in det_dev["attributes"]["availableToggles"]],
                    ["quiet_open", "motion_sensor"],
                )

                # 11. QUERY returns live Guard + House Motion + Detect state (disarmed, then arming away)
                query_res = _fulfill(
                    access_token,
                    {
                        "requestId": "req-q1",
                        "inputs": [
                            {
                                "intent": "action.devices.QUERY",
                                "payload": {
                                    "devices": [
                                        {"id": "nest-guard"},
                                        {"id": "nest-house-motion"},
                                        {"id": "nest-detect-18b4300000000002"},
                                    ]
                                },
                            }
                        ],
                    },
                )
                self.assertEqual(query_res["requestId"], "req-q1")
                q_guard = query_res["payload"]["devices"]["nest-guard"]
                self.assertTrue(q_guard["online"])
                self.assertEqual(q_guard["status"], "SUCCESS")
                self.assertFalse(q_guard["on"])
                self.assertEqual(q_guard["currentModeSettings"], {"guard_mode": "off", "exit_delay": "60"})
                self.assertNotIn("away_mode", q_guard["currentToggleSettings"])
                self.assertNotIn("occupancy", q_guard)
                self.assertNotIn("isArmed", q_guard)
                self.assertNotIn("currentArmLevel", q_guard)
                self.assertNotIn("exitAllowance", q_guard)
                self.assertNotIn("currentStatusReport", q_guard)

                # Detect has motion_detected=True, so House Motion reports OCCUPIED
                q_hm = query_res["payload"]["devices"]["nest-house-motion"]
                self.assertTrue(q_hm["online"])
                self.assertEqual(q_hm["status"], "SUCCESS")
                self.assertEqual(q_hm["occupancy"], "OCCUPIED")

                q_det = query_res["payload"]["devices"]["nest-detect-18b4300000000002"]
                self.assertTrue(q_det["online"])
                self.assertEqual(q_det["status"], "SUCCESS")
                self.assertEqual(q_det["openPercent"], 100)
                self.assertEqual(q_det["occupancy"], "OCCUPIED")
                self.assertEqual(q_det["currentModeSettings"], {"door_chime": "single", "pathlight": "low"})
                self.assertEqual(q_det["currentToggleSettings"], {"quiet_open": True, "motion_sensor": True})

                # Switch Guard snapshot to ARMING AWAY (mode=3, state=2, exit=60) and re-QUERY
                snap_arming = self._sample_snapshot()
                snap_arming["initial_notifys"][0]["hex"] = snap_arming["initial_notifys"][0]["hex"].replace(
                    "200101200301", "200103200302"
                )
                state_file.write_text(json.dumps(snap_arming), encoding="utf-8")
                q2 = _fulfill(
                    access_token,
                    {
                        "requestId": "req-q2",
                        "inputs": [{"intent": "action.devices.QUERY", "payload": {"devices": [{"id": "nest-guard"}]}}],
                    },
                )
                q2_guard = q2["payload"]["devices"]["nest-guard"]
                self.assertTrue(q2_guard["on"])
                self.assertEqual(q2_guard["currentModeSettings"], {"guard_mode": "away", "exit_delay": "60"})
                self.assertNotIn("occupancy", q2_guard)
                self.assertNotIn("isArmed", q2_guard)
                self.assertNotIn("currentArmLevel", q2_guard)
                self.assertNotIn("exitAllowance", q2_guard)
                self.assertNotIn("currentStatusReport", q2_guard)

                # 12. EXECUTE Arm Home (L1) & Arm Away (L2) + Disarm challenge flow
                dispatched: list[dict] = []

                def fake_dispatch(*args, **kwargs):
                    dispatched.append(dict(kwargs))
                    return {"id": "cmd1", "ok": True, "detail": "ACK"}

                with mock.patch.object(api_mod, "dispatch_guard_command", side_effect=fake_dispatch):
                    # Arm Home (L1)
                    exec_home = _fulfill(
                        access_token,
                        {
                            "requestId": "req-arm-l1",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.ArmDisarm",
                                                        "params": {"arm": True, "armLevel": "L1"},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                    )
                    c_home = exec_home["payload"]["commands"][0]
                    self.assertEqual(c_home["status"], "SUCCESS")
                    self.assertTrue(c_home["states"]["isArmed"])
                    self.assertEqual(c_home["states"]["currentArmLevel"], "L1")
                    self.assertEqual(dispatched[-1]["profile_id"], "0x235a0303")
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(2, "18b4300000000001"),
                    )

                    # Arm Away (L2)
                    exec_away = _fulfill(
                        access_token,
                        {
                            "requestId": "req-arm-l2",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.ArmDisarm",
                                                        "params": {"arm": True, "armLevel": "L2"},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                    )
                    c_away = exec_away["payload"]["commands"][0]
                    self.assertEqual(c_away["status"], "SUCCESS")
                    self.assertEqual(c_away["states"]["currentArmLevel"], "L2")
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(3, "18b4300000000001"),
                    )

                    # Disarm without PIN executes immediately with active Owner actor (no pinNeeded challenge)
                    exec_disarm = _fulfill(
                        access_token,
                        {
                            "requestId": "req-disarm-1",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.ArmDisarm",
                                                        "params": {"arm": False},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                    )
                    c_disarm = exec_disarm["payload"]["commands"][0]
                    self.assertEqual(c_disarm["status"], "SUCCESS")
                    self.assertFalse(c_disarm["states"]["isArmed"])
                    self.assertFalse(c_disarm["states"]["on"])
                    self.assertEqual(c_disarm["states"]["currentModeSettings"]["guard_mode"], "off")
                    self.assertNotIn("away_mode", c_disarm["states"]["currentToggleSettings"])
                    self.assertEqual(dispatched[-1]["profile_id"], "0x235a0303")
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(1, "18b4300000000001"),
                    )

                    # Cancel arming also disarms immediately without PIN
                    exec_cancel = _fulfill(
                        access_token,
                        {
                            "requestId": "req-disarm-cancel",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.ArmDisarm",
                                                        "params": {"cancel": True},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                    )
                    c_cancel = exec_cancel["payload"]["commands"][0]
                    self.assertEqual(c_cancel["status"], "SUCCESS")
                    self.assertFalse(c_cancel["states"]["isArmed"])

                    # Even when arming_requires_auth=True, voice arm executes immediately without PIN challenge
                    raw_cfg = json.loads(settings_file.read_text(encoding="utf-8"))
                    raw_cfg["arming_requires_auth"] = True
                    settings_file.write_text(json.dumps(raw_cfg), encoding="utf-8")
                    exec_arm_auth = _fulfill(
                        access_token,
                        {
                            "requestId": "req-arm-auth",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.ArmDisarm",
                                                        "params": {"arm": True, "armLevel": "L1"},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                    )
                    c_arm_auth = exec_arm_auth["payload"]["commands"][0]
                    self.assertEqual(c_arm_auth["status"], "SUCCESS")
                    self.assertTrue(c_arm_auth["states"]["isArmed"])
                    self.assertEqual(c_arm_auth["states"]["currentArmLevel"], "L1")
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(2, "18b4300000000001"),
                    )

                # 13. DISCONNECT revokes tokens and returns {}
                disc_res = _fulfill(
                    access_token,
                    {"requestId": "req-disc", "inputs": [{"intent": "action.devices.DISCONNECT"}]},
                )
                self.assertEqual(disc_res, {})

                # Access token is now rejected with 401
                with self.assertRaises(urllib.error.HTTPError) as rev_ctx:
                    _fulfill(access_token, {"requestId": "req-after", "inputs": [{"intent": "action.devices.SYNC"}]})
                self.assertEqual(rev_ctx.exception.code, 401)

                # Refresh token is now rejected with 400
                with self.assertRaises(urllib.error.HTTPError) as rev_ref_ctx:
                    urllib.request.urlopen(req_refresh)
                self.assertEqual(rev_ref_ctx.exception.code, 400)
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_ghome_rich_controls_and_energy_storage(self):
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "guard-wdm-state.json"
            detects_file = root / "detects-wdm-state.json"
            settings_file = root / "guard-settings.json"
            token_file = root / "api-token"
            ghome_cfg_file = root / "ghome-config.json"
            history_db = root / "history.sqlite"
            cmd_file = root / "cmd.json"
            res_file = root / "cmd-res.json"

            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "pin": "5566",
                        "user_id": "18b4300000000001",
                        "fabric_secret_hex": "aa" * 36,
                        "guard_room": "Entryway",
                        "guard_label": "Nest Guard",
                        "exit_allowance_sec": 60,
                        "home_motion_enabled": False,
                        "away_motion_enabled": True,
                        "arming_requires_auth": False,
                        "users": [
                            {
                                "id": "user_1",
                                "dict_key": 1,
                                "user_id": "18b4300000000001",
                                "name": "Owner",
                                "role": "Owner",
                                "pin": "5566",
                                "user_enabled": True,
                                "enabled": True,
                            }
                        ],
                        "detects": [
                            {
                                "node_id": "18b4300000000002",
                                "placement": "DOOR",
                                "where_id": 0,
                                "where_label": "Entryway",
                                "fixture_label": "Front Door",
                                "chime_mode": "DOUBLE",
                                "pathlight_mode": "HIGH",
                                "quiet_open_enabled": True,
                            }
                        ],
                        "timezone_name": "UTC",
                        "utc_offset_minutes": 180,
                        "version": 1,
                    }
                ),
                encoding="utf-8",
            )
            det_hex = (
                "1525010110360a"
                "1537013501240217181827020100000000000000350a"
                "25015a232403082405102c0610303041413030414130303030303030322c0705312e332d321818"
                "153701350124021c181827020200000000000000350a20050129071818"
                "153701350126020a025a23181827020400000000000000350a2001011818"
                "1818"
            )
            detects_file.write_text(
                json.dumps(
                    {
                        "detects": {
                            "18b4300000000002": {
                                "node_id": "18b4300000000002",
                                "timeout_sec": 1200,
                                "subscribed_at_utc": now_str,
                                "last_notify_utc": now_str,
                                "counter_sub_confirmed": True,
                                "initial_notifys": [{"seq": 1, "ts_utc": now_str, "hex": det_hex}],
                                "recent_deltas": [],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=detects_file,
                settings_file=settings_file,
                token_file=token_file,
                ghome_config_file=ghome_cfg_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
                ghome_enabled=True,
            )
            ctx.ghome._pin_fail_delay_sec = 0.0
            access_token = ctx.ghome._issue_tokens("nest-guard-home-owner", include_refresh=True)["access_token"]
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"

            def _fulfill(payload: dict) -> dict:
                req = urllib.request.Request(
                    f"{base}/ghome/fulfillment",
                    method="POST",
                    headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
                    data=json.dumps(payload).encode("utf-8"),
                )
                with urllib.request.urlopen(req) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            try:
                # 1. SYNC exposes curated Modes + Toggles + EnergyStorage on Guard & Detect, OccupancySensing on House Motion
                sync = _fulfill({"requestId": "rich-sync", "inputs": [{"intent": "action.devices.SYNC"}]})
                devs = {d["id"]: d for d in sync["payload"]["devices"]}
                self.assertIn("nest-house-motion", devs)
                g_dev = devs["nest-guard"]
                self.assertEqual(g_dev["type"], "action.devices.types.AIRPURIFIER")
                self.assertEqual(
                    g_dev["traits"],
                    [
                        "action.devices.traits.OnOff",
                        "action.devices.traits.Modes",
                        "action.devices.traits.Toggles",
                        "action.devices.traits.EnergyStorage",
                    ],
                )
                g_attrs = g_dev["attributes"]
                self.assertFalse(g_attrs["commandOnlyOnOff"])
                self.assertTrue(g_attrs["queryOnlyEnergyStorage"])
                self.assertTrue(g_attrs["isRechargeable"])
                self.assertNotIn("occupancySensorConfiguration", g_attrs)
                g_modes = {m["name"]: m for m in g_attrs["availableModes"]}
                self.assertEqual(list(g_modes.keys()), ["guard_mode", "exit_delay"])
                self.assertTrue(g_modes["guard_mode"]["ordered"])
                self.assertEqual(
                    [s["setting_name"] for s in g_modes["guard_mode"]["settings"]],
                    ["off", "home", "away"],
                )
                self.assertTrue(g_modes["exit_delay"]["ordered"])
                self.assertEqual(
                    [s["setting_name"] for s in g_modes["exit_delay"]["settings"]],
                    ["0", "30", "60", "180"],
                )
                self.assertEqual(
                    [tg["name"] for tg in g_attrs["availableToggles"]],
                    ["home_motion", "away_motion", "passcode_to_arm"],
                )

                d_dev = devs["nest-detect-18b4300000000002"]
                self.assertEqual(d_dev["type"], "action.devices.types.SENSOR")
                self.assertEqual(
                    d_dev["traits"],
                    [
                        "action.devices.traits.OpenClose",
                        "action.devices.traits.OccupancySensing",
                        "action.devices.traits.Modes",
                        "action.devices.traits.Toggles",
                        "action.devices.traits.EnergyStorage",
                    ],
                )
                d_attrs = d_dev["attributes"]
                self.assertTrue(d_attrs["queryOnlyEnergyStorage"])
                self.assertFalse(d_attrs["isRechargeable"])
                d_modes = {m["name"]: m for m in d_attrs["availableModes"]}
                self.assertEqual(list(d_modes.keys()), ["door_chime", "pathlight"])
                self.assertTrue(d_modes["door_chime"]["ordered"])
                self.assertEqual(
                    [s["setting_name"] for s in d_modes["door_chime"]["settings"]],
                    ["off", "single", "double"],
                )
                self.assertTrue(d_modes["pathlight"]["ordered"])
                self.assertEqual(
                    [s["setting_name"] for s in d_modes["pathlight"]["settings"]],
                    ["off", "low", "high"],
                )
                self.assertEqual(
                    [tg["name"] for tg in d_attrs["availableToggles"]],
                    ["quiet_open", "motion_sensor"],
                )

                # 2. QUERY returns OnOff, 2 Modes, 3 Toggles, EnergyStorage on Guard; 2 Modes + 2 Toggles on Detect
                q1 = _fulfill(
                    {
                        "requestId": "rich-q1",
                        "inputs": [
                            {
                                "intent": "action.devices.QUERY",
                                "payload": {
                                    "devices": [
                                        {"id": "nest-guard"},
                                        {"id": "nest-house-motion"},
                                        {"id": "nest-detect-18b4300000000002"},
                                    ]
                                },
                            }
                        ],
                    }
                )
                qg = q1["payload"]["devices"]["nest-guard"]
                self.assertFalse(qg["on"])
                self.assertNotIn("occupancy", qg)
                self.assertEqual(
                    qg["currentModeSettings"],
                    {"guard_mode": "off", "exit_delay": "60"},
                )
                self.assertEqual(
                    qg["currentToggleSettings"],
                    {
                        "home_motion": False,
                        "away_motion": True,
                        "passcode_to_arm": False,
                    },
                )
                self.assertTrue(qg["isPluggedIn"])
                self.assertFalse(qg["isCharging"])  # 4178 mV -> 100%
                self.assertEqual(qg["descriptiveCapacityRemaining"], "FULL")
                self.assertEqual(qg["capacityRemaining"], [{"rawValue": 100, "unit": "PERCENTAGE"}])

                qhm = q1["payload"]["devices"]["nest-house-motion"]
                self.assertTrue(qhm["online"])
                self.assertEqual(qhm["status"], "SUCCESS")
                self.assertEqual(qhm["occupancy"], "UNOCCUPIED")

                qd = q1["payload"]["devices"]["nest-detect-18b4300000000002"]
                self.assertEqual(
                    qd["currentModeSettings"],
                    {"door_chime": "double", "pathlight": "high"},
                )
                self.assertEqual(
                    qd["currentToggleSettings"],
                    {"quiet_open": True, "motion_sensor": True},
                )
                self.assertEqual(qd["descriptiveCapacityRemaining"], "FULL")

                # 3. EXECUTE OnOff + SetModes (guard_mode & exit_delay)
                dispatched: list[dict] = []

                def fake_dispatch(*args, **kwargs):
                    dispatched.append(dict(kwargs))
                    return {"id": "c1", "ok": True, "detail": "ACK"}

                with mock.patch.object(api_mod, "dispatch_guard_command", side_effect=fake_dispatch):
                    # OnOff(on=True) when disarmed -> arms HOME_AND_GUARDING (mode 2)
                    r_on = _fulfill(
                        {
                            "requestId": "rich-on",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {"command": "action.devices.commands.OnOff", "params": {"on": True}}
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_on["status"], "SUCCESS")
                    self.assertTrue(r_on["states"]["on"])
                    self.assertEqual(
                        r_on["states"]["currentModeSettings"],
                        {"guard_mode": "home", "exit_delay": "60"},
                    )
                    self.assertNotIn("isArmed", r_on["states"])
                    self.assertNotIn("currentArmLevel", r_on["states"])
                    self.assertNotIn("exitAllowance", r_on["states"])
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(2, "18b4300000000001"),
                    )

                    # Already armed (Away): OnOff(on=True) returns current state cleanly without dispatching
                    snap_armed = self._sample_snapshot()
                    snap_armed["initial_notifys"][0]["hex"] = snap_armed["initial_notifys"][0]["hex"].replace(
                        "200101200301", "200103200303"
                    )
                    state_file.write_text(json.dumps(snap_armed), encoding="utf-8")
                    count_before = len(dispatched)
                    r_on_again = _fulfill(
                        {
                            "requestId": "rich-on2",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {"command": "action.devices.commands.OnOff", "params": {"on": True}}
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_on_again["status"], "SUCCESS")
                    self.assertTrue(r_on_again["states"]["on"])
                    self.assertEqual(
                        r_on_again["states"]["currentModeSettings"],
                        {"guard_mode": "away", "exit_delay": "60"},
                    )
                    self.assertEqual(len(dispatched), count_before)

                    # OnOff(on=False): Convenient mode disarms directly (mode 1) with NO PIN challenge
                    r_off = _fulfill(
                        {
                            "requestId": "rich-off",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {"command": "action.devices.commands.OnOff", "params": {"on": False}}
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_off["status"], "SUCCESS")
                    self.assertFalse(r_off["states"]["on"])
                    self.assertEqual(
                        r_off["states"]["currentModeSettings"],
                        {"guard_mode": "off", "exit_delay": "60"},
                    )
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(1, "18b4300000000001"),
                    )

                    # 4. EXECUTE SetModes on Guard: guard_mode=away -> mode 3, home -> mode 2, off -> mode 1; exit_delay persists
                    state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
                    r_mode_away = _fulfill(
                        {
                            "requestId": "rich-mode-away",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.SetModes",
                                                        "params": {"updateModeSettings": {"guard_mode": "away"}},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_mode_away["status"], "SUCCESS")
                    self.assertTrue(r_mode_away["states"]["on"])
                    self.assertEqual(
                        r_mode_away["states"]["currentModeSettings"],
                        {"guard_mode": "away", "exit_delay": "60"},
                    )
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(3, "18b4300000000001"),
                    )

                    r_mode_home = _fulfill(
                        {
                            "requestId": "rich-mode-home",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.SetModes",
                                                        "params": {"updateModeSettings": {"guard_mode": "home"}},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_mode_home["status"], "SUCCESS")
                    self.assertTrue(r_mode_home["states"]["on"])
                    self.assertEqual(r_mode_home["states"]["currentModeSettings"]["guard_mode"], "home")
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(2, "18b4300000000001"),
                    )

                    r_mode_off = _fulfill(
                        {
                            "requestId": "rich-mode-off",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.SetModes",
                                                        "params": {"updateModeSettings": {"guard_mode": "off"}},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_mode_off["status"], "SUCCESS")
                    self.assertFalse(r_mode_off["states"]["on"])
                    self.assertEqual(r_mode_off["states"]["currentModeSettings"]["guard_mode"], "off")
                    self.assertEqual(
                        dispatched[-1]["args_tlv_hex"],
                        api_mod._build_arm_command_args_hex(1, "18b4300000000001"),
                    )

                    # SetModes exit_delay persists exit_allowance_sec without dispatching arm command
                    count_before = len(dispatched)
                    r_exit = _fulfill(
                        {
                            "requestId": "rich-mode-exit",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [{"id": "nest-guard"}],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.SetModes",
                                                        "params": {"updateModeSettings": {"exit_delay": "180"}},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"][0]
                    self.assertEqual(r_exit["status"], "SUCCESS")
                    self.assertEqual(
                        r_exit["states"]["currentModeSettings"],
                        {"guard_mode": "off", "exit_delay": "180"},
                    )
                    self.assertEqual(len(dispatched), count_before)
                    saved_exit = json.loads(settings_file.read_text(encoding="utf-8"))
                    self.assertEqual(saved_exit["exit_allowance_sec"], 180)
                    self.assertEqual(saved_exit["fabric_secret_hex"], "aa" * 36)

                    # Invalid mode / value on Guard rejected with notSupported; House Motion rejected with functionNotSupported
                    r_bad_mode = _fulfill(
                        {
                            "requestId": "rich-mode-bad",
                            "inputs": [
                                {
                                    "intent": "action.devices.EXECUTE",
                                    "payload": {
                                        "commands": [
                                            {
                                                "devices": [
                                                    {"id": "nest-guard"},
                                                    {"id": "nest-house-motion"},
                                                ],
                                                "execution": [
                                                    {
                                                        "command": "action.devices.commands.SetModes",
                                                        "params": {"updateModeSettings": {"exit_delay": "999"}},
                                                    }
                                                ],
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    )["payload"]["commands"]
                    self.assertEqual(r_bad_mode[0]["status"], "ERROR")
                    self.assertEqual(r_bad_mode[0]["errorCode"], "notSupported")
                    self.assertEqual(r_bad_mode[1]["status"], "ERROR")
                    self.assertEqual(r_bad_mode[1]["errorCode"], "functionNotSupported")

                # 5. EXECUTE SetToggles on Guard (home_motion, away_motion, passcode_to_arm; away_mode rejected)
                r_gtog = _fulfill(
                    {
                        "requestId": "rich-gtog",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-guard"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetToggles",
                                                    "params": {
                                                        "updateToggleSettings": {
                                                            "home_motion": True,
                                                            "away_motion": False,
                                                            "passcode_to_arm": True,
                                                        }
                                                    },
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_gtog["status"], "SUCCESS")
                self.assertEqual(
                    r_gtog["states"]["currentToggleSettings"],
                    {
                        "home_motion": True,
                        "away_motion": False,
                        "passcode_to_arm": True,
                    },
                )
                saved_cfg = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertTrue(saved_cfg["home_motion_enabled"])
                self.assertFalse(saved_cfg["away_motion_enabled"])
                self.assertTrue(saved_cfg["arming_requires_auth"])
                self.assertEqual(saved_cfg["fabric_secret_hex"], "aa" * 36)

                # Dropped away_mode toggle on Guard is rejected with notSupported
                r_gtog_bad = _fulfill(
                    {
                        "requestId": "rich-gtog-bad",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-guard"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetToggles",
                                                    "params": {"updateToggleSettings": {"away_mode": True}},
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_gtog_bad["status"], "ERROR")
                self.assertEqual(r_gtog_bad["errorCode"], "notSupported")

                # 6. EXECUTE SetModes & SetToggles on Detect (door_chime + pathlight modes; quiet_open + motion_sensor toggles)
                r_dmode_off = _fulfill(
                    {
                        "requestId": "rich-dmode-off",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-detect-18b4300000000002"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetModes",
                                                    "params": {
                                                        "updateModeSettings": {
                                                            "door_chime": "off",
                                                            "pathlight": "off",
                                                        }
                                                    },
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_dmode_off["status"], "SUCCESS")
                self.assertEqual(
                    r_dmode_off["states"]["currentModeSettings"],
                    {"door_chime": "off", "pathlight": "off"},
                )
                saved_det = json.loads(settings_file.read_text(encoding="utf-8"))["detects"][0]
                self.assertEqual(saved_det["chime_mode"], "OFF")
                self.assertEqual(saved_det["chime_sound"], 0)
                self.assertEqual(saved_det["pathlight_mode"], "OFF")
                self.assertEqual(saved_det["pathlight_brightness"], 1)

                r_dmode_mid = _fulfill(
                    {
                        "requestId": "rich-dmode-mid",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-detect-18b4300000000002"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetModes",
                                                    "params": {
                                                        "updateModeSettings": {
                                                            "door_chime": "single",
                                                            "pathlight": "low",
                                                        }
                                                    },
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_dmode_mid["status"], "SUCCESS")
                self.assertEqual(
                    r_dmode_mid["states"]["currentModeSettings"],
                    {"door_chime": "single", "pathlight": "low"},
                )
                saved_det = json.loads(settings_file.read_text(encoding="utf-8"))["detects"][0]
                self.assertEqual(saved_det["chime_mode"], "SINGLE")
                self.assertEqual(saved_det["chime_sound"], 1)
                self.assertEqual(saved_det["pathlight_mode"], "LOW")
                self.assertEqual(saved_det["pathlight_brightness"], 2)

                r_dmode_hi = _fulfill(
                    {
                        "requestId": "rich-dmode-hi",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-detect-18b4300000000002"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetModes",
                                                    "params": {
                                                        "updateModeSettings": {
                                                            "door_chime": "double",
                                                            "pathlight": "high",
                                                        }
                                                    },
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_dmode_hi["status"], "SUCCESS")
                self.assertEqual(
                    r_dmode_hi["states"]["currentModeSettings"],
                    {"door_chime": "double", "pathlight": "high"},
                )
                saved_det = json.loads(settings_file.read_text(encoding="utf-8"))["detects"][0]
                self.assertEqual(saved_det["chime_mode"], "DOUBLE")
                self.assertEqual(saved_det["chime_sound"], 2)
                self.assertEqual(saved_det["pathlight_mode"], "HIGH")
                self.assertEqual(saved_det["pathlight_brightness"], 4)

                # Detect SetToggles: quiet_open & motion_sensor
                r_dtog_off = _fulfill(
                    {
                        "requestId": "rich-dtog-off",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-detect-18b4300000000002"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetToggles",
                                                    "params": {
                                                        "updateToggleSettings": {
                                                            "quiet_open": False,
                                                            "motion_sensor": False,
                                                        }
                                                    },
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_dtog_off["status"], "SUCCESS")
                self.assertEqual(
                    r_dtog_off["states"]["currentToggleSettings"],
                    {"quiet_open": False, "motion_sensor": False},
                )
                saved_det = json.loads(settings_file.read_text(encoding="utf-8"))["detects"][0]
                self.assertFalse(saved_det["quiet_open_enabled"])
                self.assertFalse(saved_det["motion_enabled"])

                # Legacy toggle open_chime on Detect is now a Mode -> rejected on SetToggles
                r_dtog_bad = _fulfill(
                    {
                        "requestId": "rich-dtog-bad",
                        "inputs": [
                            {
                                "intent": "action.devices.EXECUTE",
                                "payload": {
                                    "commands": [
                                        {
                                            "devices": [{"id": "nest-detect-18b4300000000002"}],
                                            "execution": [
                                                {
                                                    "command": "action.devices.commands.SetToggles",
                                                    "params": {"updateToggleSettings": {"open_chime": False}},
                                                }
                                            ],
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                )["payload"]["commands"][0]
                self.assertEqual(r_dtog_bad["status"], "ERROR")
                self.assertEqual(r_dtog_bad["errorCode"], "notSupported")

                # 6b. Ambient motion on Nest Guard (0x235a0201) triggers OCCUPIED on House Motion (and NOT on clean Guard AIRPURIFIER)
                guard_motion_state = ctx.ghome._build_guard_query_state(
                    {
                        "online": True,
                        "arm_mode": "DISARMED",
                        "arm_state": "DISARMED",
                        "ambient_motion_detected": True,
                        "detects": [{"node_id": "18b4300000000002", "motion_detected": False}],
                        "power": {"ac_present": True, "battery_pct": 100, "battery_health": "OK"},
                        "guard_options": api_mod.DEFAULT_GUARD_OPTIONS,
                    }
                )
                hm_motion_state = ctx.ghome._build_house_motion_query_state(
                    {
                        "online": True,
                        "ambient_motion_detected": True,
                        "detects": [{"node_id": "18b4300000000002", "motion_detected": False}],
                    }
                )
                self.assertNotIn("occupancy", guard_motion_state)
                self.assertEqual(
                    guard_motion_state["currentModeSettings"],
                    {"guard_mode": "off", "exit_delay": "60"},
                )
                self.assertEqual(hm_motion_state["occupancy"], "OCCUPIED")

                # 7. EnergyStorage descriptive capacity helper edge cases (charging, low, critical)
                self.assertEqual(api_mod.wyse_ghome._detect_descriptive_capacity("OK"), "FULL")
                self.assertEqual(api_mod.wyse_ghome._detect_descriptive_capacity("LOW"), "LOW")
                self.assertEqual(api_mod.wyse_ghome._detect_descriptive_capacity("CRITICAL"), "CRITICALLY_LOW")
                self.assertEqual(api_mod.wyse_ghome._detect_descriptive_capacity("VERY_LOW"), "CRITICALLY_LOW")
                self.assertEqual(api_mod.wyse_ghome._detect_descriptive_capacity("UNKNOWN"), "HIGH")
                low_batt_state = ctx.ghome._build_guard_query_state(
                    {
                        "online": True,
                        "arm_mode": "DISARMED",
                        "arm_state": "DISARMED",
                        "power": {"ac_present": True, "battery_pct": 65, "battery_health": "OK"},
                        "guard_options": api_mod.DEFAULT_GUARD_OPTIONS,
                    }
                )
                self.assertTrue(low_batt_state["isPluggedIn"])
                self.assertTrue(low_batt_state["isCharging"])
                self.assertEqual(low_batt_state["descriptiveCapacityRemaining"], "HIGH")
                self.assertEqual(low_batt_state["capacityRemaining"], [{"rawValue": 65, "unit": "PERCENTAGE"}])
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_ghome_homegraph_client_and_live_sync(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            priv_path = root / "test-rsa.pem"
            pub_path = root / "test-rsa.pub.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv_path)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            priv_pem = priv_path.read_text(encoding="utf-8")

            state_file = root / "guard-wdm-state.json"
            detects_file = root / "detects-wdm-state.json"
            settings_file = root / "guard-settings.json"
            token_file = root / "api-token"
            ghome_cfg_file = root / "ghome-config.json"
            sa_file = root / "ghome-service-account.json"
            history_db = root / "history.sqlite"
            cmd_file = root / "cmd.json"
            res_file = root / "cmd-res.json"

            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "pin": "5566",
                        "user_id": "18b4300000000001",
                        "guard_room": "Entryway",
                        "guard_label": "Nest Guard",
                        "version": 1,
                    }
                ),
                encoding="utf-8",
            )
            api_token = api_mod.ensure_api_token(token_file)
            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=detects_file,
                settings_file=settings_file,
                token_file=token_file,
                ghome_config_file=ghome_cfg_file,
                ghome_service_account_file=sa_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
                ghome_enabled=True,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"

            try:
                # 1. Without service account file: is_configured=False, POST /api/v1/ghome/sync -> 503
                self.assertFalse(ctx.ghome.homegraph.is_configured())
                req_sync_503 = urllib.request.Request(
                    f"{base}/api/v1/ghome/sync",
                    method="POST",
                    headers={"Authorization": f"Bearer {api_token}"},
                )
                with self.assertRaises(urllib.error.HTTPError) as err_503:
                    urllib.request.urlopen(req_sync_503)
                self.assertEqual(err_503.exception.code, 503)

                # Write valid service account key file -> auto-detected without restart
                sa_file.write_text(
                    json.dumps(
                        {
                            "type": "service_account",
                            "client_email": "nest-guard-hg@example-proj.iam.gserviceaccount.com",
                            "private_key_id": "key-123",
                            "private_key": priv_pem,
                            "token_uri": "https://oauth2.googleapis.com/token",
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertTrue(ctx.ghome.homegraph.is_configured())

                # Before OAuth account is linked -> POST /api/v1/ghome/sync returns 409
                with self.assertRaises(urllib.error.HTTPError) as err_409:
                    urllib.request.urlopen(req_sync_503)
                self.assertEqual(err_409.exception.code, 409)

                # Link an OAuth account and verify SYNC now sets willReportState=True
                access_token = ctx.ghome._issue_tokens("nest-guard-home-owner", include_refresh=True)["access_token"]
                sync_req = urllib.request.Request(
                    f"{base}/ghome/fulfillment",
                    method="POST",
                    headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
                    data=json.dumps({"requestId": "hg-sync", "inputs": [{"intent": "action.devices.SYNC"}]}).encode(),
                )
                with urllib.request.urlopen(sync_req) as resp:
                    sync_body = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(sync_body["payload"]["devices"][0]["willReportState"])

                # 2. Mock HomeGraph + OAuth2 HTTP calls, verify real RS256 JWT signature & payloads
                captured_calls: list[dict] = []
                call_event = threading.Event()

                class _FakeResp:
                    def __init__(self, status: int, body: dict):
                        self.status = status
                        self._raw = json.dumps(body).encode("utf-8")

                    def read(self):
                        return self._raw

                    def __enter__(self):
                        return self

                    def __exit__(self, *exc):
                        return False

                real_urlopen = urllib.request.urlopen

                def fake_urlopen(req, timeout=10):
                    url = req.full_url if hasattr(req, "full_url") else str(req)
                    if url.startswith(base):
                        return real_urlopen(req, timeout=timeout)
                    raw_data = req.data.decode("utf-8") if getattr(req, "data", None) else ""
                    hdrs = dict(req.header_items()) if hasattr(req, "header_items") else {}
                    captured_calls.append({"url": url, "data": raw_data, "headers": hdrs})
                    if "oauth2.googleapis.com/token" in url:
                        return _FakeResp(200, {"access_token": "hg-mock-access-tok", "expires_in": 3600})
                    if "devices:reportStateAndNotification" in url or "devices:requestSync" in url:
                        call_event.set()
                        return _FakeResp(200, {"requestId": "ok"})
                    raise AssertionError(f"Unexpected URL: {url}")

                with mock.patch.object(api_mod.wyse_ghome.urllib.request, "urlopen", side_effect=fake_urlopen):
                    # POST /api/v1/ghome/sync triggers requestSync + reportStateAndNotification
                    req_sync_ok = urllib.request.Request(
                        f"{base}/api/v1/ghome/sync",
                        method="POST",
                        headers={"Authorization": f"Bearer {api_token}"},
                    )
                    with urllib.request.urlopen(req_sync_ok) as resp:
                        self.assertEqual(resp.status, 200)
                        sync_out = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(sync_out["ok"])
                    self.assertTrue(sync_out["request_sync"]["ok"])
                    self.assertTrue(sync_out["report_state"]["ok"])

                    # Verify exactly 1 OAuth token exchange (cached for 2nd call!) + 1 requestSync + 1 reportState
                    oauth_calls = [c for c in captured_calls if "oauth2.googleapis.com/token" in c["url"]]
                    sync_calls = [c for c in captured_calls if "devices:requestSync" in c["url"]]
                    rep_calls = [c for c in captured_calls if "devices:reportStateAndNotification" in c["url"]]
                    self.assertEqual(len(oauth_calls), 1)
                    self.assertEqual(len(sync_calls), 1)
                    self.assertEqual(len(rep_calls), 1)

                    # Verify RS256 JWT assertion cryptographically with OpenSSL
                    form_params = urllib.parse.parse_qs(oauth_calls[0]["data"])
                    self.assertEqual(
                        form_params["grant_type"][0],
                        "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    )
                    jwt_parts = form_params["assertion"][0].split(".")
                    self.assertEqual(len(jwt_parts), 3)

                    def _b64dec(part: str) -> bytes:
                        pad = "=" * ((4 - len(part) % 4) % 4)
                        return base64.urlsafe_b64decode(part + pad)

                    jwt_hdr = json.loads(_b64dec(jwt_parts[0]).decode("utf-8"))
                    jwt_claims = json.loads(_b64dec(jwt_parts[1]).decode("utf-8"))
                    self.assertEqual(jwt_hdr["alg"], "RS256")
                    self.assertEqual(jwt_hdr["kid"], "key-123")
                    self.assertEqual(jwt_claims["iss"], "nest-guard-hg@example-proj.iam.gserviceaccount.com")
                    self.assertEqual(jwt_claims["scope"], "https://www.googleapis.com/auth/homegraph")
                    self.assertEqual(jwt_claims["aud"], "https://oauth2.googleapis.com/token")

                    sig_file = root / "jwt.sig"
                    sig_file.write_bytes(_b64dec(jwt_parts[2]))
                    ver = subprocess.run(
                        ["openssl", "dgst", "-sha256", "-verify", str(pub_path), "-signature", str(sig_file)],
                        input=f"{jwt_parts[0]}.{jwt_parts[1]}".encode("ascii"),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(ver.returncode, 0, ver.stderr.decode("utf-8", "replace"))

                    # Verify HomeGraph requestSync and reportStateAndNotification payloads
                    self.assertEqual(
                        json.loads(sync_calls[0]["data"]),
                        {"agentUserId": "nest-guard-home-owner", "async": True},
                    )
                    rep_payload = json.loads(rep_calls[0]["data"])
                    self.assertEqual(rep_payload["agentUserId"], "nest-guard-home-owner")
                    self.assertIn("requestId", rep_payload)
                    all_states = rep_payload["payload"]["devices"]["states"]
                    self.assertIn("nest-house-motion", all_states)
                    self.assertEqual(all_states["nest-house-motion"]["occupancy"], "UNOCCUPIED")
                    guard_state = all_states["nest-guard"]
                    self.assertTrue(guard_state["online"])
                    self.assertFalse(guard_state["on"])
                    self.assertEqual(
                        guard_state["currentModeSettings"],
                        {"guard_mode": "off", "exit_delay": "60"},
                    )
                    self.assertEqual(
                        guard_state["currentToggleSettings"],
                        {"home_motion": False, "away_motion": True, "passcode_to_arm": False},
                    )
                    self.assertNotIn("occupancy", guard_state)
                    self.assertNotIn("status", guard_state)
                    self.assertNotIn("isArmed", guard_state)
                    self.assertNotIn("currentArmLevel", guard_state)
                    self.assertNotIn("exitAllowance", guard_state)
                    self.assertNotIn("currentStatusReport", guard_state)

                    # 3. Background state change triggers deduped async reportStateAndNotification
                    call_event.clear()
                    snap_armed = self._sample_snapshot()
                    snap_armed["initial_notifys"][0]["hex"] = snap_armed["initial_notifys"][0]["hex"].replace(
                        "200101200301", "200103200303"
                    )
                    state_file.write_text(json.dumps(snap_armed), encoding="utf-8")
                    self.assertTrue(call_event.wait(timeout=3.0))
                    rep_calls_after = [c for c in captured_calls if "devices:reportStateAndNotification" in c["url"]]
                    self.assertEqual(len(rep_calls_after), 2)
                    pushed_guard = json.loads(rep_calls_after[-1]["data"])["payload"]["devices"]["states"]["nest-guard"]
                    self.assertTrue(pushed_guard["on"])
                    self.assertEqual(
                        pushed_guard["currentModeSettings"],
                        {"guard_mode": "away", "exit_delay": "60"},
                    )
                    self.assertNotIn("away_mode", pushed_guard["currentToggleSettings"])
                    self.assertNotIn("occupancy", pushed_guard)
                    self.assertNotIn("isArmed", pushed_guard)
                    self.assertNotIn("currentArmLevel", pushed_guard)
                    self.assertNotIn("exitAllowance", pushed_guard)

                    # 3b. Guard 0x235a0201 ambient_motion_detected delta pushes OCCUPIED to House Motion
                    call_event.clear()
                    # TLV DataElement for 0x235a0201 with field 1 = True (0x29 = bool true, tag 1 -> 29 01)
                    motion_delta_hex = (
                        "1525010110360a"
                        "1537013501260201025a232701010000000030b418181827021200000000000000350a"
                        "29011818"
                        "1818"
                    )
                    snap_motion = dict(snap_armed)
                    snap_motion["recent_deltas"] = [
                        {
                            "seq": 2,
                            "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "hex": motion_delta_hex,
                        }
                    ]
                    state_file.write_text(json.dumps(snap_motion), encoding="utf-8")
                    self.assertTrue(call_event.wait(timeout=3.0))
                    rep_calls_motion = [c for c in captured_calls if "devices:reportStateAndNotification" in c["url"]]
                    self.assertEqual(len(rep_calls_motion), 3)
                    motion_states = json.loads(rep_calls_motion[-1]["data"])["payload"]["devices"]["states"]
                    self.assertNotIn("occupancy", motion_states["nest-guard"])
                    self.assertEqual(motion_states["nest-house-motion"]["occupancy"], "OCCUPIED")

                    # Duplicate report with identical state is deduped (returns False)
                    self.assertFalse(ctx.ghome.report_state_async())

                    # 4. Renaming Guard via PUT /api/v1/settings triggers async requestSync
                    call_event.clear()
                    req_rename = urllib.request.Request(
                        f"{base}/api/v1/settings",
                        method="PUT",
                        headers={"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"},
                        data=json.dumps({"guard_label": "Hallway Guard"}).encode("utf-8"),
                    )
                    with urllib.request.urlopen(req_rename) as resp:
                        self.assertEqual(resp.status, 200)
                    self.assertTrue(call_event.wait(timeout=3.0))
                    sync_calls_after = [c for c in captured_calls if "devices:requestSync" in c["url"]]
                    self.assertGreaterEqual(len(sync_calls_after), 2)
            finally:
                ctx.stop()
                server.shutdown()
                server.server_close()

    def test_per_sensor_history_ingestion_coalescing_and_filtering(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "history.sqlite"
            store = api_mod.GuardHistoryStore(db_path)

            guard_id = "18b4300000000001"
            detect_id = "18b4300000000002"
            detect_id_int = int(detect_id, 16)
            guard_id_int = int(guard_id, 16)
            base_ms = 1_795_890_000_000  # divisible by 60000

            raw_state = {
                "device_identity": {"node_id": guard_id},
                "recent_security_events": [
                    {
                        "profile_id": "0x235a0303",
                        "event_type": 1,
                        "timestamp_ms": base_ms + 10_000,
                        "data": {"1": 2, "5": 3, "3": {"1": 2}},
                    }
                ],
                "events": [
                    # Two Guard 0x235a0201 motion pings + one 0x235a0301 fact 8 in same 60s bucket -> coalesce to 1
                    {"profile_id": "0x235a0201", "event_type": 1, "timestamp_ms": None, "data": {"1": (base_ms // 1000) + 5, "2": 600}},
                    {"profile_id": "0x235a0201", "event_type": 1, "timestamp_ms": None, "data": {"1": (base_ms // 1000) + 25, "2": 600}},
                    {"profile_id": "0x235a0301", "event_type": 3, "timestamp_ms": None, "data": {"1": {"1": 8, "2": guard_id_int, "3": base_ms + 26_000}}},
                    # Detect door open, close, motion, quiet open
                    {"profile_id": "0x235a0301", "event_type": 3, "timestamp_ms": None, "data": {"1": {"1": 1, "2": detect_id_int, "3": base_ms + 70_000}}},
                    {"profile_id": "0x235a0301", "event_type": 3, "timestamp_ms": None, "data": {"1": {"1": 3, "2": detect_id_int, "3": base_ms + 75_000}}},
                    {"profile_id": "0x235a0301", "event_type": 3, "timestamp_ms": None, "data": {"1": {"1": 7, "2": detect_id_int, "3": base_ms + 130_000}}},
                    {"profile_id": "0x235a0301", "event_type": 3, "timestamp_ms": None, "data": {"1": {"1": 2, "2": detect_id_int, "3": base_ms + 140_000}}},
                    # Guard glass break
                    {"profile_id": "0x235a0301", "event_type": 3, "timestamp_ms": None, "data": {"1": {"1": 52, "2": guard_id_int, "3": base_ms + 150_000}}},
                ],
            }
            detects = [
                {"node_id": detect_id, "fixture_label": "Front Door", "where_label": "Entryway", "placement": "DOOR"}
            ]
            guard_opts = {"guard_label": "Nest Guard", "guard_room": "Living Room"}

            store.ingest_from_state(raw_state, [], detects=detects, guard_options=guard_opts)
            all_evs = store.list_events(limit=50)
            self.assertEqual(len(all_evs), 7)

            # Filter by Detect device_id
            det_evs = store.list_events(limit=50, device_id=detect_id)
            self.assertEqual([e["kind"] for e in det_evs], ["QUIET_OPEN", "MOTION", "DOOR_CLOSED", "DOOR_OPEN"])
            self.assertTrue(all(e["device_name"] == "Front Door" for e in det_evs))

            # Filter by Guard device_id
            guard_evs = store.list_events(limit=50, device_id=guard_id)
            self.assertEqual([e["kind"] for e in guard_evs], ["GLASS_BREAK", "ARMED_HOME", "MOTION"])
            self.assertTrue(all(e["device_name"] == "Nest Guard" for e in guard_evs))

            # Filter by category
            door_evs = store.list_events(limit=50, category="doors")
            self.assertEqual([e["kind"] for e in door_evs], ["QUIET_OPEN", "DOOR_CLOSED", "DOOR_OPEN"])
            motion_evs = store.list_events(limit=50, category="motion")
            self.assertEqual(len(motion_evs), 2)

    def test_detect_battery_degradation_detection(self):
        # 1. Calibrated fresh Duracell CR123A (Master Bedroom real capture)
        fresh = api_mod._parse_detect_battery_algo_sample({"1": 52196, "2": 2433, "3": 52579, "4": 1064})
        self.assertIsNotNone(fresh)
        self.assertEqual(fresh["battery_voltage_v"], 3.19)
        self.assertEqual(fresh["battery_temp_comp_v"], 3.21)
        self.assertEqual(fresh["battery_resistance_ohm"], 0.26)
        self.assertEqual(fresh["battery_temperature_c"], 24.3)
        h_fresh, deg_fresh, reason_fresh = api_mod._classify_detect_battery_health(
            "OK", fresh["battery_voltage_v"], fresh["battery_resistance_ohm"]
        )
        self.assertEqual(h_fresh, "OK")
        self.assertFalse(deg_fresh)
        self.assertIsNone(reason_fresh)

        # 2. Degraded old-shelf CR123A (Front Door real capture)
        aged = api_mod._parse_detect_battery_algo_sample({"1": 44953, "2": 2761, "3": 45172, "4": 4732})
        self.assertIsNotNone(aged)
        self.assertEqual(aged["battery_voltage_v"], 2.74)
        self.assertEqual(aged["battery_resistance_ohm"], 1.16)
        self.assertEqual(aged["battery_temperature_c"], 27.6)
        h_aged, deg_aged, reason_aged = api_mod._classify_detect_battery_health(
            "OK", aged["battery_voltage_v"], aged["battery_resistance_ohm"]
        )
        self.assertEqual(h_aged, "DEGRADED")
        self.assertTrue(deg_aged)
        self.assertIn("2.74 V", reason_aged)
        self.assertIn("1.16", reason_aged)

        # 3. High ESR alone or critically degraded cell
        h_esr, deg_esr, _ = api_mod._classify_detect_battery_health("OK", 2.96, 0.90)
        self.assertEqual(h_esr, "DEGRADED")
        self.assertTrue(deg_esr)
        h_crit, deg_crit, _ = api_mod._classify_detect_battery_health("OK", 2.55, 1.60)
        self.assertEqual(h_crit, "CRITICAL")
        self.assertTrue(deg_crit)

        # 4. End-to-end decode_detects_state + health_alerts + history event on real captured hex
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "guard-wdm-state.json"
            settings_file = root / "guard-settings.json"
            detects_file = root / "detects-wdm-state.json"
            history_db = root / "history.sqlite"

            now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "detects": [
                            {
                                "node_id": "18b4300000000002",
                                "fixture_label": "Front Door",
                                "where_label": "Entryway",
                                "placement": "DOOR",
                            },
                            {
                                "node_id": "18b4300000000003",
                                "fixture_label": "Master Bedroom",
                                "where_label": "Master Bedroom",
                                "placement": "WALL",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Real WDM delta hex containing 0x235a0240 (Front Door aged: 44953/4732; Master Bedroom fresh: 52196/1064)
            front_hex = "15250102103617152402042603b9001505270c33961926a2010000360f0640025a230402182411013532250199af2102c90a250374b025047c1218181818"
            master_hex = "1525010210361715240204260301001505270c33961926a2010000360f0640025a2304021824110135322501e4cb21028109250363cd2504280418181818"
            detects_file.write_text(
                json.dumps(
                    {
                        "detects": {
                            "18b4300000000002": {
                                "node_id": "18b4300000000002",
                                "timeout_sec": 1200,
                                "subscribed_at_utc": now_utc,
                                "last_notify_utc": now_utc,
                                "counter_sub_confirmed": True,
                                "initial_notifys": [],
                                "recent_deltas": [{"seq": 1, "ts_utc": now_utc, "hex": front_hex}],
                            },
                            "18b4300000000003": {
                                "node_id": "18b4300000000003",
                                "timeout_sec": 1200,
                                "subscribed_at_utc": now_utc,
                                "last_notify_utc": now_utc,
                                "counter_sub_confirmed": True,
                                "initial_notifys": [],
                                "recent_deltas": [{"seq": 1, "ts_utc": now_utc, "hex": master_hex}],
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )

            store = api_mod.GuardHistoryStore(history_db)
            status = api_mod.build_normalized_status(
                state_file,
                settings_file,
                history_store=store,
                detects_state_file=detects_file,
            )
            by_id = {d["node_id"]: d for d in status["detects"]}
            self.assertEqual(by_id["18b4300000000002"]["battery_health"], "DEGRADED")
            self.assertTrue(by_id["18b4300000000002"]["battery_degraded"])
            self.assertEqual(by_id["18b4300000000002"]["battery_voltage_v"], 2.74)
            self.assertEqual(by_id["18b4300000000002"]["battery_resistance_ohm"], 1.16)

            self.assertEqual(by_id["18b4300000000003"]["battery_health"], "OK")
            self.assertFalse(by_id["18b4300000000003"]["battery_degraded"])
            self.assertEqual(by_id["18b4300000000003"]["battery_voltage_v"], 3.19)
            self.assertEqual(by_id["18b4300000000003"]["battery_resistance_ohm"], 0.26)

            alert_ids = [a["id"] for a in status["health_alerts"]]
            self.assertIn("detect_battery_18b4300000000002", alert_ids)
            self.assertNotIn("detect_battery_18b4300000000003", alert_ids)

            dev_evs = store.list_events(limit=20, device_id="18b4300000000002", category="device")
            self.assertEqual(len(dev_evs), 1)
            self.assertEqual(dev_evs[0]["kind"], "BATTERY_DEGRADED")

    def test_detect_motion_expires_after_cooldown(self) -> None:
        now_ep = time.time()
        fresh_ms = int((now_ep - 10) * 1000)
        stale_ms = int((now_ep - 300) * 1000)
        now_utc = datetime.fromtimestamp(now_ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        settings = {
            "version": 1,
            "detects": [
                {"node_id": "18b4300000000003", "fixture_label": "Master Bedroom", "placement": "WALL"},
                {"node_id": "18b4300000000002", "fixture_label": "Front Door", "placement": "DOOR"},
            ],
        }
        guard_raw = {
            "traits": {},
            "events": [
                {
                    "profile_id": "0x235a0301",
                    "timestamp_ms": fresh_ms,
                    "data": {1: {1: 7, 2: int("18b4300000000003", 16)}},
                },
                {
                    "profile_id": "0x235a0301",
                    "timestamp_ms": stale_ms,
                    "data": {1: {1: 7, 2: int("18b4300000000002", 16)}},
                },
            ],
        }
        detects_state = {
            "detects": {
                "18b4300000000003": {"node_id": "18b4300000000003", "counter_sub_confirmed": True, "last_notify_utc": now_utc},
                "18b4300000000002": {"node_id": "18b4300000000002", "counter_sub_confirmed": True, "last_notify_utc": now_utc},
            }
        }
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "detects.json"
            df.write_text(json.dumps(detects_state), encoding="utf-8")
            decoded = api_mod.decode_detects_state(df, settings, guard_raw)
        by_id = {d["node_id"]: d for d in decoded}
        self.assertTrue(by_id["18b4300000000003"]["motion_detected"])
        self.assertIsNotNone(by_id["18b4300000000003"]["last_motion_utc"])
        self.assertFalse(by_id["18b4300000000002"]["motion_detected"])
        self.assertIsNotNone(by_id["18b4300000000002"]["last_motion_utc"])

    def test_detect_battery_degradation_clears_after_battery_swap_boot(self) -> None:
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # seq 1: old aged battery 0x235a0240 (2.74 V, 1.16 ohm)
        aged_hex = "15250102103617152402042603b9001505270c33961926a2010000360f0640025a230402182411013532250199af2102c90a250374b025047c1218181818"
        # seq 2: cold boot event 0x235a0501 event_type=2 (after inserting fresh battery)
        boot_hex = "1525010210361715240204260302001505360f0601055a2304021824110235322401002c0205312e332d3224030524040118181818"
        settings = {
            "version": 1,
            "detects": [{"node_id": "18b4300000000002", "fixture_label": "Front Door", "placement": "DOOR"}],
        }
        detects_state = {
            "detects": {
                "18b4300000000002": {
                    "node_id": "18b4300000000002",
                    "counter_sub_confirmed": True,
                    "last_notify_utc": now_utc,
                    "recent_deltas": [{"seq": 1, "ts_utc": now_utc, "hex": aged_hex}],
                    "initial_notifys": [{"seq": 2, "ts_utc": now_utc, "hex": boot_hex}],
                }
            }
        }
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "detects.json"
            df.write_text(json.dumps(detects_state), encoding="utf-8")
            decoded = api_mod.decode_detects_state(df, settings, None)
        det = decoded[0]
        self.assertEqual(det["battery_health"], "OK")
        self.assertFalse(det["battery_degraded"])
        self.assertIsNone(det["battery_voltage_v"])
        self.assertIsNone(det["battery_resistance_ohm"])

    def test_v101_security_hardening_ghome_opt_in_lockout_panic_pin_and_dst(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "state.json"
            detects_file = root / "detects.json"
            settings_file = root / "settings.json"
            token_file = root / "api-token"
            ghome_cfg_file = root / "ghome-config.json"
            history_db = root / "history.sqlite"
            cmd_file = root / "cmd.json"
            res_file = root / "res.json"

            state_file.write_text(json.dumps({"guard_node_id": "18b4300000000001"}), encoding="utf-8")
            detects_file.write_text(json.dumps({"detects": {}}), encoding="utf-8")
            settings_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "timezone_name": "America/New_York",
                        "users": [
                            {"id": "user_1", "dict_key": 1, "user_id": "18b4300000000001", "name": "Owner", "role": "Owner", "pin": "4321", "user_enabled": True, "enabled": True}
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # 1. Dynamic DST offset resolution via IANA timezone_name
            jan_utc = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
            jul_utc = datetime(2026, 7, 15, 12, 0, tzinfo=timezone.utc)
            self.assertEqual(api_mod.resolve_utc_offset_minutes({"timezone_name": "America/New_York"}, now_utc=jan_utc), -300)
            self.assertEqual(api_mod.resolve_utc_offset_minutes({"timezone_name": "America/New_York"}, now_utc=jul_utc), -240)
            self.assertEqual(api_mod.resolve_utc_offset_minutes({}), 0)

            # 2. Google Home bridge is disabled by default -> 404 & no ghome-config.json created
            ctx_off = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=detects_file,
                settings_file=settings_file,
                token_file=token_file,
                ghome_config_file=ghome_cfg_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
            )
            self.assertFalse(ctx_off.ghome.enabled)
            self.assertFalse(ghome_cfg_file.exists())
            srv_off = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx_off))
            port_off = srv_off.server_address[1]
            t_off = threading.Thread(target=srv_off.serve_forever, daemon=True)
            t_off.start()
            try:
                with self.assertRaises(urllib.error.HTTPError) as e_off:
                    urllib.request.urlopen(f"http://127.0.0.1:{port_off}/ghome/oauth/authorize?client_id=x")
                self.assertEqual(e_off.exception.code, 404)

                # 3. Panic END requires valid keypad PIN (403 when omitted or wrong)
                tok = ctx_off.token
                for payload, expected_outcome in (
                    ({"action": "END"}, "PIN_REQUIRED"),
                    ({"action": "END", "pin": "0000"}, "INVALID_PIN"),
                ):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port_off}/api/v1/command/panic",
                        method="POST",
                        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                        data=json.dumps(payload).encode(),
                    )
                    with self.assertRaises(urllib.error.HTTPError) as e_pan:
                        urllib.request.urlopen(req)
                    self.assertEqual(e_pan.exception.code, 403)
                    body = json.loads(e_pan.exception.read().decode())
                    self.assertEqual(body["outcome"], expected_outcome)

                # 4. Concurrent settings writes preserve all changes under _settings_lock
                errors: list[Exception] = []

                def _create_user(idx: int) -> None:
                    try:
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{port_off}/api/v1/users",
                            method="POST",
                            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                            data=json.dumps({"name": f"Member{idx}", "role": "Family", "pin": f"{1000 + idx}", "auth_pin": "4321"}).encode(),
                        )
                        with urllib.request.urlopen(req) as resp:
                            self.assertEqual(resp.status, 201)
                    except Exception as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=_create_user, args=(i,)) for i in range(6)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=10)
                self.assertEqual(errors, [])
                saved = json.loads(settings_file.read_text(encoding="utf-8"))
                self.assertEqual(len(saved["users"]), 7)
            finally:
                ctx_off.stop()
                srv_off.shutdown()
                srv_off.server_close()

            # 5. OAuth PIN oracle lockout: 5 wrong PINs -> 429 Too Many Requests with Retry-After
            ctx_on = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=detects_file,
                settings_file=settings_file,
                token_file=token_file,
                ghome_config_file=ghome_cfg_file,
                history_db=history_db,
                command_file=cmd_file,
                command_result_file=res_file,
                remote_control_supported=True,
                ghome_enabled=True,
            )
            ctx_on.ghome._pin_fail_delay_sec = 0.0
            cid = ctx_on.ghome.ensure_config()["client_id"]
            srv_on = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx_on))
            port_on = srv_on.server_address[1]
            t_on = threading.Thread(target=srv_on.serve_forever, daemon=True)
            t_on.start()
            try:
                redir = "https://oauth-redirect.googleusercontent.com/r/test-proj"
                for attempt in range(5):
                    form = urllib.parse.urlencode(
                        {"client_id": cid, "redirect_uri": redir, "state": "s1", "pin": f"999{attempt}"}
                    ).encode()
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port_on}/ghome/oauth/authorize",
                        method="POST",
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        data=form,
                    )
                    if attempt < 4:
                        with urllib.request.urlopen(req) as resp:
                            self.assertEqual(resp.status, 200)
                    else:
                        with self.assertRaises(urllib.error.HTTPError) as e_lock:
                            urllib.request.urlopen(req)
                        self.assertEqual(e_lock.exception.code, 429)
                        self.assertIn("Retry-After", e_lock.exception.headers)

                # Even the real PIN is blocked while locked out!
                real_form = urllib.parse.urlencode(
                    {"client_id": cid, "redirect_uri": redir, "state": "s1", "pin": "4321"}
                ).encode()
                req_real = urllib.request.Request(
                    f"http://127.0.0.1:{port_on}/ghome/oauth/authorize",
                    method="POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    data=real_form,
                )
                with self.assertRaises(urllib.error.HTTPError) as e_still:
                    urllib.request.urlopen(req_real)
                self.assertEqual(e_still.exception.code, 429)
            finally:
                ctx_on.stop()
                srv_on.shutdown()
                srv_on.server_close()

    def test_detect_stays_online_on_recent_keepalive_when_quiet(self) -> None:
        now = datetime.now(timezone.utc)
        old_notify = (now - timedelta(minutes=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_ka = (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        settings = {"version": 1, "detects": [{"node_id": "18b4300000000002", "fixture_label": "Front Door", "placement": "DOOR"}]}
        detects_state = {
            "detects": {
                "18b4300000000002": {
                    "node_id": "18b4300000000002",
                    "counter_sub_confirmed": True,
                    "timeout_sec": 1200,
                    "last_notify_utc": old_notify,
                    "last_keepalive_utc": fresh_ka,
                }
            }
        }
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "detects.json"
            df.write_text(json.dumps(detects_state), encoding="utf-8")
            decoded = api_mod.decode_detects_state(df, settings, None)
        self.assertTrue(decoded[0]["online"])
        self.assertEqual(decoded[0]["last_seen_utc"], fresh_ka)

    def test_v103_security_and_setup_hardening(self) -> None:
        # 1. Dockerfile runtime stage installs openssl for create_owner_pki_v2.py
        repo_root = Path(__file__).resolve().parents[2]
        dockerfile_text = (repo_root / "server" / "Dockerfile").read_text(encoding="utf-8")
        runtime_stage = dockerfile_text.split("FROM ubuntu:22.04")[-1]
        self.assertIn("openssl", runtime_stage)

        # 2. enrollment.py accepts both --token-file and --out alias
        import subprocess, sys
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "accounts.sqlite"
            enroll_script = repo_root / "server" / "enrollment" / "enrollment.py"
            subprocess.run([sys.executable, str(enroll_script), "--database", str(db_path), "init"], check=True)
            tok1 = root / "tok1.txt"
            subprocess.run(
                [
                    sys.executable, str(enroll_script), "--database", str(db_path), "issue",
                    "--node", "18b4300000000001", "--fabric", "1122334455667788",
                    "--service", "18b4300100000001", "--account", "home", "--token-file", str(tok1),
                ],
                check=True,
            )
            self.assertTrue(len(tok1.read_text(encoding="utf-8").strip()) == 64)

            tok2 = root / "tok2.txt"
            subprocess.run(
                [
                    sys.executable, str(enroll_script), "--database", str(db_path), "issue",
                    "--node", "18b4300000000002", "--fabric", "1122334455667788",
                    "--service", "18b4300100000001", "--account", "home", "--out", str(tok2),
                ],
                check=True,
            )
            self.assertTrue(len(tok2.read_text(encoding="utf-8").strip()) == 64)

            # 3. History bad integers return 400 + Master Passcode required on user mutations + PIN lockout
            state_file = root / "guard-wdm-state.json"
            state_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")
            settings_file = root / "guard-settings.json"
            settings_file.write_text(json.dumps({"pin": "4321", "user_id": "18b4300000000001", "version": 1}), encoding="utf-8")
            token_file = root / "api-token"
            tok = api_mod.ensure_api_token(token_file)
            ctx = api_mod.GuardApiContext(
                state_file=state_file,
                detects_state_file=root / "detects.json",
                settings_file=settings_file,
                token_file=token_file,
                ghome_config_file=root / "ghome.json",
                history_db=root / "history.sqlite3",
                command_file=root / "cmd.json",
                command_result_file=root / "cmd-res.json",
                ghome_enabled=True,
            )
            ctx.ghome._pin_fail_delay_sec = 0.0

            class _BurstHTTPServer(ThreadingHTTPServer):
                request_queue_size = 64

            srv = _BurstHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            auth_hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
            try:
                # 3a. Bad /api/v1/history query params -> 400 Bad Request
                with self.assertRaises(urllib.error.HTTPError) as e_hist:
                    urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/history?limit=abc&days=xyz", headers=auth_hdrs))
                self.assertEqual(e_hist.exception.code, 400)

                # 3b. POST /api/v1/users without auth_pin -> 403 MASTER_PIN_REQUIRED
                with self.assertRaises(urllib.error.HTTPError) as e_u1:
                    urllib.request.urlopen(
                        urllib.request.Request(
                            f"{base}/api/v1/users",
                            method="POST",
                            headers=auth_hdrs,
                            data=json.dumps({"name": "Attacker", "role": "Guest", "pin": "0000"}).encode(),
                        )
                    )
                self.assertEqual(e_u1.exception.code, 403)
                self.assertEqual(json.loads(e_u1.exception.read().decode())["outcome"], "MASTER_PIN_REQUIRED")

                # 3c. PUT /api/v1/users/user_1 with wrong auth_pin -> 403 INVALID_MASTER_PIN
                with self.assertRaises(urllib.error.HTTPError) as e_u2:
                    urllib.request.urlopen(
                        urllib.request.Request(
                            f"{base}/api/v1/users/user_1",
                            method="PUT",
                            headers=auth_hdrs,
                            data=json.dumps({"pin": "9999", "auth_pin": "0000"}).encode(),
                        )
                    )
                self.assertEqual(e_u2.exception.code, 403)
                self.assertEqual(json.loads(e_u2.exception.read().decode())["outcome"], "INVALID_MASTER_PIN")

                # 3d. POST & DELETE succeed with valid auth_pin / X-Auth-Pin
                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/v1/users",
                        method="POST",
                        headers=auth_hdrs,
                        data=json.dumps({"name": "Guest", "role": "Guest", "pin": "7788", "auth_pin": "4321"}).encode(),
                    )
                ) as resp:
                    self.assertEqual(resp.status, 201)
                    u2_id = json.loads(resp.read().decode())["user"]["id"]

                # DELETE without X-Auth-Pin -> 403
                with self.assertRaises(urllib.error.HTTPError) as e_del:
                    urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/users/{u2_id}", method="DELETE", headers=auth_hdrs))
                self.assertEqual(e_del.exception.code, 403)

                # DELETE with X-Auth-Pin -> 200
                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/v1/users/{u2_id}",
                        method="DELETE",
                        headers={**auth_hdrs, "X-Auth-Pin": "4321"},
                    )
                ) as resp:
                    self.assertEqual(resp.status, 200)

                # 4. Parallel burst on /ghome/oauth/authorize cannot bypass 5-attempt lockout
                cid = ctx.ghome.ensure_config()["client_id"]
                redir = "https://oauth-redirect.googleusercontent.com/r/burst-proj"
                barrier = threading.Barrier(12)
                statuses: list[int] = []
                st_lock = threading.Lock()

                def _burst(i: int) -> None:
                    barrier.wait()
                    form = urllib.parse.urlencode(
                        {"client_id": cid, "redirect_uri": redir, "state": "b", "link_code": f"BAD-{i:04d}-CODE-0000"}
                    ).encode()
                    req = urllib.request.Request(
                        f"{base}/ghome/oauth/authorize",
                        method="POST",
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        data=form,
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=10) as r:
                            code = r.status
                    except urllib.error.HTTPError as exc:
                        code = exc.code
                    with st_lock:
                        statuses.append(code)

                threads = [threading.Thread(target=_burst, args=(i,)) for i in range(12)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=15)
                # At most 4 can return 200 (the 5th triggers lockout -> 429; all remaining >= 7 return 429)
                self.assertLessEqual(statuses.count(200), 4)
                self.assertGreaterEqual(statuses.count(429), 8)
            finally:
                ctx.stop()
                srv.shutdown()
                srv.server_close()

    def test_v112_latest_trait_packets_and_0303_history_fixes(self) -> None:
        # 1. Remote arm/panic commands encode actor method 5 (App), not 4 (Nest Tag)
        arm_hex = api_mod._build_arm_command_args_hex(3, "18b4300000000001")
        self.assertIn("350224010530020a", arm_hex)
        panic_hex = api_mod._build_panic_command_args_hex(True, "18b4300000000001")
        self.assertIn("350224010530020a", panic_hex)

        # 2. 0x235a0303 event_type=2 (exit-delay timer state) is ignored; event_type=1 reads field 6 for ARMING vs ARMED
        users = {"18b4300000000001": "Owner"}
        exit_end = {
            "profile_id": "0x235a0303",
            "event_type": 2,
            "timestamp_ms": 1796283495257,
            "data": {"1": 1},
        }
        self.assertIsNone(api_mod._format_event_record(exit_end, users))
        exit_start = {
            "profile_id": "0x235a0303",
            "event_type": 2,
            "timestamp_ms": 1796283435247,
            "data": {"1": 2},
        }
        self.assertIsNone(api_mod._format_event_record(exit_start, users))

        arming_ev = {
            "profile_id": "0x235a0303",
            "event_type": 1,
            "timestamp_ms": 1796283435232,
            "data": {"1": 3, "2": 1, "3": {"1": 5, "2": "0200010000000030b418"}, "5": 1, "6": 2},
        }
        fmt_arming = api_mod._format_event_record(arming_ev, users)
        self.assertIsNotNone(fmt_arming)
        self.assertEqual(fmt_arming["title"], "Arming started: Away and Guarding")
        self.assertEqual(fmt_arming["subtitle"], "Owner via App")

        armed_ev = {
            "profile_id": "0x235a0303",
            "event_type": 1,
            "timestamp_ms": 1796283495233,
            "data": {"1": 3, "2": 3, "3": {"1": 5, "2": "0200010000000030b418"}, "5": 1, "6": 1},
        }
        fmt_armed = api_mod._format_event_record(armed_ev, users)
        self.assertIsNotNone(fmt_armed)
        self.assertEqual(fmt_armed["title"], "Armed: Away and Guarding")
        self.assertEqual(fmt_armed["subtitle"], "Owner via App")

        # 3. latest_trait_packets preserves ARMED_HOME even after recent_deltas evicts the arm packet
        snap = self._sample_snapshot()
        # Construct a minimal WDM NotificationRequest updating 0x235a0303 to {1: 2 (HOME), 3: 3 (ARMED)}
        # Structure { 10: Array [ Structure { 1: Path [ 1: Structure { 2: uint32(0x235a0303) } ], 10: Structure { 1: 2, 3: 3 } } ] }
        armed_home_wdm_hex = "15360a1537013501260203035a231818350a24010224030318181818"
        snap["latest_trait_packets"] = [
            {"seq": 500, "ts_utc": "2026-12-05T17:00:00Z", "hex": armed_home_wdm_hex}
        ]
        snap["recent_deltas"] = []
        raw_state = api_mod.guard_alarm.reconstruct_guard_state(snap)
        t0303 = raw_state["security"]["0x235a0303"]["fields"]
        self.assertEqual(t0303["field_1"], 2)
        self.assertEqual(t0303["field_3"], 3)


if __name__ == "__main__":
    unittest.main()
