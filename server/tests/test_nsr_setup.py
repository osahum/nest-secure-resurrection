"""Tests for the browser Setup Wizard backend (nsr_setup.py) and the Compose role runner."""

from http.server import ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


setup_mod = load_module("nsr_setup", "owner-service/nsr_setup.py")
runner_mod = load_module("nsr_role_runner", "owner-service/nsr_role_runner.py")
api_mod = sys.modules.get("wyse_guard_api") or load_module("wyse_guard_api", "owner-service/wyse_guard_api.py")

GUARD_NODE = 0x18B4300000A1B2C3
FABRIC = 0x00112233445566AA


def make_descriptor(*, vendor=0x235A, product=0x0019, device_id=GUARD_NODE, fabric_id=FABRIC) -> bytes:
    """A device descriptor shaped like the real thing: ints, strings, a byte string and a boolean."""
    out = bytes.fromhex("d500000e000100")
    out += bytes([0x25, 0]) + struct.pack("<H", vendor)
    out += bytes([0x25, 1]) + struct.pack("<H", product)
    out += bytes([0x24, 2, 5])
    out += bytes([0x2C, 4, 6]) + b"SERIAL"
    out += bytes([0x30, 6, 6]) + bytes.fromhex("18b430aabbcc")
    out += bytes([0x2C, 9, 5]) + b"1.4-7"
    if device_id is not None:
        out += bytes([0x27, 10]) + struct.pack("<Q", device_id)
    if fabric_id:
        out += bytes([0x27, 11]) + struct.pack("<Q", fabric_id)
    out += bytes([0x29, 101])
    return out + b"\x18"


def make_identify_response(descriptor: bytes, *, source=GUARD_NODE, exchange_id=0x4E53) -> bytes:
    header = struct.pack("<HIQQ", 0x1300, 77, source, 1)
    exchange = struct.pack("<BBHI", 0x10, 2, exchange_id, 0x0000000E)
    return header + exchange + descriptor


class FakeGuard:
    """A TCP listener that answers one Weave IdentifyRequest per connection."""

    def __init__(self, reply: bytes | None):
        self.reply = reply
        self.requests: list[bytes] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(2.0)
                    head = conn.recv(2)
                    if len(head) == 2:
                        (length,) = struct.unpack("<H", head)
                        self.requests.append(conn.recv(length))
                        if self.reply is not None:
                            conn.sendall(struct.pack("<H", len(self.reply)) + self.reply)
                except OSError:
                    pass

    def close(self) -> None:
        self.sock.close()


class IdentifyProtocolTests(unittest.TestCase):
    def test_request_is_a_wildcard_identify_to_any_node(self) -> None:
        frame = setup_mod.build_identify_request(local_node=1, message_id=9, exchange_id=0x1234)
        (length,) = struct.unpack_from("<H", frame, 0)
        message = frame[2:]
        self.assertEqual(length, len(message))
        header_field, msg_id, src, dst = struct.unpack_from("<HIQQ", message, 0)
        self.assertEqual((header_field, msg_id, src, dst), (0x1300, 9, 1, 0xFFFFFFFFFFFFFFFF))
        flags, msg_type, eid, profile = struct.unpack_from("<BBHI", message, 22)
        self.assertEqual((flags, msg_type, eid, profile), (0x11, 1, 0x1234, 0x0000000E))
        # Upstream IdentifyRequestMessage::Decode requires exactly 16 criteria bytes.
        self.assertEqual(message[30:], struct.pack("<QIHH", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFF, 0xFFFF))

    def test_response_yields_node_and_fabric(self) -> None:
        parsed = setup_mod.parse_identify_response(make_identify_response(make_descriptor()))
        self.assertEqual(parsed["node_id"], "18b4300000a1b2c3")
        self.assertEqual(parsed["fabric_id"], "00112233445566aa")
        self.assertTrue(parsed["is_nest"])

    def test_response_falls_back_to_header_source_and_reports_no_fabric(self) -> None:
        raw = make_identify_response(make_descriptor(device_id=None, fabric_id=0, vendor=0x1234))
        parsed = setup_mod.parse_identify_response(raw)
        self.assertEqual(parsed["node_id"], "18b4300000a1b2c3")
        self.assertEqual(parsed["fabric_id"], "0" * 16)
        self.assertFalse(parsed["is_nest"])

    def test_malformed_replies_are_rejected(self) -> None:
        good = make_identify_response(make_descriptor())
        with self.assertRaises(ValueError):
            setup_mod.parse_identify_response(good[:20])
        encrypted = struct.pack("<H", 0x1310) + good[2:]
        with self.assertRaises(ValueError):
            setup_mod.parse_identify_response(encrypted)
        wrong_profile = good[:26] + struct.pack("<I", 0x00000004) + good[30:]
        with self.assertRaises(ValueError):
            setup_mod.parse_identify_response(wrong_profile)
        with self.assertRaises(ValueError):
            setup_mod.parse_device_descriptor(b"\x15\x18")
        with self.assertRaises(ValueError):
            setup_mod.parse_device_descriptor(bytes.fromhex("d500000e000100") + bytes([0x27, 10, 1, 2]))

    def test_identify_over_tcp_round_trip(self) -> None:
        guard = FakeGuard(make_identify_response(make_descriptor()))
        try:
            got = setup_mod.identify_unsecured("127.0.0.1", port=guard.port, timeout=2.0)
        finally:
            guard.close()
        self.assertEqual(got["node_id"], "18b4300000a1b2c3")
        self.assertEqual(len(guard.requests), 1)
        self.assertEqual(len(guard.requests[0]), 46)

    def test_silent_device_raises_instead_of_hanging(self) -> None:
        guard = FakeGuard(None)
        try:
            with self.assertRaises((OSError, ValueError)):
                setup_mod.identify_unsecured("127.0.0.1", port=guard.port, timeout=1.0)
        finally:
            guard.close()


class ValidationTests(unittest.TestCase):
    def test_ids_keys_and_addresses(self) -> None:
        self.assertEqual(setup_mod.normalize_hex_id(" 0x18B4300000A1B2C3 ", "Node ID"), "18b4300000a1b2c3")
        for bad in ("", "18b43", "0" * 16, "zzzzzzzzzzzzzzzz"):
            with self.assertRaises(setup_mod.SetupError):
                setup_mod.normalize_hex_id(bad, "Node ID")
        self.assertEqual(setup_mod.normalize_entry_key(" ab-c1 23 "), "ABC123")
        for bad in ("", "ABC12", "ABC1234", "ABC12!"):
            with self.assertRaises(setup_mod.SetupError):
                setup_mod.normalize_entry_key(bad)
        self.assertEqual(setup_mod.normalize_ipv4("192.168.1.20", "x"), "192.168.1.20")
        for bad in ("", "guard.local", "0.0.0.0", "127.0.0.1", "224.0.0.1", "300.1.1.1"):
            with self.assertRaises(setup_mod.SetupError):
                setup_mod.normalize_ipv4(bad, "x")
        self.assertEqual(setup_mod.normalize_advertise_host("Guard.Example.com"), "guard.example.com")
        for bad in ("", "0.0.0.0", "127.0.0.1", "bad host", "http://x", "1.2.3"):
            with self.assertRaises(setup_mod.SetupError):
                setup_mod.normalize_advertise_host(bad)

    def test_scan_only_on_private_networks(self) -> None:
        self.assertEqual(setup_mod.scan_network_for("192.168.7.33"), ipaddress.IPv4Network("192.168.7.0/24"))
        for bad in ("", "8.8.8.8", "127.0.0.1", "169.254.3.4", "my-server.local"):
            with self.assertRaises(setup_mod.SetupError):
                setup_mod.scan_network_for(bad)

    def test_scan_identifies_found_hosts_and_skips_excluded(self) -> None:
        net = ipaddress.IPv4Network("192.168.9.0/24")
        open_hosts = {"192.168.9.5", "192.168.9.40", "192.168.9.77"}
        probed: list[str] = []

        def fake_open(addr, timeout, port=11095):
            probed.append(addr)
            return addr in open_hosts

        def fake_identify(addr, timeout=4.0, port=11095):
            if addr == "192.168.9.40":
                return {"node_id": "18b4300000a1b2c3", "fabric_id": "0" * 16, "is_nest": True}
            raise OSError("silent")

        with mock.patch.object(setup_mod, "_port_open", fake_open), mock.patch.object(setup_mod, "identify_unsecured", fake_identify):
            found = setup_mod.scan_for_guards(net, exclude={"192.168.9.5"}, budget_sec=0.0)
        self.assertNotIn("192.168.9.5", probed)
        self.assertEqual([d["ip"] for d in found], ["192.168.9.40", "192.168.9.77"])
        self.assertTrue(found[0]["identified"])
        self.assertFalse(found[1]["identified"])

    def test_last_json_object_ignores_library_chatter(self) -> None:
        text = "WEAVE: noise {not json}\nmore\n{\n  \"enroll_ok\": true,\n  \"db_row\": {\n    \"bound_at\": 5\n  }\n}\n"
        self.assertEqual(setup_mod._last_json_object(text)["db_row"]["bound_at"], 5)
        self.assertEqual(setup_mod._last_json_object("no json here"), {})


class SetupManagerTests(unittest.TestCase):
    def _manager(self, td: str, **env: str):
        base = {"NSR_RUNTIME": "compose", "NSR_HOST_IP": "192.168.1.50"}
        base.update(env)
        return setup_mod.SetupManager(Path(td) / "data", Path(td) / "install", environ=base)

    def _configure(self, mgr, **overrides):
        args = dict(
            advertise_host="192.168.1.50", guard_ip="192.168.1.77",
            node_id="18B4300000A1B2C3", fabric_id="00112233445566AA", account_id="my-home",
        )
        args.update(overrides)
        with mock.patch.object(mgr, "_generate_identity") as gen, mock.patch.object(mgr, "_stage_files") as stage, \
                mock.patch.object(mgr, "wait_for_services", return_value={"directory": True, "pairing": True, "gateway": True}):
            result = mgr.configure(**args)
        return result, gen, stage

    def test_unconfigured_state_points_at_the_form(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            state = mgr.state()
            self.assertEqual(state["install"], "compose")
            self.assertTrue(state["can_configure"])
            self.assertFalse(state["configured"])
            self.assertEqual(state["host_hint"], "192.168.1.50")
            self.assertEqual(state["ports"], {"directory": 11096, "gateway": 11095, "pairing": 11097})
            by_key = {s["key"]: s["state"] for s in state["chain"]}
            self.assertEqual(by_key, {"server": "ok", "configured": "todo", "services": "idle", "paired": "idle", "online": "idle"})

    def test_configure_writes_what_the_role_runners_need(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            result, gen, stage = self._configure(mgr)
            self.assertTrue(result["ok"])
            gen.assert_called_once()
            stage.assert_called_once()
            root = Path(td) / "data" / "owner-service-v2"

            directory = runner_mod.load_runtime(root / "directory" / "runtime.json")
            self.assertEqual(directory["generation"], 1)
            self.assertEqual(directory["argv"][0], "/usr/local/bin/owner-service-v2")
            self.assertEqual(directory["argv"][1:7], ["--role", "directory", "--node-id", "18b4300200000001", "--fabric-id", "00112233445566aa"])
            self.assertIn(str(root / "directory" / "cert.weave"), directory["argv"])
            self.assertEqual(directory["env"]["WYSE_ADVERTISE_HOST"], "192.168.1.50")
            self.assertEqual(directory["env"]["WYSE_GATEWAY_PORT"], "11095")
            self.assertEqual(directory["env"]["WYSE_PAIRING_PORT"], "11097")
            # The regression fixed in v1.0.1: every role must be told which Guard is allowed.
            for role in ("directory", "pairing", "gateway"):
                rt = runner_mod.load_runtime(root / role / "runtime.json")
                self.assertEqual(rt["env"]["WYSE_ALLOWED_GUARD_NODE_ID"], "18b4300000a1b2c3", role)

            gateway = runner_mod.load_runtime(root / "gateway" / "runtime.json")
            self.assertEqual(gateway["argv"][1:5], ["--role", "gateway", "--node-id", "18b4300200000011"])
            self.assertEqual(gateway["env"]["WYSE_CERT_DIR"], str(root / "gateway" / "certs"))
            self.assertEqual(gateway["env"]["WYSE_WDM_STATE_PATH"], str(root / "state" / "guard-wdm-state.json"))
            pairing = runner_mod.load_runtime(root / "pairing" / "runtime.json")
            self.assertEqual(pairing["env"]["GUARD_ENROLLMENT_DB"], str(root / "accounts" / "accounts.sqlite"))

            env_file = setup_mod.read_env_file(Path(td) / "data" / "nest-secure-resurrection.env")
            self.assertEqual(env_file["NSR_GUARD_NODE_ID"], "18b4300000a1b2c3")
            self.assertEqual(env_file["NSR_DIRECTORY_IP"], "192.168.1.50")
            self.assertEqual(env_file["NSR_DIRECTORY_PORT"], "11096")
            self.assertEqual(env_file["NSR_GATEWAY_PORT"], "11095")
            self.assertNotIn("NSR_SKIP_CONTAINER_CHECK", env_file)
            self.assertEqual((Path(td) / "data" / "setup-config.json").stat().st_mode & 0o777, 0o600)
            self.assertTrue(mgr.is_configured())

    def test_reconfigure_bumps_generation_and_keeps_extra_env_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            self._configure(mgr)
            env_path = Path(td) / "data" / "nest-secure-resurrection.env"
            env_path.write_text(env_path.read_text() + "NSR_HOMEKIT_ENABLED=1\n")
            self._configure(mgr, advertise_host="192.168.1.60")
            rt = runner_mod.load_runtime(Path(td) / "data" / "owner-service-v2" / "directory" / "runtime.json")
            self.assertEqual(rt["generation"], 2)
            self.assertEqual(rt["env"]["WYSE_GATEWAY_HOST"], "192.168.1.60")
            env_file = setup_mod.read_env_file(env_path)
            self.assertEqual(env_file["NSR_HOMEKIT_ENABLED"], "1")
            self.assertEqual(env_file["NSR_ADVERTISE_HOST"], "192.168.1.60")

    def test_configure_rejects_bad_input_before_touching_disk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            for bad in (
                {"node_id": "nope"}, {"fabric_id": "0" * 16}, {"guard_ip": "not-an-ip"},
                {"advertise_host": "127.0.0.1"}, {"guard_ip": "192.168.1.50"}, {"account_id": "bad/name"},
            ):
                with self.assertRaises(setup_mod.SetupError, msg=str(bad)):
                    self._configure(mgr, **bad)
            self.assertFalse((Path(td) / "data").exists())

    def test_classic_install_cannot_be_reconfigured_from_the_browser(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = setup_mod.SetupManager(
                Path(td) / "data", Path(td) / "install",
                environ={
                    "NSR_DIRECTORY_IP": "192.168.1.50", "NSR_GATEWAY_IP": "192.168.1.51", "NSR_PAIRING_IP": "192.168.1.52",
                    "NSR_GUARD_NODE_ID": "18b4300000a1b2c3", "NSR_FABRIC_ID": "00112233445566aa", "NSR_GUARD_IP": "192.168.1.77",
                },
            )
            self.assertFalse(mgr.managed)
            self.assertTrue(mgr.is_configured())
            self.assertEqual(mgr.ports(), {"directory": 11095, "gateway": 11095, "pairing": 11095})
            self.assertEqual(mgr.service_endpoints()["gateway"], ("192.168.1.51", 11095))
            with self.assertRaises(setup_mod.SetupError) as raised:
                mgr.configure(advertise_host="192.168.1.50", guard_ip="192.168.1.77", node_id="18b4300000a1b2c3", fabric_id="00112233445566aa")
            self.assertEqual(raised.exception.code, "CLASSIC_INSTALL")
            with self.assertRaises(setup_mod.SetupError):
                mgr.enroll("ABC123")

    def test_chain_follows_pairing_and_online(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            self._configure(mgr)
            db = Path(td) / "data" / "owner-service-v2" / "accounts" / "accounts.sqlite"
            db.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(db)
            conn.execute(
                "CREATE TABLE enrollment (node TEXT PRIMARY KEY, fabric TEXT, service TEXT, account TEXT, digest BLOB, expires_at INTEGER, bound_at INTEGER)"
            )
            conn.execute(
                "INSERT INTO enrollment VALUES(?,?,?,?,?,?,NULL)",
                ("18b4300000a1b2c3", "00112233445566aa", "18b4300100000001", "my-home", b"x" * 32, 9999999999),
            )
            conn.commit()

            def states(online, services_up=True):
                up = {"directory": services_up, "pairing": True, "gateway": True}
                with mock.patch.object(mgr, "probe_services", return_value=up):
                    return {s["key"]: s["state"] for s in mgr.status_chain(guard_online=online)}

            self.assertEqual(states(None), {"server": "ok", "configured": "ok", "services": "ok", "paired": "todo", "online": "idle"})
            self.assertEqual(states(None, services_up=False)["services"], "fail")
            conn.execute("UPDATE enrollment SET bound_at=?", (int(time.time()),))
            conn.commit()
            self.assertEqual(states(False)["online"], "todo", "a Guard paired seconds ago is still coming up")
            conn.execute("UPDATE enrollment SET bound_at=1")
            conn.commit()
            conn.close()
            self.assertEqual(states(False)["online"], "fail")
            self.assertEqual(states(None)["online"], "fail")
            self.assertEqual(states(True), {"server": "ok", "configured": "ok", "services": "ok", "paired": "ok", "online": "ok"})

    def test_identify_reads_node_id_from_the_guard_then_verifies_with_entry_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            announced = {"node_id": "18b4300000a1b2c3", "fabric_id": "0" * 16, "is_nest": True}
            worker = mock.Mock(return_value={"node": "18b4300000a1b2c3", "fabric": "00112233445566aa", "created_fabric": True})
            with mock.patch.object(setup_mod, "wake_device", return_value=True), \
                    mock.patch.object(setup_mod, "identify_unsecured", return_value=announced), \
                    mock.patch.object(mgr, "_run_pase_worker", worker):
                got = mgr.identify("192.168.1.77", "abc123")
            worker.assert_called_once_with("192.168.1.77", "ABC123", "18b4300000a1b2c3")
            self.assertEqual((got["node_id"], got["fabric_id"], got["created_fabric"]), ("18b4300000a1b2c3", "00112233445566aa", True))

    def test_identify_failures_are_explained(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            with mock.patch.object(setup_mod, "wake_device", return_value=False):
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.identify("192.168.1.77", "ABC123")
            self.assertEqual(raised.exception.code, "GUARD_UNREACHABLE")

            with mock.patch.object(setup_mod, "wake_device", return_value=True), \
                    mock.patch.object(setup_mod, "identify_unsecured", side_effect=OSError("silent")):
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.identify("192.168.1.77", "ABC123")
            self.assertEqual(raised.exception.code, "NODE_ID_NEEDED")

            for worker_reply, code in (
                ({"error": "DeviceManagerException", "err": 4047}, "ENTRY_KEY_REJECTED"),
                ({"error": "Timeout"}, "GUARD_SILENT"),
                ({"error": "ValueError"}, "IDENTITY_MISMATCH"),
                ({"error": "MissingLibrary"}, "NO_OPENWEAVE"),
            ):
                with mock.patch.object(setup_mod, "wake_device", return_value=True), \
                        mock.patch.object(mgr, "_run_pase_worker", return_value=worker_reply):
                    with self.assertRaises(setup_mod.SetupError) as raised:
                        mgr.identify("192.168.1.77", "ABC123", "18b4300000a1b2c3")
                self.assertEqual(raised.exception.code, code)
            # The lock is released after every failure.
            self.assertTrue(mgr._op_lock.acquire(blocking=False))
            mgr._op_lock.release()

    def test_enroll_reports_success_only_when_the_binding_exists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            self._configure(mgr)
            up = {"directory": True, "pairing": True, "gateway": True}
            ok_out = "chatter\n" + json.dumps({"enroll_ok": True, "db_row": {"bound_at": 123}, "elapsed_s": 4.2}, indent=2) + "\n"
            bad_out = json.dumps({"enroll_ok": False, "enroll_error": "Device Error: 4050", "db_row": None}, indent=2) + "\n"

            def fake_run(stdout, code):
                return mock.Mock(return_value=subprocess.CompletedProcess([], code, stdout=stdout, stderr=""))

            with mock.patch.object(mgr, "wait_for_services", return_value=up), mock.patch.object(setup_mod.subprocess, "run", fake_run(ok_out, 0)) as run:
                self.assertTrue(mgr.enroll("abc123")["paired"])
            call = run.call_args
            self.assertEqual(call.kwargs["input"], "ABC123\n")
            self.assertEqual(call.kwargs["env"]["NSR_SKIP_CONTAINER_CHECK"], "1")
            self.assertEqual(call.kwargs["env"]["NSR_GUARD_NODE_ID"], "18b4300000a1b2c3")
            self.assertIn("--device-addr", call.args[0])
            self.assertNotIn("ABC123", " ".join(call.args[0]))

            with mock.patch.object(mgr, "wait_for_services", return_value=up), mock.patch.object(setup_mod.subprocess, "run", fake_run(bad_out, 1)):
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.enroll("ABC123")
            self.assertEqual(raised.exception.code, "ENROLL_FAILED")
            self.assertIn("4050", raised.exception.hint)

            down = dict(up, pairing=False)
            with mock.patch.object(mgr, "wait_for_services", return_value=down):
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.enroll("ABC123")
            self.assertEqual(raised.exception.code, "SERVICES_DOWN")

    def test_scan_falls_back_when_the_hint_is_a_host_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            seen = {}

            def fake_scan(network, *, exclude=None, **kw):
                seen["network"], seen["exclude"] = str(network), exclude
                return []

            with mock.patch.object(setup_mod, "scan_for_guards", fake_scan):
                result = mgr.scan("my-server.local")
            self.assertEqual(result["network"], "192.168.1.0/24")
            self.assertIn("192.168.1.50", seen["exclude"], "this server publishes 11095 too and must not list itself")
            mgr.env["NSR_HOST_IP"] = ""
            with self.assertRaises(setup_mod.SetupError) as raised:
                mgr.scan("my-server.local")
            self.assertEqual(raised.exception.code, "NO_NETWORK")

    def test_only_one_long_operation_at_a_time(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = self._manager(td)
            with mgr._exclusive("testing"):
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.scan("192.168.1.50")
            self.assertEqual(raised.exception.code, "BUSY")
            self.assertEqual(raised.exception.status, 409)


class SetupRoutesTests(unittest.TestCase):
    def test_setup_routes_need_the_token_and_report_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "data" / "owner-service-v2"
            ctx = api_mod.GuardApiContext(
                state_file=root / "state" / "guard-wdm-state.json",
                settings_file=root / "accounts" / "guard-settings.json",
                accounts_db=root / "accounts" / "accounts.sqlite",
                token_file=root / "accounts" / "api-token",
                history_db=root / "state" / "guard-history.sqlite",
                command_file=root / "state" / "guard-command.json",
                command_result_file=root / "state" / "guard-command-result.json",
                ghome_enabled=False,
                homekit_enabled=False,
            )
            self.assertEqual(ctx.setup.data_dir, Path(td) / "data")
            ctx.setup = setup_mod.SetupManager(Path(td) / "data", Path(td) / "install", environ={"NSR_RUNTIME": "compose"})
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_address[1]}"
            auth = {"Authorization": f"Bearer {ctx.token}", "Content-Type": "application/json"}

            def call(path, body=None, headers=None):
                data = json.dumps(body).encode() if body is not None else None
                req = urllib.request.Request(base + path, data=data, headers=headers or {}, method="POST" if body is not None else "GET")
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        return resp.status, json.loads(resp.read().decode())
                except urllib.error.HTTPError as err:
                    return err.code, json.loads(err.read().decode() or "{}")

            try:
                self.assertEqual(call("/api/v1/setup/state")[0], 401)
                self.assertEqual(call("/api/v1/setup/scan", {"hint": "192.168.1.50"})[0], 401)

                status, state = call("/api/v1/setup/state", headers=auth)
                self.assertEqual(status, 200)
                self.assertFalse(state["configured"])
                self.assertEqual([s["key"] for s in state["chain"]], ["server", "configured", "services", "paired", "online"])

                status, body = call("/api/v1/setup/identify", {"guard_ip": "192.168.1.77", "entry_key": "nope"}, auth)
                self.assertEqual((status, body["code"]), (400, "BAD_ENTRY_KEY"))
                status, body = call("/api/v1/setup/scan", {"hint": "8.8.8.8"}, auth)
                self.assertEqual((status, body["code"]), (400, "NO_NETWORK"))
                status, body = call("/api/v1/setup/enroll", {"entry_key": "ABC123"}, auth)
                self.assertEqual((status, body["code"]), (409, "NOT_CONFIGURED"))
                self.assertEqual(call("/api/v1/setup/nope", {}, auth)[0], 404)

                with urllib.request.urlopen(base + "/setup", timeout=10) as resp:
                    page = resp.read().decode()
                self.assertIn("Set up my Guard", page)
                self.assertNotIn(ctx.token, page)
            finally:
                server.shutdown()
                server.server_close()
                ctx.stop()

    def test_rich_state_logs_redaction_and_ble_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "data" / "owner-service-v2"
            settings_path = root / "accounts" / "guard-settings.json"
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            fabric_secret = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
            settings_path.write_text(
                json.dumps(
                    {
                        "timezone_name": "America/New_York",
                        "guard_label": "Front Hall Guard",
                        "fabric_secret_hex": fabric_secret,
                        "users": [
                            {"id": "user_1", "dict_key": 1, "name": "Owner", "role": "Owner", "pin": "482910"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ctx = api_mod.GuardApiContext(
                state_file=root / "state" / "guard-wdm-state.json",
                settings_file=settings_path,
                accounts_db=root / "accounts" / "accounts.sqlite",
                token_file=root / "accounts" / "api-token",
                history_db=root / "state" / "guard-history.sqlite",
                command_file=root / "state" / "guard-command.json",
                command_result_file=root / "state" / "guard-command-result.json",
                ghome_enabled=False,
                homekit_enabled=False,
            )
            ctx.setup = setup_mod.SetupManager(
                Path(td) / "data",
                Path(td) / "install",
                environ={"NSR_RUNTIME": "compose"},
                log_buffer=ctx.log_buffer,
            )
            fake_normalized = {
                "online": True,
                "arm_mode": "HOME_AND_GUARDING",
                "arm_state": "ARMED",
                "device": {"guard_label": "Front Hall Guard"},
                "power": {"ac_present": True, "battery_pct": 94},
                "detects": [
                    {
                        "node_id": "18b4300000000002",
                        "fixture_label": "Front Door",
                        "where_label": "Entryway",
                        "placement": "DOOR",
                        "online": True,
                        "open_close_state": "CLOSED",
                        "battery_health": "OK",
                    }
                ],
            }
            # Inject deliberately sensitive log strings to verify aggressive redaction.
            ctx.record_diag(
                "warn",
                "api",
                f"Authorization: Bearer {ctx.token} pin=482910 master_pin=482910 "
                f"fabric_secret_hex={fabric_secret} wifi_password=\"MyHomeWifi2026!\" "
                f"entry_key=XY9Z23 --pairing-code XY9Z23 #token={ctx.token} node 18b4300000a1b2c3",
            )

            server = ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(ctx))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_address[1]}"
            auth = {"Authorization": f"Bearer {ctx.token}", "Content-Type": "application/json"}

            def call(path, body=None, headers=None):
                data = json.dumps(body).encode() if body is not None else None
                req = urllib.request.Request(
                    base + path, data=data, headers=headers or {}, method="POST" if body is not None else "GET"
                )
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        return resp.status, json.loads(resp.read().decode())
                except urllib.error.HTTPError as err:
                    return err.code, json.loads(err.read().decode() or "{}")

            try:
                # Auth required on logs & BLE endpoints
                self.assertEqual(call("/api/v1/setup/logs")[0], 401)
                self.assertEqual(call("/api/v1/setup/ble-scan", {})[0], 401)
                self.assertEqual(call("/api/v1/setup/ble-wifi", {})[0], 401)

                with mock.patch.object(ctx, "get_normalized_status", return_value=fake_normalized), \
                        mock.patch.object(setup_mod, "is_ble_available", return_value=False), \
                        mock.patch.object(setup_mod, "is_homekit_supported", return_value=True):
                    status, state = call("/api/v1/setup/state", headers=auth)
                    self.assertEqual(status, 200)
                    self.assertTrue(state["has_master_pin"])
                    self.assertEqual(state["timezone_name"], "America/New_York")
                    self.assertFalse(state["homekit_enabled"])
                    self.assertIsInstance(state["homekit_supported"], bool)
                    self.assertFalse(state["ble_available"])
                    gs = state["guard_status"]
                    self.assertEqual(gs["online"], True)
                    self.assertEqual(gs["arm_mode"], "HOME_AND_GUARDING")
                    self.assertEqual(gs["arm_state"], "ARMED")
                    self.assertEqual(gs["guard_label"], "Front Hall Guard")
                    self.assertEqual(gs["ac_present"], True)
                    self.assertEqual(gs["battery_pct"], 94)
                    self.assertEqual(
                        gs["detects"],
                        [
                            {
                                "node_id": "18b4300000000002",
                                "fixture_label": "Front Door",
                                "where_label": "Entryway",
                                "placement": "DOOR",
                                "online": True,
                                "open_close_state": "CLOSED",
                                "battery_health": "OK",
                            }
                        ],
                    )

                    status, logs = call("/api/v1/setup/logs?limit=20", headers=auth)
                    self.assertEqual(status, 200)
                    self.assertTrue(logs["ok"])
                    self.assertIn("services", logs)
                    self.assertIn("homekit", logs)
                    self.assertIn("entries", logs)
                    self.assertGreaterEqual(len(logs["entries"]), 1)
                    dumped = json.dumps(logs)
                    for secret in (ctx.token, fabric_secret, "482910", "MyHomeWifi2026!", "XY9Z23"):
                        self.assertNotIn(secret, dumped)
                    self.assertIn("18b4300000a1b2c3", dumped)
                    self.assertNotIn("setup_code", dumped)

                    # Server-side BLE unavailable returns clean structured 503 BLE_UNAVAILABLE
                    status, ble_scan_res = call("/api/v1/setup/ble-scan", {"timeout_sec": 4}, auth)
                    self.assertEqual((status, ble_scan_res["code"]), (503, "BLE_UNAVAILABLE"))
                    self.assertIn("Web Bluetooth", ble_scan_res.get("hint", ""))

                    status, ble_wifi_res = call(
                        "/api/v1/setup/ble-wifi",
                        {"entry_key": "ABC123", "ssid": "HomeWiFi", "password": "MyPassword123"},
                        auth,
                    )
                    self.assertEqual((status, ble_wifi_res["code"]), (503, "BLE_UNAVAILABLE"))
            finally:
                server.shutdown()
                server.server_close()
                ctx.stop()


class DiagnosticsAndBleTests(unittest.TestCase):
    def test_sanitize_log_text_redacts_secrets_but_preserves_node_ids(self) -> None:
        token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        raw = (
            f'Connecting Guard 18b4300000a1b2c3 fabric 00112233445566aa '
            f'http://192.168.1.50:8420/#token={token} '
            f'{{"pin": "1234", "wifi_password": "TopSecretWifi!", "entry_key": "K9M2P4", "fabric_secret_hex": "{token}"}} '
            f'--entry-key K9M2P4 Bearer {token}'
        )
        clean = setup_mod.sanitize_log_text(raw, extra_secrets=(token, "TopSecretWifi!"))
        for secret in (token, "1234", "TopSecretWifi!", "K9M2P4"):
            self.assertNotIn(secret, clean)
        self.assertIn("18b4300000a1b2c3", clean)
        self.assertIn("00112233445566aa", clean)

    def test_state_defaults_when_settings_empty_and_updates_when_pin_set(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = setup_mod.SetupManager(Path(td) / "data", Path(td) / "install", environ={"NSR_RUNTIME": "compose"})
            st = mgr.state()
            self.assertFalse(st["has_master_pin"])
            self.assertEqual(st["timezone_name"], "UTC")
            self.assertEqual(st["guard_status"]["online"], False)
            self.assertEqual(st["guard_status"]["guard_label"], "Nest Guard")
            self.assertEqual(st["guard_status"]["detects"], [])
            self.assertIsNone(st["guard_status"]["ac_present"])
            self.assertIsNone(st["guard_status"]["battery_pct"])
            self.assertIsInstance(st["homekit_supported"], bool)
            self.assertFalse(st["homekit_enabled"])
            self.assertIsInstance(st["ble_available"], bool)

            mgr.settings_file.parent.mkdir(parents=True, exist_ok=True)
            mgr.settings_file.write_text(
                json.dumps({"timezone_name": "Europe/London", "users": [{"pin": "2468"}]}),
                encoding="utf-8",
            )
            st2 = mgr.state()
            self.assertTrue(st2["has_master_pin"])
            self.assertEqual(st2["timezone_name"], "Europe/London")

    def test_service_endpoints_bridge_host_override_and_dns_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Default bridge mode
            mgr_bridge = setup_mod.SetupManager(
                Path(td) / "data", Path(td) / "install", environ={"NSR_RUNTIME": "compose"}
            )
            self.assertEqual(
                mgr_bridge.service_endpoints(),
                {"directory": ("directory", 11095), "pairing": ("pairing", 11095), "gateway": ("127.0.0.1", 11095)},
            )

            # Host network mode (e.g. HomeKit overlay)
            mgr_host = setup_mod.SetupManager(
                Path(td) / "data",
                Path(td) / "install",
                environ={
                    "NSR_RUNTIME": "compose",
                    "NSR_NETWORK_MODE": "host",
                    "NSR_DIRECTORY_PORT": "11096",
                    "NSR_PAIRING_PORT": "11097",
                },
            )
            self.assertEqual(
                mgr_host.service_endpoints(),
                {"directory": ("127.0.0.1", 11096), "pairing": ("127.0.0.1", 11097), "gateway": ("127.0.0.1", 11095)},
            )

            # Explicit NSR_PROBE_* overrides take precedence
            mgr_override = setup_mod.SetupManager(
                Path(td) / "data",
                Path(td) / "install",
                environ={
                    "NSR_RUNTIME": "compose",
                    "NSR_PROBE_DIRECTORY": "127.0.0.1:11096",
                    "NSR_PROBE_PAIRING": "127.0.0.1:11097",
                },
            )
            self.assertEqual(
                mgr_override.service_endpoints(),
                {"directory": ("127.0.0.1", 11096), "pairing": ("127.0.0.1", 11097), "gateway": ("127.0.0.1", 11095)},
            )

            # Automatic DNS-failure fallback to 127.0.0.1:<port> when bridge hostnames don't resolve
            probed: list[tuple[str, int]] = []

            def fake_open(host, timeout, port=11095):
                probed.append((host, port))
                return host == "127.0.0.1"

            with mock.patch.object(setup_mod, "_port_open", fake_open), \
                    mock.patch.object(setup_mod, "_host_resolvable", return_value=False):
                details = mgr_bridge.probe_service_details()
            self.assertEqual(details["directory"], {"endpoint": "127.0.0.1:11096", "reachable": True})
            self.assertEqual(details["pairing"], {"endpoint": "127.0.0.1:11097", "reachable": True})
            self.assertEqual(details["gateway"], {"endpoint": "127.0.0.1:11095", "reachable": True})

    def test_ble_scan_and_wifi_helpers_with_mocked_ble_module(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mgr = setup_mod.SetupManager(Path(td) / "data", Path(td) / "install", environ={"NSR_RUNTIME": "compose"})

            class FakeAuthError(RuntimeError):
                pass

            class FakeStatusError(RuntimeError):
                def __init__(self, profile, code):
                    self.profile = profile
                    self.code = code
                    super().__init__("status error")

            class FakeTransport:
                def __init__(self, address):
                    self.address = address

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *exc):
                    return None

            class FakeMod:
                AuthenticationError = FakeAuthError
                StatusReportError = FakeStatusError
                BleakWoBleTransport = FakeTransport

                @staticmethod
                def Request(name, profile, mtype, payload):
                    return (name, profile, mtype, payload)

                @staticmethod
                async def scan_for_guards(timeout=8.0):
                    return [{"address": "AA:BB:CC:DD:EE:FF", "node_id": GUARD_NODE, "node_id_hex": "18b4300000a1b2c3", "name": "Nest Guard", "rssi": -52, "status_flags": 1}]

                @staticmethod
                async def establish_pase(transport, peer_node, code):
                    if code == "BADKEY":
                        raise FakeAuthError("bad key")
                    return object()

                ident_calls = 0

                @classmethod
                async def execute_request(cls, transport, session, req):
                    name = req[0]
                    if name == "Identify":
                        cls.ident_calls += 1
                        assert req[3] == struct.pack("<QIHH", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFF, 0xFFFF), (
                            f"IdentifyRequest must carry 16-byte OpenWeave criteria payload, got {req[3]!r}"
                        )
                        return {"body": b"0" if cls.ident_calls == 1 else b"1"}
                    if name == "AddNetworkV2":
                        return {"body": struct.pack("<I", 7)}
                    return {"body": b""}

                @staticmethod
                def parse_identify_fabric_id(body):
                    return 0 if body == b"0" else FABRIC

                @staticmethod
                def build_wifi_network_info(ssid, pwd):
                    return b"tlv"

                @staticmethod
                def parse_add_network_complete(body):
                    return struct.unpack("<I", body)[0]

            with mock.patch.object(setup_mod, "is_ble_available", return_value=True), \
                    mock.patch.object(setup_mod, "_load_ble_provision_module", return_value=FakeMod):
                scan = mgr.ble_scan(timeout_sec=3)
                self.assertTrue(scan["ok"])
                self.assertEqual(scan["devices"][0]["node_id"], "18b4300000a1b2c3")

                wifi = mgr.ble_wifi(entry_key="abc123", ssid="HomeWiFi", password="SecretWifiPassword99")
                self.assertTrue(wifi["ok"])
                self.assertTrue(wifi["wifi_connected"])
                self.assertTrue(wifi["created_fabric"])
                self.assertEqual(wifi["fabric_id"], "00112233445566aa")

                # Verify neither entry_key nor Wi-Fi password entered the diagnostic log buffer
                logs_dump = json.dumps(mgr.log_buffer.entries())
                self.assertNotIn("ABC123", logs_dump)
                self.assertNotIn("SecretWifiPassword99", logs_dump)

                # Bad Entry Key maps to ENTRY_KEY_REJECTED
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.ble_wifi(entry_key="BADKEY", ssid="HomeWiFi", password="SecretWifiPassword99")
                self.assertEqual(raised.exception.code, "ENTRY_KEY_REJECTED")

            # Adapter failure maps to BLE_UNAVAILABLE
            class BrokenAdapterMod(FakeMod):
                @staticmethod
                async def scan_for_guards(timeout=8.0):
                    raise OSError("org.bluez.Error: No Bluetooth adapter found")

            with mock.patch.object(setup_mod, "is_ble_available", return_value=True), \
                    mock.patch.object(setup_mod, "_load_ble_provision_module", return_value=BrokenAdapterMod):
                with self.assertRaises(setup_mod.SetupError) as raised:
                    mgr.ble_scan()
                self.assertEqual(raised.exception.code, "BLE_UNAVAILABLE")
                self.assertEqual(raised.exception.status, 503)


class RoleRunnerTests(unittest.TestCase):
    def test_runtime_file_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "runtime.json"
            self.assertIsNone(runner_mod.load_runtime(path))
            for bad in ("not json", "[]", '{"argv": []}', '{"argv": ["x", 3]}', '{"argv": ["x"], "env": {"A": 1}}'):
                path.write_text(bad)
                self.assertIsNone(runner_mod.load_runtime(path), bad)
            path.write_text(json.dumps({"generation": 4, "argv": ["/bin/true", "--x"], "env": {"A": "1"}}))
            good = runner_mod.load_runtime(path)
            self.assertEqual(good, {"generation": 4, "argv": ["/bin/true", "--x"], "env": {"A": "1"}})
            same = dict(good, generation=9)
            self.assertEqual(runner_mod.runtime_signature(good), runner_mod.runtime_signature(same))
            changed = dict(good, env={"A": "2"})
            self.assertNotEqual(runner_mod.runtime_signature(good), runner_mod.runtime_signature(changed))
            self.assertEqual(runner_mod.runtime_signature(None), "")

    def test_runner_waits_then_starts_and_restarts_on_change(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = Path(td)
            role_dir = data / "owner-service-v2" / "directory"
            role_dir.mkdir(parents=True)
            child = "import os, sys, time; open(sys.argv[1], 'w').write(os.environ.get('MARK', '')); time.sleep(120)"

            def write_runtime(marker: Path, mark: str) -> None:
                tmp = role_dir / "runtime.json.tmp"
                tmp.write_text(json.dumps({"generation": 1, "argv": [sys.executable, "-c", child, str(marker)], "env": {"MARK": mark}}))
                os.replace(tmp, role_dir / "runtime.json")

            def wait_for(path: Path, timeout: float = 15.0) -> str:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if path.exists() and path.read_text():
                        return path.read_text()
                    time.sleep(0.1)
                self.fail(f"{path.name} was never written")

            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "owner-service" / "nsr_role_runner.py"), "--role", "directory", "--data-dir", str(data)],
                stderr=subprocess.PIPE, text=True,
            )
            try:
                time.sleep(1.5)
                self.assertIsNone(proc.poll(), "runner must keep waiting while unconfigured")
                first, second = data / "first.txt", data / "second.txt"
                write_runtime(first, "one")
                self.assertEqual(wait_for(first), "one")
                write_runtime(second, "two")
                self.assertEqual(wait_for(second), "two")
            finally:
                proc.send_signal(signal.SIGTERM)
                try:
                    _, err = proc.communicate(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    _, err = proc.communicate()
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("waiting for setup", err)
            self.assertIn("setup changed; restarting", err)


if __name__ == "__main__":
    unittest.main()
