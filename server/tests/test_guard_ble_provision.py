import struct
import sys
import unittest
from pathlib import Path

ENROLL_DIR = Path(__file__).resolve().parents[1] / "enrollment"
if str(ENROLL_DIR) not in sys.path:
    sys.path.insert(0, str(ENROLL_DIR))

import guard_ble_provision as ble
import pase_crypto


class GuardBleProvisionTests(unittest.TestCase):
    def test_aes128_ecb_fips197_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(pase_crypto.aes128_ecb_block(key, pt), expected)

    def test_parse_feaf_guard_info(self) -> None:
        # Synthetic Nest Guard (vendor 0x235A, product 0x000C, node 0x18b4300000000001)
        raw = bytes.fromhex("100100025a230c00010000000030b41800")
        info = ble.parse_feaf_guard_info(raw)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["node_id"], 0x18B4300000000001)
        self.assertEqual(info["node_id_hex"], "18b4300000000001")
        self.assertEqual(info["status_flags"], 0)
        # Non-Guard device (product != 0x000C) returns None
        self.assertIsNone(ble.parse_feaf_guard_info(bytes.fromhex("1303c36369f920265ed7e97378cc3590cba50189")))

    def test_woble_framer_fragment_and_reassemble(self) -> None:
        tx = ble.WoBleFramer(max_frag=24)
        rx = ble.WoBleFramer(max_frag=24)
        # Simulate handshake ready
        ev, _, _ = rx.handle_rx_packet(bytes([0x6E, 0x6C, 0x03, 0xF7, 0x00, 0x06]))
        self.assertEqual(ev, "ready")
        self.assertTrue(rx.ready)

        payload = bytes(range(60))
        frags = tx.encode_weave_frame(payload)
        self.assertGreater(len(frags), 2)
        got = None
        for idx, (_seq, pkt) in enumerate(frags):
            ev, out, needs_ack = rx.handle_rx_packet(pkt)
            if idx < len(frags) - 1:
                self.assertEqual(ev, "frag")
                self.assertTrue(needs_ack)
            else:
                self.assertEqual(ev, "frame")
                got = out
        self.assertEqual(got, payload)

    def test_weave_session_encrypt_decrypt_roundtrip(self) -> None:
        client = ble.WeaveSession(0x99, 0x18B4300000000001, 0x2001)
        guard = ble.WeaveSession(0x18B4300000000001, 0x99, 0x2001)
        client.data_key = guard.data_key = bytes.fromhex("11" * 16)
        client.integrity_key = guard.integrity_key = bytes.fromhex("22" * 20)

        frame = client.encode_encrypted(0x00000003, 14, b"test-payload", eid=0x1005)
        decoded = guard.decode_authenticated(frame, expected_eid=0x1005)
        self.assertTrue(decoded["mic_ok"])
        self.assertEqual(decoded["prof"], 0x00000003)
        self.assertEqual(decoded["mtype"], 14)
        self.assertEqual(decoded["body"], b"test-payload")

    def test_wifi_network_info_and_identify_parser(self) -> None:
        tlv = ble.build_wifi_network_info("HomeWiFi", "supersecretpass")
        self.assertGreater(len(tlv), 20)
        with self.assertRaises(ValueError):
            ble.build_wifi_network_info("HomeWiFi", "short")
        # IdentifyResponse envelope containing tag 11 (fabric_id = 0x0011223344556677)
        ident = bytes.fromhex("d500000e000100") + bytes([0x27, 11]) + struct.pack("<Q", 0x0011223344556677) + bytes([0x18])
        self.assertEqual(ble.parse_identify_fabric_id(ident), 0x0011223344556677)

    def test_build_register_service_pair_account(self) -> None:
        sc = b"\xd5\x00\x01\x02"
        payload = ble.build_register_service_pair_account(0x18B4300100000001, b"my-home", sc, b"tok-123456")
        acct_len, sc_len, tok_len, init_len, svc_id = struct.unpack_from("<HHHHQ", payload, 0)
        self.assertEqual((acct_len, sc_len, tok_len, init_len), (7, 4, 10, 0))
        self.assertEqual(svc_id, 0x18B4300100000001)
        self.assertEqual(payload[16:], b"my-home" + sc + b"tok-123456")
        with self.assertRaises(ValueError):
            ble.build_register_service_pair_account(0x18B4300100000001, b"DUMMY-ACCOUNT-ID", sc, b"tok-123456")
        with self.assertRaises(ValueError):
            ble.build_register_service_pair_account(0x18B4300100000001, b"my-home", b"not-tlv", b"tok-123456")

    def test_identify_request_payload_is_16_bytes(self) -> None:
        self.assertEqual(len(ble.IDENTIFY_REQUEST_PAYLOAD), 16)
        self.assertEqual(
            ble.IDENTIFY_REQUEST_PAYLOAD,
            struct.pack("<QIHH", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFF, 0xFFFF),
        )

    def test_woble_handshake_honors_frag_size_and_marks_seq0_unacked(self) -> None:
        framer = ble.WoBleFramer(max_frag=120)
        ev, payload, needs_ack = framer.handle_rx_packet(bytes.fromhex("6e6c03800003"))
        self.assertEqual(ev, "ready")
        self.assertEqual(payload, bytes.fromhex("6e6c03800003"))
        self.assertFalse(needs_ack)
        self.assertTrue(framer.ready)
        self.assertEqual(framer.max_frag, 128)
        self.assertEqual(framer.remote_win, 3)
        self.assertEqual(framer.rx_last_seq, 0)
        self.assertTrue(framer.has_unacked_rx)
        self.assertEqual(framer.rx_unacked, 1)

        seq, ack_pkt = framer.build_standalone_ack()
        self.assertEqual(seq, 0)
        self.assertEqual(ack_pkt, bytes([0x08, 0x00, 0x00]))
        self.assertFalse(framer.has_unacked_rx)
        self.assertEqual(framer.rx_unacked, 0)

    def test_woble_build_fragment_piggybacks_ack_on_every_fragment(self) -> None:
        framer = ble.WoBleFramer(max_frag=24)
        framer.handle_rx_packet(bytes([0x6E, 0x6C, 0x03, 0x18, 0x00, 0x03]))
        msg = struct.pack("<H", 40) + bytes(range(40))

        # Fragment 0 piggybacks ACK for handshake seq 0
        seq0, frag0, n0 = framer.build_fragment(msg, 0)
        self.assertEqual(seq0, 0)
        self.assertTrue(frag0[0] & 0x08)
        self.assertEqual(frag0[1], 0)
        self.assertFalse(framer.has_unacked_rx)

        # Simulate Guard sending ack-only packet (acks our tx seq 0, carries Guard rx seq 1)
        ev, _, _ = framer.handle_rx_packet(bytes([0x08, 0x00, 0x01]))
        self.assertEqual(ev, "ack")
        self.assertEqual(framer.last_acked_tx, 0)
        self.assertEqual(framer.rx_last_seq, 1)
        self.assertTrue(framer.has_unacked_rx)
        self.assertEqual(framer.rx_unacked, 1)

        # Fragment 1 (continuation fragment!) MUST piggyback ACK for Guard seq 1
        seq1, frag1, _n1 = framer.build_fragment(msg, n0)
        self.assertEqual(seq1, 1)
        self.assertTrue(frag1[0] & 0x02)
        self.assertTrue(frag1[0] & 0x08)
        self.assertEqual(frag1[1], 1)
        self.assertFalse(framer.has_unacked_rx)
        self.assertEqual(framer.rx_unacked, 0)

    def test_bleak_transport_writes_c1_before_c2_notify_acks_handshake_and_fails_on_ack_timeout(self) -> None:
        import asyncio
        import types
        from unittest import mock

        events: list[tuple[str, str, bytes | None]] = []

        class FakeBleakClient:
            def __init__(self, address, timeout=20.0, disconnected_callback=None):
                self.address = address
                self.disconnected_callback = disconnected_callback

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return None

            async def write_gatt_char(self, uuid, data, response=True):
                events.append(("write", uuid, bytes(data)))

            async def start_notify(self, uuid, callback):
                events.append(("start_notify", uuid, None))
                # Guard delivers handshake response (frag=128, win=3) on C2
                callback(uuid, bytearray.fromhex("6e6c03800003"))

        fake_bleak = types.SimpleNamespace(BleakClient=FakeBleakClient)

        async def _run() -> None:
            with mock.patch.dict(sys.modules, {"bleak": fake_bleak}):
                async with ble.BleakWoBleTransport("AA:BB:CC:DD:EE:FF") as tr:
                    self.assertEqual(tr.framer.max_frag, 128)
                    self.assertEqual(tr.framer.remote_win, 3)
                    # Verify write C1 happened BEFORE start_notify C2, then standalone ACK 080000 written to C1
                    self.assertEqual(events[0], ("write", ble.WOBLE_C1_UUID, ble.WOBLE_HANDSHAKE_REQ))
                    self.assertEqual(events[1], ("start_notify", ble.WOBLE_C2_UUID, None))
                    self.assertEqual(events[2], ("write", ble.WOBLE_C1_UUID, bytes([0x08, 0x00, 0x00])))

                    # Verify send_frame raises ProvisionError on ACK timeout instead of overrunning window
                    tr.framer.remote_win = 2
                    tr.framer.max_frag = 20

                    async def _timeout_wait_for(coro, timeout=None):
                        coro.close()
                        raise asyncio.TimeoutError

                    with mock.patch.object(asyncio, "wait_for", side_effect=_timeout_wait_for):
                        with self.assertRaises(ble.ProvisionError) as raised:
                            await tr.send_frame(bytes(60))
                    self.assertIn("No BTP ack", str(raised.exception))

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
