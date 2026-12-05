package com.osahum.nestguard

import com.osahum.nestguard.data.WeavePaseCrypto
import com.osahum.nestguard.data.WeaveProtocolHelpers
import com.osahum.nestguard.data.WeaveSession
import com.osahum.nestguard.data.WoBleConstants
import com.osahum.nestguard.data.WoBleFramer
import com.osahum.nestguard.data.WoBleRxEvent
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder

class GuardBleProvisionerTest {

    private fun hexToBytes(hex: String): ByteArray {
        check(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    @Test
    fun aes128EcbMatchesFips197Vector() {
        val key = hexToBytes("000102030405060708090a0b0c0d0e0f")
        val pt = hexToBytes("00112233445566778899aabbccddeeff")
        val expected = hexToBytes("69c4e0d86a7b0430d8cdb78070b4c55a")
        assertArrayEquals(expected, WeavePaseCrypto.aes128EcbBlock(key, pt))
    }

    @Test
    fun weaveAes128CtrAndHkdfMatchPythonReferenceVectors() {
        val key = hexToBytes("000102030405060708090a0b0c0d0e0f")
        val pt = "hello nest guard!".toByteArray(Charsets.US_ASCII)
        val ct = WeavePaseCrypto.weaveAes128Ctr(key, 0x99L, 101, pt)
        assertEquals("b6c2ec24303521cb3fe2c17e94f20c8ba4", bytesToHex(ct))
        // Decrypt roundtrip
        assertArrayEquals(pt, WeavePaseCrypto.weaveAes128Ctr(key, 0x99L, 101, ct))

        val hkdf = WeavePaseCrypto.hkdfSha1(
            salt = "salt1234".toByteArray(Charsets.US_ASCII),
            ikm = "ikm-secret".toByteArray(Charsets.US_ASCII),
            length = 56,
        )
        assertEquals(
            "00f5c3558236de5c355305eb41828c79263f084559eb30a26bead5e076ef01f757a9e13c17c6276038ee0ab0ddde81e0ff1845d11c32a2e0",
            bytesToHex(hkdf),
        )

        assertEquals("1489f923c4dca729178b3e3233458550d8dddf29", bytesToHex(WeavePaseCrypto.bignumSha1(BigInteger.ZERO)))
        assertEquals("c6ad43795b9f84f09d574419cd12741003362972", bytesToHex(WeavePaseCrypto.bignumSha1(WeavePaseCrypto.G)))
        assertEquals(
            BigInteger("e25e5c3c01687e9f4f806936e344593d5dfbc4f8", 16),
            WeavePaseCrypto.jpakeZkpHash(
                WeavePaseCrypto.G,
                BigInteger.valueOf(0x123456),
                BigInteger.valueOf(0xabcdef),
                "I,0000000000000099",
            ),
        )
    }

    @Test
    fun jpakeZkpGenerateVerifyAndKeyAgreementRoundtrip() {
        assertEquals(BigInteger.ONE, WeavePaseCrypto.G.modPow(WeavePaseCrypto.Q, WeavePaseCrypto.P))
        val p = WeavePaseCrypto.P
        val q = WeavePaseCrypto.Q
        val g = WeavePaseCrypto.G

        val xa = WeavePaseCrypto.randomBelow(q)
        val xb = BigInteger.ONE.add(WeavePaseCrypto.randomBelow(q.subtract(BigInteger.ONE)))
        val xc = WeavePaseCrypto.randomBelow(q)
        val xd = BigInteger.ONE.add(WeavePaseCrypto.randomBelow(q.subtract(BigInteger.ONE)))

        val initCtx = "I,0000000000000099,18B4300000000001,2001,1,1,T,235A0001,00"
        val respCtx = "R,18B4300000000001,0000000000000099,2001,1,1,T,235A0001,00"

        val zA = WeavePaseCrypto.jpakeGenZkp(xa, g, initCtx)
        val zB = WeavePaseCrypto.jpakeGenZkp(xb, g, initCtx)
        val zC = WeavePaseCrypto.jpakeGenZkp(xc, g, respCtx)
        val zD = WeavePaseCrypto.jpakeGenZkp(xd, g, respCtx)

        assertTrue(WeavePaseCrypto.jpakeVerifyZkp(zA.gx, zA.gr, zA.b, g, initCtx))
        assertTrue(WeavePaseCrypto.jpakeVerifyZkp(zC.gx, zC.gr, zC.b, g, respCtx))
        assertFalse(WeavePaseCrypto.jpakeVerifyZkp(zA.gx, zA.gr, zA.b, g, respCtx))

        val secret = BigInteger(1, "ABC123".toByteArray(Charsets.US_ASCII))
        val baseInit = zA.gx.multiply(zC.gx).mod(p).multiply(zD.gx).mod(p)
        val baseResp = zC.gx.multiply(zA.gx).mod(p).multiply(zB.gx).mod(p)

        val zInit = WeavePaseCrypto.jpakeGenZkp(xb.multiply(secret).mod(q), baseInit, initCtx)
        val zResp = WeavePaseCrypto.jpakeGenZkp(xd.multiply(secret).mod(q), baseResp, respCtx)

        assertTrue(WeavePaseCrypto.jpakeVerifyZkp(zInit.gx, zInit.gr, zInit.b, baseInit, initCtx))
        assertTrue(WeavePaseCrypto.jpakeVerifyZkp(zResp.gx, zResp.gr, zResp.b, baseResp, respCtx))

        val sharedInit = zResp.gx.multiply(zD.gx.modPow(xb, p).modPow(q.subtract(secret), p)).mod(p).modPow(xb, p)
        val sharedResp = zInit.gx.multiply(zB.gx.modPow(xd, p).modPow(q.subtract(secret), p)).mod(p).modPow(xd, p)
        assertEquals(sharedInit, sharedResp)
    }

    @Test
    fun parsesFeafGuardServiceData() {
        val raw = hexToBytes("100100025a230c00010000000030b41800")
        val info = WeaveProtocolHelpers.parseFeafGuardInfo(raw)
        assertNotNull(info)
        assertEquals(0x18B4300000000001L, info!!.nodeId)
        assertEquals("18b4300000000001", info.nodeIdHex)
        assertEquals(0, info.statusFlags)

        // Non-Guard device returns null
        assertNull(WeaveProtocolHelpers.parseFeafGuardInfo(hexToBytes("1303c36369f920265ed7e97378cc3590cba50189")))
    }

    @Test
    fun wobleFramerFragmentsAndReassembles() {
        val tx = WoBleFramer(maxFrag = 24)
        val rx = WoBleFramer(maxFrag = 24)

        val hs = rx.handleRxPacket(byteArrayOf(0x6E, 0x6C, 0x03, 0xF7.toByte(), 0x00, 0x06))
        assertEquals(WoBleRxEvent.READY, hs.event)
        assertTrue(rx.ready)
        assertEquals(6, rx.remoteWin)
        assertEquals(247, rx.maxFrag)
        assertTrue(rx.hasUnackedRx)
        assertEquals(0, rx.rxLastSeq)
        assertEquals(1, rx.rxUnacked)

        val payload = ByteArray(60) { it.toByte() }
        val frags = tx.encodeWeaveFrame(payload)
        assertTrue(frags.size > 2)
        var got: ByteArray? = null
        frags.forEachIndexed { idx, (_, pkt) ->
            val res = rx.handleRxPacket(pkt)
            if (idx < frags.size - 1) {
                assertEquals(WoBleRxEvent.FRAG, res.event)
                assertTrue(res.needsImmediateAck)
            } else {
                assertEquals(WoBleRxEvent.FRAME, res.event)
                got = res.payload
            }
        }
        assertArrayEquals(payload, got)
    }

    @Test
    fun weaveSessionEncryptDecryptRoundtrip() {
        val client = WeaveSession(0x99L, 0x18B4300000000001L, 0x2001)
        val guard = WeaveSession(0x18B4300000000001L, 0x99L, 0x2001)
        val dk = ByteArray(16) { 0x11 }
        val ik = ByteArray(20) { 0x22 }
        client.dataKey = dk
        guard.dataKey = dk
        client.integrityKey = ik
        guard.integrityKey = ik

        val frame = client.encodeEncrypted(0x00000003, 14, "test-payload".toByteArray(Charsets.US_ASCII), eid = 0x1005)
        val decoded = guard.decodeAuthenticated(frame, expectedEid = 0x1005)
        assertTrue(decoded.micOk)
        assertEquals(0x00000003, decoded.prof)
        assertEquals(14, decoded.mtype)
        assertArrayEquals("test-payload".toByteArray(Charsets.US_ASCII), decoded.body)
    }

    @Test
    fun wifiTlvAndIdentifyParserMatchPythonVectors() {
        val tlv = WeaveProtocolHelpers.buildWifiNetworkInfo("HomeWiFi", "supersecretpass")
        assertEquals(
            "d5000003002000c400000300220001cc00000300400008486f6d6557694669c400000300410002c400000300420001c400000300430004d00000030044000f73757065727365637265747061737318",
            bytesToHex(tlv),
        )
        var threw = false
        try {
            WeaveProtocolHelpers.buildWifiNetworkInfo("HomeWiFi", "short")
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)

        val fabricBytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(0x0011223344556677L).array()
        val ident = hexToBytes("d500000e000100") + byteArrayOf(0x27, 11) + fabricBytes + byteArrayOf(0x18)
        assertEquals(0x0011223344556677L, WeaveProtocolHelpers.parseIdentifyFabricId(ident))
    }

    @Test
    fun identifyRequestPayloadMatches16ByteOpenWeaveSpec() {
        assertEquals(16, WoBleConstants.IDENTIFY_REQ_PAYLOAD.size)
        assertEquals("ffffffffffffffff00000000ffffffff", bytesToHex(WoBleConstants.IDENTIFY_REQ_PAYLOAD))
    }

    @Test
    fun wobleHandshakeHonorsNegotiatedFragSizeAndAcksSeqZero() {
        val framer = WoBleFramer(maxFrag = 120)
        // Guard 1.4-7 capabilities response: ver=3, sel_frag=0x0080 (128), window=3
        val hs = framer.handleRxPacket(byteArrayOf(0x6E, 0x6C, 0x03, 0x80.toByte(), 0x00, 0x03))
        assertEquals(WoBleRxEvent.READY, hs.event)
        assertEquals(128, framer.maxFrag)
        assertEquals(3, framer.remoteWin)
        assertTrue(framer.hasUnackedRx)
        assertEquals(0, framer.rxLastSeq)
        assertEquals(1, framer.rxUnacked)

        val (ackSeq, ackPkt) = framer.buildStandaloneAck()
        assertEquals(0, ackSeq)
        assertEquals("080000", bytesToHex(ackPkt))
        assertFalse(framer.hasUnackedRx)
        assertEquals(0, framer.rxUnacked)
        assertEquals(1, framer.txSeq)
    }

    @Test
    fun wobleLazyBuildFragmentPiggybacksAckOnContinuationFragments() {
        val tx = WoBleFramer(maxFrag = 24)
        val rx = WoBleFramer(maxFrag = 24)

        // Complete handshake on tx with frag=24, win=3 and send standalone ACK for seq 0.
        tx.handleRxPacket(byteArrayOf(0x6E, 0x6C, 0x03, 0x18, 0x00, 0x03))
        tx.buildStandaloneAck() // txSeq -> 1

        val payload = ByteArray(60) { (it * 3).toByte() }
        val msg = tx.prepareWeaveMessage(payload)

        // First fragment has no unacked RX -> no ACK flag (0x08).
        val f0 = tx.buildFragment(msg, 0)
        assertEquals(0x01, f0.packet[0].toInt() and 0xFF)
        assertEquals(1, f0.seq)
        rx.handleRxPacket(f0.packet)

        // Simulate Guard sending an ack-only packet (flags=0x08, ack=1, seq=1).
        val ackRes = tx.handleRxPacket(byteArrayOf(0x08, 0x01, 0x01))
        assertEquals(WoBleRxEvent.ACK, ackRes.event)
        assertEquals(1, tx.lastAckedTx)
        assertTrue(tx.hasUnackedRx)
        assertEquals(1, tx.rxLastSeq)
        assertEquals(1, tx.rxUnacked)
        // Single ack-only packet must NOT trigger standalone ACK when remoteWin=3 (prevents ping-pong).
        assertFalse(tx.shouldScheduleAckForAckOnly)

        // Second (continuation!) fragment MUST piggyback ACK for Guard's seq 1!
        val f1 = tx.buildFragment(msg, f0.consumed)
        assertEquals(0x0A, f1.packet[0].toInt() and 0xFF) // 0x02 (continue) | 0x08 (ack)
        assertEquals(1, f1.packet[1].toInt() and 0xFF) // ackNum = 1
        assertEquals(2, f1.packet[2].toInt() and 0xFF) // txSeq = 2
        assertFalse(tx.hasUnackedRx)
        assertEquals(0, tx.rxUnacked)
        rx.handleRxPacket(f1.packet)

        // Finish remaining fragments and verify full reassembly.
        var off = f0.consumed + f1.consumed
        var assembled: ByteArray? = null
        while (off < msg.size) {
            val f = tx.buildFragment(msg, off)
            off += f.consumed
            val res = rx.handleRxPacket(f.packet)
            if (res.event == WoBleRxEvent.FRAME) {
                assembled = res.payload
            }
        }
        assertArrayEquals(payload, assembled)
    }

    @Test
    fun wobleAckOnlyThresholdAndSendWindowWrapAround() {
        val framer = WoBleFramer(maxFrag = 128)
        framer.handleRxPacket(byteArrayOf(0x6E, 0x6C, 0x03, 0x80.toByte(), 0x00, 0x03))
        framer.buildStandaloneAck() // txSeq=1, rxUnacked=0, lastAckedTx=-1

        // Initial window check (remoteWin=3, lastAckedTx=-1): seq 0,1 allowed; seq 2 blocks
        assertTrue(framer.canSendNext(0))
        assertTrue(framer.canSendNext(1))
        assertFalse(framer.canSendNext(2))

        // 1st ack-only packet (ack=0, seq=1): opens seq 2, does not yet fill remoteWin-1=2
        framer.handleRxPacket(byteArrayOf(0x08, 0x00, 0x01))
        assertTrue(framer.canSendNext(2))
        assertFalse(framer.canSendNext(3))
        assertFalse(framer.shouldScheduleAckForAckOnly)

        // 2nd ack-only packet (ack=1, seq=2): rxUnacked == 2 >= remoteWin-1 -> schedule delayed ACK
        framer.handleRxPacket(byteArrayOf(0x08, 0x01, 0x02))
        assertTrue(framer.shouldScheduleAckForAckOnly)

        // Sending standalone ACK resets rxUnacked and stops ping-pong
        framer.buildStandaloneAck()
        assertFalse(framer.shouldScheduleAckForAckOnly)
        assertEquals(0, framer.rxUnacked)

        // Wrap-around check: peer ACKs 254 -> seq 255 (diff 1) and seq 0 (diff 2) allowed, seq 1 (diff 3) blocked
        framer.handleRxPacket(byteArrayOf(0x08, 254.toByte(), 0x03))
        assertEquals(254, framer.lastAckedTx)
        assertTrue(framer.canSendNext(255))
        assertTrue(framer.canSendNext(0))
        assertFalse(framer.canSendNext(1))
    }
}
