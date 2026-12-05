package com.osahum.nestguard.data

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin OpenWeave WoBLE (0xFEAF) + PASE Config-1 (MODP-1024 J-PAKE) +
 * Weave Fabric & Wi-Fi provisioning client for a factory-reset Nest Guard.
 *
 * Mirrors `server/enrollment/guard_ble_provision.py` and `pase_crypto.py` byte-for-byte.
 */
object WoBleConstants {
    val SERVICE_UUID: UUID = UUID.fromString("0000feaf-0000-1000-8000-00805f9b34fb")
    val C1_UUID: UUID = UUID.fromString("18ee2ef5-263d-4559-959f-4f9c429f9d11") // Client -> Guard (write)
    val C2_UUID: UUID = UUID.fromString("18ee2ef5-263d-4559-959f-4f9c429f9d12") // Guard -> Client (indicate/notify)
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

    val HANDSHAKE_REQ: ByteArray = byteArrayOf(
        0x6E, 0x6C, 0x23, 0x00, 0x00, 0x00, 0xF7.toByte(), 0x00, 0x06,
    )

    /** OpenWeave IdentifyRequestMessage (16 bytes): fabric=Any, modes=Any, vendor=0xFFFF, product=0xFFFF. */
    val IDENTIFY_REQ_PAYLOAD: ByteArray = byteArrayOf(
        0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
        0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
        0x00, 0x00, 0x00, 0x00,
        0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
    )

    const val NEST_VENDOR_ID = 0x235A
    const val NEST_GUARD_PRODUCT_ID = 0x000C

    const val LOCAL_NODE_ID = 0x0000000000000099L
    const val SESSION_KEY_ID = 0x2001
    const val PASE_PROTOCOL_CONFIG = 0x235A0001
}

fun formatWeaveStatusReport(profile: Int, code: Int): String = when (profile) {
    0x00000004 -> "Wrong 6-character Entry Key or authentication rejected. Check the label on the bottom of your Nest Guard."
    0x00000003 -> when (code) {
        0x0002 -> "Wi-Fi network not found. Check your 2.4 GHz network name (SSID) and try again."
        0x0003 -> "Wrong Wi-Fi password or Nest Guard could not authenticate with your router."
        0x0004 -> "Nest Guard connected to Wi-Fi but did not receive an IP address from your router."
        0x0008 -> "Nest Guard's saved Wi-Fi list is full. Factory-reset the Guard and try again."
        else -> String.format(
            Locale.US,
            "Nest Guard could not join that Wi-Fi network (code 0x%04x). Check the 2.4 GHz Wi-Fi name and password.",
            code,
        )
    }
    else -> String.format(Locale.US, "Nest Guard returned an error (profile 0x%08x, code 0x%04x).", profile, code)
}

open class GuardBleProvisionException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
class GuardBleAuthException(message: String, cause: Throwable? = null) : GuardBleProvisionException(message, cause)
class GuardBleExchangeException(message: String, cause: Throwable? = null) : GuardBleProvisionException(message, cause)
class GuardBleStatusReportException(val profile: Int, val code: Int) :
    GuardBleProvisionException(formatWeaveStatusReport(profile, code))

data class FeafGuardInfo(
    val vendorId: Int,
    val productId: Int,
    val nodeId: Long,
    val nodeIdHex: String,
    val statusFlags: Int?,
)

data class GuardBleDiscovery(
    val address: String,
    val name: String,
    val nodeId: Long,
    val nodeIdHex: String,
    val rssi: Int,
    val statusFlags: Int?,
)

enum class GuardBleProvisionStage(val label: String) {
    CONNECTING("Connecting over Bluetooth"),
    HANDSHAKE("Opening WoBLE session"),
    AUTHENTICATING("Verifying 6-character Entry Key"),
    CREATING_FABRIC("Preparing local Weave Fabric"),
    PROVISIONING_WIFI("Sending home Wi-Fi credentials"),
    TESTING_WIFI("Testing Wi-Fi connection (up to 45s)"),
    DONE("Nest Guard is on Wi-Fi"),
}

data class GuardBleProvisionResult(
    val nodeIdHex: String,
    val fabricIdHex: String,
    val networkId: Long,
    val ssid: String,
    val createdNewFabric: Boolean,
)

data class WeaveDecodedMessage(
    val ver: Int,
    val enc: Int,
    val keyId: Int,
    val mid: Int,
    val src: Long,
    val dst: Long,
    val prof: Int,
    val mtype: Int,
    val eid: Int,
    val body: ByteArray,
    val micOk: Boolean,
)

data class ZkpProof(
    val gx: BigInteger,
    val gr: BigInteger,
    val b: BigInteger,
)

/** OpenWeave PASE Config-1 (MODP-1024 J-PAKE) + Weave v1 AES-128-CTR primitives. */
object WeavePaseCrypto {
    val P: BigInteger = BigInteger(
        "E0A67598CD1B763BC98C8ABB333E5DDA0CD3AA0E5E1FB5BA8A7B4EABC10BA338" +
            "FAE06DD4B90FDA70D7CF0CB0C638BE3341BEC0AF8A7330A3307DED2299A0EE60" +
            "6DF035177A239C34A912C202AA5F83B9C4A7CF0235B5316BFC6EFB9A24841125" +
            "8B30B839AF172440F32563056CB67A861158DDD90E6A894C72A5BBEF9E286C6B",
        16,
    )
    val Q: BigInteger = BigInteger("E950511EAB424B9A19A2AEB4E159B7844C589C4F", 16)
    val G: BigInteger = BigInteger(
        "D29D5121B0423C2769AB21843E5A3240FF19CACC792264E3BB6BE4F78EDD1B15" +
            "C4DFF7F1D905431F0AB16790E1F773B5CE01C804E509066A9919F5195F4ABC58" +
            "189FD9FF987389CB5BEDF21B4DAB4F8B76A055FFE2770988FE2EC2DE11AD9221" +
            "9F0B351869AC24DA3D7BA87011A701CE8EE7BFE49486ED4527B7186CA4610A75",
        16,
    )

    private val secureRandom = SecureRandom()

    fun aes128EcbBlock(key16: ByteArray, block16: ByteArray): ByteArray {
        require(key16.size == 16) { "AES-128 key must be 16 bytes" }
        require(block16.size == 16) { "AES block must be 16 bytes" }
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key16, "AES"))
        return cipher.doFinal(block16)
    }

    /** Weave v1 AES-128-CTR: counter = BE(srcNode:64) | BE(msgId:32) | BE(blockIdx:32). */
    fun weaveAes128Ctr(key16: ByteArray, srcNode: Long, msgId: Int, data: ByteArray): ByteArray {
        require(key16.size == 16) { "AES-128 key must be 16 bytes" }
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key16, "AES"))
        val out = ByteArray(data.size)
        val ctrBuf = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN)
        var blkIdx = 0
        var off = 0
        while (off < data.size) {
            ctrBuf.clear()
            ctrBuf.putLong(srcNode)
            ctrBuf.putInt(msgId)
            ctrBuf.putInt(blkIdx)
            val ks = cipher.doFinal(ctrBuf.array())
            val len = minOf(16, data.size - off)
            for (i in 0 until len) {
                out[off + i] = (data[off + i].toInt() xor ks[i].toInt()).toByte()
            }
            off += 16
            blkIdx++
        }
        return out
    }

    fun bnToBe(n: BigInteger): ByteArray {
        if (n.signum() == 0) return ByteArray(0)
        val raw = n.toByteArray()
        return if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
    }

    fun bnToLeFixed(n: BigInteger, size: Int): ByteArray {
        val be = bnToBe(n)
        require(be.size <= size) { "BigInteger (${be.size} bytes) exceeds fixed size $size" }
        val out = ByteArray(size)
        for (i in be.indices) {
            out[i] = be[be.size - 1 - i]
        }
        return out
    }

    fun bnFromLe(bytes: ByteArray): BigInteger {
        if (bytes.isEmpty()) return BigInteger.ZERO
        val be = ByteArray(bytes.size)
        for (i in bytes.indices) {
            be[i] = bytes[bytes.size - 1 - i]
        }
        return BigInteger(1, be)
    }

    fun weaveBnHashBytes(n: BigInteger): ByteArray {
        if (n.signum() == 0) return byteArrayOf(0x00, 0x00)
        val be = bnToBe(n)
        val out = ByteArray(1 + be.size)
        out[0] = 0x00
        System.arraycopy(be, 0, out, 1, be.size)
        return out
    }

    fun sha1(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(data)

    fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    fun bignumSha1(n: BigInteger): ByteArray = sha1(weaveBnHashBytes(n))

    fun jpakeZkpHash(zkpg: BigInteger, gr: BigInteger, gx: BigInteger, name: String): BigInteger {
        val md = MessageDigest.getInstance("SHA-1")
        val items = listOf(
            bnToBe(zkpg),
            bnToBe(gr),
            bnToBe(gx),
            name.toByteArray(Charsets.US_ASCII),
        )
        val lenBuf = ByteArray(2)
        for (item in items) {
            lenBuf[0] = ((item.size ushr 8) and 0xFF).toByte()
            lenBuf[1] = (item.size and 0xFF).toByte()
            md.update(lenBuf)
            md.update(item)
        }
        return BigInteger(1, md.digest())
    }

    fun randomBelow(bound: BigInteger): BigInteger {
        require(bound.signum() > 0) { "bound must be positive" }
        val bitLen = bound.bitLength()
        while (true) {
            val candidate = BigInteger(bitLen, secureRandom)
            if (candidate < bound) return candidate
        }
    }

    fun jpakeGenZkp(x: BigInteger, zkpg: BigInteger, name: String): ZkpProof {
        val gx = zkpg.modPow(x, P)
        val r = randomBelow(Q)
        val gr = zkpg.modPow(r, P)
        val h = jpakeZkpHash(zkpg, gr, gx, name)
        val b = r.subtract(x.multiply(h)).mod(Q)
        return ZkpProof(gx = gx, gr = gr, b = b)
    }

    fun jpakeVerifyZkp(gx: BigInteger, gr: BigInteger, b: BigInteger, zkpg: BigInteger, peerName: String): Boolean {
        if (gx <= BigInteger.ONE || gx >= P) return false
        if (gr <= BigInteger.ZERO || gr >= P) return false
        if (b < BigInteger.ZERO || b >= Q) return false
        if (gx.modPow(Q, P) != BigInteger.ONE || gr.modPow(Q, P) != BigInteger.ONE) return false
        val h = jpakeZkpHash(zkpg, gr, gx, peerName)
        val lhs = zkpg.modPow(b, P).multiply(gx.modPow(h.mod(Q), P)).mod(P)
        return lhs == gr
    }

    fun hkdfSha1(salt: ByteArray, ikm: ByteArray, length: Int, info: ByteArray = ByteArray(0)): ByteArray {
        val prk = hmacSha1(salt, ikm)
        val out = ByteArrayOutputStream(length + 20)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            val input = ByteArray(t.size + info.size + 1)
            System.arraycopy(t, 0, input, 0, t.size)
            System.arraycopy(info, 0, input, t.size, info.size)
            input[input.size - 1] = (counter and 0xFF).toByte()
            t = hmacSha1(prk, input)
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOfRange(0, length)
    }
}

/** Weave TLV & advertisement parsers matching `guard_ble_provision.py`. */
object WeaveProtocolHelpers {
    fun parseFeafGuardInfo(raw: ByteArray): FeafGuardInfo? {
        if (raw.size < 16 || (raw[0].toInt() and 0xFF) != 0x10) return null
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val vendorId = buf.getShort(4).toInt() and 0xFFFF
        val productId = buf.getShort(6).toInt() and 0xFFFF
        val nodeId = buf.getLong(8)
        if (vendorId != WoBleConstants.NEST_VENDOR_ID ||
            productId != WoBleConstants.NEST_GUARD_PRODUCT_ID ||
            nodeId == 0L
        ) {
            return null
        }
        val statusFlags = if (raw.size >= 17) raw[16].toInt() and 0xFF else null
        return FeafGuardInfo(
            vendorId = vendorId,
            productId = productId,
            nodeId = nodeId,
            nodeIdHex = String.format(Locale.US, "%016x", nodeId),
            statusFlags = statusFlags,
        )
    }

    /** Encode OpenWeave NetworkProvisioning NetworkInfo TLV for WPA2-Personal Wi-Fi. */
    fun buildWifiNetworkInfo(ssid: String, password: String): ByteArray {
        val ssidBytes = ssid.toByteArray(Charsets.UTF_8)
        val passBytes = password.toByteArray(Charsets.UTF_8)
        if (ssidBytes.size !in 1..32) {
            throw IllegalArgumentException("Wi-Fi SSID must be 1–32 UTF-8 bytes")
        }
        if (passBytes.size !in 8..63) {
            throw IllegalArgumentException("WPA2 Wi-Fi password must be 8–63 UTF-8 bytes")
        }
        val profile = 0x00030000 // NetworkProvisioning
        val out = ByteArrayOutputStream()

        fun writeProfileTag(controlByte: Int, tagNum: Int) {
            out.write(controlByte)
            out.write(profile and 0xFF)
            out.write((profile ushr 8) and 0xFF)
            out.write((profile ushr 16) and 0xFF)
            out.write((profile ushr 24) and 0xFF)
            out.write(tagNum and 0xFF)
            out.write((tagNum ushr 8) and 0xFF)
        }

        // Start Structure (profile, 32): 0xC0 | 0x15 = 0xD5
        writeProfileTag(0xD5, 32)
        // NetworkType = WiFi (1): UInt8 (0xC0 | 0x04 = 0xC4)
        writeProfileTag(0xC4, 34)
        out.write(1)
        // WiFiSSID: UTF-8 string 1-byte length (0xC0 | 0x0C = 0xCC)
        writeProfileTag(0xCC, 64)
        out.write(ssidBytes.size)
        out.write(ssidBytes)
        // WiFiMode = Managed (2)
        writeProfileTag(0xC4, 65)
        out.write(2)
        // WiFiRole = Station (1)
        writeProfileTag(0xC4, 66)
        out.write(1)
        // WiFiSecurityType = WPA2Personal (4)
        writeProfileTag(0xC4, 67)
        out.write(4)
        // WiFiKey: ByteString 1-byte length (0xC0 | 0x10 = 0xD0)
        writeProfileTag(0xD0, 68)
        out.write(passBytes.size)
        out.write(passBytes)
        // End of Container
        out.write(0x18)
        return out.toByteArray()
    }

    fun parseAddNetworkComplete(raw: ByteArray): Long {
        if (raw.size != 4) {
            throw GuardBleExchangeException("AddNetworkComplete must be 4 bytes (got ${raw.size})")
        }
        return ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
    }

    /** Extract the 64-bit Fabric ID (tag 11) from an IdentifyResponse envelope. */
    fun parseIdentifyFabricId(raw: ByteArray): Long {
        var offset = 0
        fun take(length: Int): ByteArray {
            if (length < 0 || offset + length > raw.size) {
                throw GuardBleExchangeException("Truncated Identify response")
            }
            val slice = raw.copyOfRange(offset, offset + length)
            offset += length
            return slice
        }

        val expectedEnvelope = byteArrayOf(0xD5.toByte(), 0x00, 0x00, 0x0E, 0x00, 0x01, 0x00)
        if (!take(7).contentEquals(expectedEnvelope)) {
            throw GuardBleExchangeException("Unexpected Identify response envelope")
        }
        var fabricId = 0L
        while (true) {
            val control = take(1)[0].toInt() and 0xFF
            if (control == 0x18) {
                if (offset != raw.size) {
                    throw GuardBleExchangeException("Trailing data in Identify response")
                }
                return fabricId
            }
            if (control in 0x24..0x27) {
                val tag = take(1)[0].toInt() and 0xFF
                val byteLen = 1 shl (control - 0x24)
                val valBytes = take(byteLen)
                var value = 0L
                for (i in valBytes.indices) {
                    value = value or ((valBytes[i].toLong() and 0xFFL) shl (8 * i))
                }
                if (tag == 11) fabricId = value
            } else if (control == 0x28 || control == 0x29) {
                take(1)
            } else if (control == 0x2C || control == 0x30 || control == 0x31) {
                take(1)
                val length = take(1)[0].toInt() and 0xFF
                take(length)
            } else {
                throw GuardBleExchangeException(String.format(Locale.US, "Unsupported Identify TLV control 0x%02x", control))
            }
        }
    }
}

/** Weave v1 message framer + PASE Config-1 authenticated encryption state. */
class WeaveSession(
    val localNode: Long,
    val peerNode: Long,
    val sessionKeyId: Int = WoBleConstants.SESSION_KEY_ID,
) {
    var dataKey: ByteArray? = null
    var integrityKey: ByteArray? = null
    private var msgId: Int = 100
    private var exchId: Int = 0x1000

    fun nextMid(): Int {
        msgId += 1
        return msgId
    }

    fun nextEid(): Int {
        exchId += 1
        return exchId
    }

    fun encodePlain(profile: Int, messageType: Int, payload: ByteArray, eid: Int? = null): ByteArray {
        val useEid = eid ?: nextEid()
        val buf = ByteBuffer.allocate(22 + 8 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x1300.toShort())
        buf.putInt(nextMid())
        buf.putLong(localNode)
        buf.putLong(peerNode)
        buf.put(0x11.toByte())
        buf.put(messageType.toByte())
        buf.putShort(useEid.toShort())
        buf.putInt(profile)
        buf.put(payload)
        return buf.array()
    }

    fun encodeEncrypted(profile: Int, messageType: Int, payload: ByteArray, eid: Int? = null): ByteArray {
        val dk = dataKey ?: throw GuardBleAuthException("Session keys are not established")
        val ik = integrityKey ?: throw GuardBleAuthException("Session keys are not established")
        val useEid = eid ?: nextEid()
        val mid = nextMid()

        val header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x1310.toShort())
            putInt(mid)
            putLong(localNode)
            putLong(peerNode)
            putShort(sessionKeyId.toShort())
        }.array()

        val inner = ByteBuffer.allocate(8 + payload.size).order(ByteOrder.LITTLE_ENDIAN).apply {
            put(0x11.toByte())
            put(messageType.toByte())
            putShort(useEid.toShort())
            putInt(profile)
            put(payload)
        }.array()

        val macInput = ByteBuffer.allocate(16 + inner.size).order(ByteOrder.LITTLE_ENDIAN).apply {
            putLong(localNode)
            putLong(peerNode)
            put(inner)
        }.array()

        val mic = WeavePaseCrypto.hmacSha1(ik, macInput)
        val innerPlusMic = ByteArray(inner.size + mic.size)
        System.arraycopy(inner, 0, innerPlusMic, 0, inner.size)
        System.arraycopy(mic, 0, innerPlusMic, inner.size, mic.size)

        val encrypted = WeavePaseCrypto.weaveAes128Ctr(dk, localNode, mid, innerPlusMic)
        val out = ByteArray(header.size + encrypted.size)
        System.arraycopy(header, 0, out, 0, header.size)
        System.arraycopy(encrypted, 0, out, header.size, encrypted.size)
        return out
    }

    fun decode(raw: ByteArray): WeaveDecodedMessage {
        if (raw.size < 6) throw GuardBleExchangeException("Malformed Weave message (too short)")
        try {
            val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
            val headerField = buf.getShort(0).toInt() and 0xFFFF
            val mid = buf.getInt(2)
            val version = (headerField ushr 12) and 0xF
            val encryption = (headerField ushr 4) and 0xF
            var offset = 6
            var src = peerNode
            var dst = localNode
            if ((headerField and 0x0200) != 0) {
                if (offset + 8 > raw.size) throw GuardBleExchangeException("Truncated src node")
                src = buf.getLong(offset)
                offset += 8
            }
            if ((headerField and 0x0100) != 0) {
                if (offset + 8 > raw.size) throw GuardBleExchangeException("Truncated dst node")
                dst = buf.getLong(offset)
                offset += 8
            }
            var keyId = 0
            if (encryption != 0) {
                if (offset + 2 > raw.size) throw GuardBleExchangeException("Truncated key id")
                keyId = buf.getShort(offset).toInt() and 0xFFFF
                offset += 2
            }
            val rest = raw.copyOfRange(offset, raw.size)
            var micOk = false
            val inner: ByteArray
            when (encryption) {
                1 -> {
                    val dk = dataKey
                    val ik = integrityKey
                    if (rest.size < 28 || dk == null || ik == null) {
                        throw GuardBleAuthException("Encrypted response truncated or keys unavailable")
                    }
                    val plaintext = WeavePaseCrypto.weaveAes128Ctr(dk, src, mid, rest)
                    inner = plaintext.copyOfRange(0, plaintext.size - 20)
                    val receivedMic = plaintext.copyOfRange(plaintext.size - 20, plaintext.size)
                    val macInput = ByteBuffer.allocate(16 + inner.size).order(ByteOrder.LITTLE_ENDIAN).apply {
                        putLong(src)
                        putLong(dst)
                        put(inner)
                    }.array()
                    val expectedMic = WeavePaseCrypto.hmacSha1(ik, macInput)
                    micOk = MessageDigest.isEqual(receivedMic, expectedMic)
                }
                0 -> inner = rest
                else -> throw GuardBleAuthException("Unsupported encryption type $encryption")
            }
            if (inner.size < 8) throw GuardBleExchangeException("Truncated Weave exchange header")
            val innerBuf = ByteBuffer.wrap(inner).order(ByteOrder.LITTLE_ENDIAN)
            val mtype = innerBuf.get(1).toInt() and 0xFF
            val eid = innerBuf.getShort(2).toInt() and 0xFFFF
            val prof = innerBuf.getInt(4)
            return WeaveDecodedMessage(
                ver = version,
                enc = encryption,
                keyId = keyId,
                mid = mid,
                src = src,
                dst = dst,
                prof = prof,
                mtype = mtype,
                eid = eid,
                body = inner.copyOfRange(8, inner.size),
                micOk = micOk,
            )
        } catch (e: GuardBleProvisionException) {
            throw e
        } catch (e: Exception) {
            throw GuardBleExchangeException("Malformed Weave message", e)
        }
    }

    fun decodePase(raw: ByteArray, expectedEid: Int, expectedTypes: Set<Int>): WeaveDecodedMessage {
        val decoded = decode(raw)
        if (decoded.enc != 0) throw GuardBleAuthException("PASE negotiation must use plaintext frames")
        if (decoded.src != peerNode || decoded.dst != localNode) {
            throw GuardBleAuthException("PASE response peer identity mismatch")
        }
        if (decoded.eid != expectedEid) throw GuardBleExchangeException("PASE response exchange mismatch")
        if (decoded.prof == 0 && decoded.mtype == 1) {
            if (decoded.body.size >= 6) {
                val b = ByteBuffer.wrap(decoded.body).order(ByteOrder.LITTLE_ENDIAN)
                val srProf = b.getInt(0)
                val srCode = b.getShort(4).toInt() and 0xFFFF
                if (srProf == 0x00000004 || srProf == 0) {
                    throw GuardBleAuthException("Wrong 6-character Entry Key. Check the label on the bottom of your Nest Guard.")
                }
                throw GuardBleStatusReportException(srProf, srCode)
            }
            throw GuardBleAuthException("Wrong 6-character Entry Key. Check the label on the bottom of your Nest Guard.")
        }
        if (decoded.prof != 0x00000004 || decoded.mtype !in expectedTypes) {
            throw GuardBleExchangeException("Unexpected PASE response profile or message type")
        }
        return decoded
    }

    fun decodeAuthenticated(raw: ByteArray, expectedEid: Int): WeaveDecodedMessage {
        val decoded = decode(raw)
        if (decoded.enc != 1 || decoded.keyId != sessionKeyId || !decoded.micOk) {
            throw GuardBleAuthException("Response lacks a valid authenticated session MIC")
        }
        if (decoded.src != peerNode || decoded.dst != localNode) {
            throw GuardBleAuthException("Response peer identity mismatch")
        }
        if (decoded.eid != expectedEid) {
            throw GuardBleExchangeException(
                String.format(Locale.US, "Expected exchange 0x%04x, got 0x%04x", expectedEid, decoded.eid),
            )
        }
        return decoded
    }
}

enum class WoBleRxEvent { READY, FRAME, FRAG, ACK }

data class WoBleRxResult(
    val event: WoBleRxEvent,
    val payload: ByteArray?,
    val needsImmediateAck: Boolean,
)

data class WoBleFragment(
    val seq: Int,
    val packet: ByteArray,
    val consumed: Int,
)

/** Pure-Kotlin WoBLE (Weave over BLE / BTP) fragmenter, reassembler, and ACK tracker. */
class WoBleFramer(var maxFrag: Int = 120) {
    var ready: Boolean = false
        private set
    var remoteWin: Int = 3
        private set
    var txSeq: Int = 0
        private set
    var lastAckedTx: Int = -1
        private set
    private val rxBuf = ByteArrayOutputStream()
    var rxExpected: Int = 0
        private set
    var rxLastSeq: Int = 0
        private set
    var hasUnackedRx: Boolean = false
        private set
    var rxUnacked: Int = 0
        private set

    /** True when the peer's receive window is about to fill from unacknowledged ack-only packets. */
    val shouldScheduleAckForAckOnly: Boolean
        get() = hasUnackedRx && rxUnacked >= maxOf(remoteWin - 1, 1)

    fun canSendNext(seq: Int = txSeq): Boolean {
        val unacked = if (lastAckedTx < 0) {
            seq + 1
        } else {
            (seq - lastAckedTx) and 0xFF
        }
        return unacked < remoteWin
    }

    fun prepareWeaveMessage(rawWeave: ByteArray): ByteArray {
        val msg = ByteArray(2 + rawWeave.size)
        msg[0] = (rawWeave.size and 0xFF).toByte()
        msg[1] = ((rawWeave.size ushr 8) and 0xFF).toByte()
        System.arraycopy(rawWeave, 0, msg, 2, rawWeave.size)
        return msg
    }

    /** Build one BTP fragment lazily at `offset`, piggybacking an ACK on any fragment if needed. */
    fun buildFragment(msg: ByteArray, offset: Int): WoBleFragment {
        val first = offset == 0
        val includeAck = hasUnackedRx
        var flags = if (first) 0x01 else 0x02
        if (includeAck) flags = flags or 0x08
        val hdrSize = 1 + (if (includeAck) 1 else 0) + 1 + (if (first) 2 else 0)
        val chunkLen = minOf(maxFrag - hdrSize, msg.size - offset).coerceAtLeast(1)
        if (offset + chunkLen >= msg.size) flags = flags or 0x04

        val frag = ByteArrayOutputStream(hdrSize + chunkLen)
        frag.write(flags)
        if (includeAck) {
            frag.write(rxLastSeq)
            hasUnackedRx = false
            rxUnacked = 0
        }
        val seq = txSeq
        frag.write(seq)
        txSeq = (txSeq + 1) and 0xFF
        if (first) {
            frag.write(msg.size and 0xFF)
            frag.write((msg.size ushr 8) and 0xFF)
        }
        frag.write(msg, offset, chunkLen)
        return WoBleFragment(seq = seq, packet = frag.toByteArray(), consumed = chunkLen)
    }

    fun encodeWeaveFrame(rawWeave: ByteArray): List<Pair<Int, ByteArray>> {
        val msg = prepareWeaveMessage(rawWeave)
        val packets = mutableListOf<Pair<Int, ByteArray>>()
        var offset = 0
        while (offset < msg.size) {
            val frag = buildFragment(msg, offset)
            packets.add(frag.seq to frag.packet)
            offset += frag.consumed
        }
        return packets
    }

    fun buildStandaloneAck(): Pair<Int, ByteArray> {
        val seq = txSeq
        txSeq = (txSeq + 1) and 0xFF
        hasUnackedRx = false
        rxUnacked = 0
        return seq to byteArrayOf(0x08, rxLastSeq.toByte(), seq.toByte())
    }

    fun handleRxPacket(packet: ByteArray): WoBleRxResult {
        if (packet.isEmpty()) return WoBleRxResult(WoBleRxEvent.ACK, null, false)
        if (!ready && packet.size == 6 &&
            (packet[0].toInt() and 0xFF) == 0x6E &&
            (packet[1].toInt() and 0xFF) == 0x6C
        ) {
            remoteWin = maxOf(packet[5].toInt() and 0xFF, 2)
            val selFrag = (packet[3].toInt() and 0xFF) or ((packet[4].toInt() and 0xFF) shl 8)
            if (selFrag >= 20) {
                maxFrag = selFrag
            }
            // BTP: the handshake response counts as the Guard's sequence number 0
            // and must be acknowledged by the central.
            rxLastSeq = 0
            hasUnackedRx = true
            rxUnacked = 1
            ready = true
            return WoBleRxResult(WoBleRxEvent.READY, packet, false)
        }

        val flags = packet[0].toInt() and 0xFF
        var idx = 1
        if ((flags and 0x08) != 0) {
            if (idx < packet.size) {
                val acked = packet[idx].toInt() and 0xFF
                idx += 1
                if (lastAckedTx < 0 || acked > lastAckedTx || (lastAckedTx - acked) > 128) {
                    lastAckedTx = acked
                }
            }
        }
        if (idx >= packet.size) return WoBleRxResult(WoBleRxEvent.ACK, null, false)

        val seq = packet[idx].toInt() and 0xFF
        idx += 1
        rxLastSeq = seq
        hasUnackedRx = true
        rxUnacked += 1
        val isData = (flags and 0x07) != 0
        if (!isData) return WoBleRxResult(WoBleRxEvent.ACK, null, false)

        if ((flags and 0x01) != 0) {
            if (idx + 2 > packet.size) return WoBleRxResult(WoBleRxEvent.FRAG, null, false)
            rxExpected = (packet[idx].toInt() and 0xFF) or ((packet[idx + 1].toInt() and 0xFF) shl 8)
            idx += 2
            rxBuf.reset()
        }

        if (idx < packet.size) {
            rxBuf.write(packet, idx, packet.size - idx)
        }

        if ((flags and 0x04) == 0) {
            return WoBleRxResult(WoBleRxEvent.FRAG, null, true)
        }

        val assembled = rxBuf.toByteArray()
        val payload = if (assembled.size >= 2) {
            val wlen = (assembled[0].toInt() and 0xFF) or ((assembled[1].toInt() and 0xFF) shl 8)
            val end = minOf(assembled.size, 2 + wlen)
            assembled.copyOfRange(2, end)
        } else {
            assembled
        }
        return WoBleRxResult(WoBleRxEvent.FRAME, payload, false)
    }
}

/**
 * Android BLE GATT WoBLE transport + high-level Nest Guard Wi-Fi provisioning coordinator.
 */
class GuardBleProvisioner(private val context: Context) {

    private fun bluetoothAdapter(): BluetoothAdapter {
        val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            ?: throw GuardBleProvisionException("Bluetooth is not available on this device.")
        val adapter = mgr.adapter
            ?: throw GuardBleProvisionException("Bluetooth is not supported on this device.")
        if (!adapter.isEnabled) {
            throw GuardBleProvisionException("Bluetooth is turned off. Turn on Bluetooth and try again.")
        }
        return adapter
    }

    /** Scan for nearby Nest Guard devices advertising WoBLE 0xFEAF service data. */
    @SuppressLint("MissingPermission")
    suspend fun scanForGuards(
        durationMs: Long = 10_000L,
        onDiscovered: (List<GuardBleDiscovery>) -> Unit = {},
    ): List<GuardBleDiscovery> {
        val adapter = bluetoothAdapter()
        val scanner = adapter.bluetoothLeScanner
            ?: throw GuardBleProvisionException("BLE scanner is unavailable. Check Bluetooth settings.")

        val found = linkedMapOf<String, GuardBleDiscovery>()
        val serviceParcel = ParcelUuid(WoBleConstants.SERVICE_UUID)
        val scanError = CompletableDeferred<Throwable>()

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val record = result.scanRecord ?: return
                val raw = record.getServiceData(serviceParcel) ?: return
                val info = WeaveProtocolHelpers.parseFeafGuardInfo(raw) ?: return
                val addr = result.device?.address ?: return
                val name = runCatching { result.device?.name }.getOrNull()
                    ?: record.deviceName
                    ?: "Nest Guard"
                val entry = GuardBleDiscovery(
                    address = addr,
                    name = name,
                    nodeId = info.nodeId,
                    nodeIdHex = info.nodeIdHex,
                    rssi = result.rssi,
                    statusFlags = info.statusFlags,
                )
                synchronized(found) {
                    found[addr] = entry
                    onDiscovered(found.values.sortedByDescending { it.rssi })
                }
            }

            override fun onScanFailed(errorCode: Int) {
                scanError.complete(
                    GuardBleProvisionException("Bluetooth scan failed (code $errorCode). Ensure Bluetooth is on."),
                )
            }
        }

        // Scan unfiltered and match 0xFEAF service data in onScanResult (same as Python bleak),
        // because Nest Guard may advertise 0xFEAF in Service Data (AD 0x16) without a Service UUID list.
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        scanner.startScan(null, settings, callback)
        try {
            val started = System.currentTimeMillis()
            while (System.currentTimeMillis() - started < durationMs) {
                if (scanError.isCompleted) throw scanError.await()
                delay(200)
            }
        } finally {
            runCatching { scanner.stopScan(callback) }
        }
        return synchronized(found) { found.values.sortedByDescending { it.rssi } }
    }

    /**
     * Connects to a discovered Nest Guard over BLE, authenticates PASE with the 6-char Entry Key,
     * creates a Weave Fabric if factory-reset, and provisions + verifies home Wi-Fi.
     */
    @SuppressLint("MissingPermission")
    suspend fun provisionWifi(
        deviceAddress: String,
        peerNodeId: Long,
        entryKey: String,
        ssid: String,
        wifiPassword: String,
        onStage: (GuardBleProvisionStage) -> Unit = {},
    ): GuardBleProvisionResult {
        val cleanKey = entryKey.trim().uppercase(Locale.US)
        if (cleanKey.length != 6 || !cleanKey.all { it.isLetterOrDigit() }) {
            throw GuardBleAuthException("Entry Key must be exactly 6 letters/numbers (printed on bottom of Guard).")
        }
        // Validate Wi-Fi credentials up-front before touching BLE.
        val wifiTlv = try {
            WeaveProtocolHelpers.buildWifiNetworkInfo(ssid.trim(), wifiPassword)
        } catch (e: IllegalArgumentException) {
            throw GuardBleProvisionException(e.message ?: "Invalid Wi-Fi credentials.", e)
        }

        val adapter = bluetoothAdapter()
        val device = adapter.getRemoteDevice(deviceAddress)
        val transport = AndroidWoBleTransport(context, device)

        try {
            onStage(GuardBleProvisionStage.CONNECTING)
            transport.connectAndHandshake { onStage(GuardBleProvisionStage.HANDSHAKE) }

            onStage(GuardBleProvisionStage.AUTHENTICATING)
            val session = establishPase(transport, peerNodeId, cleanKey)

            // Echo + Identify
            executeRequest(transport, session, "Echo", 0x00000001, 1, "hello".toByteArray(Charsets.US_ASCII))
            val ident = executeRequest(transport, session, "Identify", 0x0000000E, 1, WoBleConstants.IDENTIFY_REQ_PAYLOAD)
            var fabricId = WeaveProtocolHelpers.parseIdentifyFabricId(ident.body)
            var createdNewFabric = false

            if (fabricId == 0L) {
                onStage(GuardBleProvisionStage.CREATING_FABRIC)
                executeRequest(transport, session, "CreateFabric", 0x00000005, 1, ByteArray(0))
                val ident2 = executeRequest(transport, session, "Identify", 0x0000000E, 1, WoBleConstants.IDENTIFY_REQ_PAYLOAD)
                fabricId = WeaveProtocolHelpers.parseIdentifyFabricId(ident2.body)
                createdNewFabric = true
            }

            onStage(GuardBleProvisionStage.PROVISIONING_WIFI)
            val addResp = executeRequest(transport, session, "AddNetworkV2", 0x00000003, 14, wifiTlv)
            val netId = WeaveProtocolHelpers.parseAddNetworkComplete(addResp.body)
            val netIdLe = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(netId.toInt()).array()
            executeRequest(transport, session, "EnableNetwork", 0x00000003, 7, netIdLe)

            onStage(GuardBleProvisionStage.TESTING_WIFI)
            try {
                executeRequest(transport, session, "TestConnectivity", 0x00000003, 9, netIdLe, timeoutMs = 45_000L)
            } catch (e: Exception) {
                // Best-effort cleanup so retrying after a wrong Wi-Fi password does not leave duplicate entries.
                runCatching {
                    executeRequest(transport, session, "RemoveNetwork", 0x00000003, 6, netIdLe, timeoutMs = 6_000L)
                }
                throw e
            }

            onStage(GuardBleProvisionStage.DONE)
            return GuardBleProvisionResult(
                nodeIdHex = String.format(Locale.US, "%016x", peerNodeId),
                fabricIdHex = String.format(Locale.US, "%016x", fabricId),
                networkId = netId,
                ssid = ssid.trim(),
                createdNewFabric = createdNewFabric,
            )
        } finally {
            transport.close()
        }
    }

    private suspend fun establishPase(
        transport: AndroidWoBleTransport,
        peerNode: Long,
        entryKey: String,
    ): WeaveSession {
        val codeBytes = entryKey.toByteArray(Charsets.US_ASCII)
        val localNode = WoBleConstants.LOCAL_NODE_ID
        val sessionKeyId = WoBleConstants.SESSION_KEY_ID
        val protocolConfig = WoBleConstants.PASE_PROTOCOL_CONFIG
        val session = WeaveSession(localNode, peerNode, sessionKeyId)
        val paseEid = session.nextEid()

        val localCtx = String.format(
            Locale.US, "I,%016X,%016X,%04X,1,1,T,%08X,00",
            localNode, peerNode, sessionKeyId, protocolConfig,
        )
        val peerCtx = String.format(
            Locale.US, "R,%016X,%016X,%04X,1,1,T,%08X,00",
            peerNode, localNode, sessionKeyId, protocolConfig,
        )

        val xa = WeavePaseCrypto.randomBelow(WeavePaseCrypto.Q)
        val xb = BigInteger.ONE.add(WeavePaseCrypto.randomBelow(WeavePaseCrypto.Q.subtract(BigInteger.ONE)))
        val zkpA = WeavePaseCrypto.jpakeGenZkp(xa, WeavePaseCrypto.G, localCtx)
        val zkpB = WeavePaseCrypto.jpakeGenZkp(xb, WeavePaseCrypto.G, localCtx)

        val control = sessionKeyId or (1 shl 16) or (1 shl 20) or 0x80000000.toInt()
        val sizes = 32 or (32 shl 8) or (5 shl 16)
        val step1 = ByteArrayOutputStream(12 + 128 * 4 + 20 * 2).apply {
            write(ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putInt(control).putInt(sizes).putInt(protocolConfig).array())
            write(WeavePaseCrypto.bnToLeFixed(zkpA.gx, 128))
            write(WeavePaseCrypto.bnToLeFixed(zkpB.gx, 128))
            write(WeavePaseCrypto.bnToLeFixed(zkpA.gr, 128))
            write(WeavePaseCrypto.bnToLeFixed(zkpA.b, 20))
            write(WeavePaseCrypto.bnToLeFixed(zkpB.gr, 128))
            write(WeavePaseCrypto.bnToLeFixed(zkpB.b, 20))
        }.toByteArray()

        transport.sendFrame(session.encodePlain(0x00000004, 1, step1, eid = paseEid))

        val r1 = session.decodePase(transport.waitRx(15_000L), paseEid, setOf(2))
        val r2 = session.decodePase(transport.waitRx(15_000L), paseEid, setOf(3))

        fun takeSlice(body: ByteArray, offset: Int, len: Int): Pair<ByteArray, Int> {
            if (len < 0 || offset + len > body.size) {
                throw GuardBleExchangeException("Truncated PASE responder payload")
            }
            return body.copyOfRange(offset, offset + len) to (offset + len)
        }

        val b1 = r1.body
        if (b1.size < 4) throw GuardBleExchangeException("Truncated PASE step 1 response")
        val size1 = ByteBuffer.wrap(b1).order(ByteOrder.LITTLE_ENDIAN).getInt(0)
        val gxSz = (size1 and 0xFF) * 4
        val grSz = ((size1 ushr 8) and 0xFF) * 4
        val zkpSz = ((size1 ushr 16) and 0xFF) * 4
        var off = 4
        var slice: ByteArray
        takeSlice(b1, off, gxSz).let { slice = it.first; off = it.second }; val gxc = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b1, off, gxSz).let { slice = it.first; off = it.second }; val gxd = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b1, off, grSz).let { slice = it.first; off = it.second }; val grc = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b1, off, zkpSz).let { slice = it.first; off = it.second }; val bc = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b1, off, grSz).let { slice = it.first; off = it.second }; val grd = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b1, off, zkpSz).let { slice = it.first; off = it.second }; val bd = WeavePaseCrypto.bnFromLe(slice)

        val b2 = r2.body
        if (b2.size < 4) throw GuardBleExchangeException("Truncated PASE step 2 response")
        val size2 = ByteBuffer.wrap(b2).order(ByteOrder.LITTLE_ENDIAN).getInt(0)
        val gx2Sz = (size2 and 0xFF) * 4
        val gr2Sz = ((size2 ushr 8) and 0xFF) * 4
        val zkp2Sz = ((size2 ushr 16) and 0xFF) * 4
        off = 4
        takeSlice(b2, off, gx2Sz).let { slice = it.first; off = it.second }; val xResp = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b2, off, gr2Sz).let { slice = it.first; off = it.second }; val grResp = WeavePaseCrypto.bnFromLe(slice)
        takeSlice(b2, off, zkp2Sz).let { slice = it.first; off = it.second }; val bResp = WeavePaseCrypto.bnFromLe(slice)

        val p = WeavePaseCrypto.P
        val q = WeavePaseCrypto.Q
        val baseResp = gxc.multiply(zkpA.gx).mod(p).multiply(zkpB.gx).mod(p)
        val v1 = WeavePaseCrypto.jpakeVerifyZkp(gxc, grc, bc, WeavePaseCrypto.G, peerCtx)
        val v2 = WeavePaseCrypto.jpakeVerifyZkp(gxd, grd, bd, WeavePaseCrypto.G, peerCtx)
        val v3 = WeavePaseCrypto.jpakeVerifyZkp(xResp, grResp, bResp, baseResp, peerCtx)
        if (!v1 || !v2 || !v3) {
            throw GuardBleAuthException("PASE ZKP verification failed. Double-check the 6-character Entry Key.")
        }

        val secret = BigInteger(1, codeBytes)
        val gxdXb = gxd.modPow(xb, p)
        val shared = xResp.multiply(gxdXb.modPow(q.subtract(secret), p)).mod(p).modPow(xb, p)
        val baseInit = zkpA.gx.multiply(gxc).mod(p).multiply(gxd).mod(p)
        val zkpInit = WeavePaseCrypto.jpakeGenZkp(xb.multiply(secret).mod(q), baseInit, localCtx)

        val salt = WeavePaseCrypto.bignumSha1(zkpInit.gr) + WeavePaseCrypto.bignumSha1(grResp)
        val km = WeavePaseCrypto.hkdfSha1(salt, WeavePaseCrypto.weaveBnHashBytes(shared), 56)
        session.dataKey = km.copyOfRange(0, 16)
        session.integrityKey = km.copyOfRange(16, 36)
        val confKey = km.copyOfRange(36, 56)
        val respConf = WeavePaseCrypto.sha1(confKey)
        val initConf = WeavePaseCrypto.sha1(respConf)

        val step2Sizes = 32 or (32 shl 8) or (5 shl 16) or (5 shl 24)
        val step2 = ByteArrayOutputStream(4 + 128 * 2 + 20 + 20).apply {
            write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(step2Sizes).array())
            write(WeavePaseCrypto.bnToLeFixed(zkpInit.gx, 128))
            write(WeavePaseCrypto.bnToLeFixed(zkpInit.gr, 128))
            write(WeavePaseCrypto.bnToLeFixed(zkpInit.b, 20))
            write(initConf)
        }.toByteArray()

        transport.sendFrame(session.encodePlain(0x00000004, 4, step2, eid = paseEid))
        val r3 = session.decodePase(transport.waitRx(15_000L), paseEid, setOf(5))
        if (!MessageDigest.isEqual(r3.body, respConf)) {
            throw GuardBleAuthException("Wrong 6-character Entry Key. Check the label on the bottom of your Nest Guard.")
        }
        return session
    }

    private suspend fun executeRequest(
        transport: AndroidWoBleTransport,
        session: WeaveSession,
        name: String,
        profile: Int,
        messageType: Int,
        payload: ByteArray,
        timeoutMs: Long = 15_000L,
    ): WeaveDecodedMessage {
        val eid = session.nextEid()
        transport.sendFrame(session.encodeEncrypted(profile, messageType, payload, eid = eid))
        val decoded = session.decodeAuthenticated(transport.waitRx(timeoutMs), eid)
        if (decoded.prof == 0 && decoded.mtype == 1) {
            if (decoded.body.size < 6) throw GuardBleExchangeException("Truncated StatusReport")
            val b = ByteBuffer.wrap(decoded.body).order(ByteOrder.LITTLE_ENDIAN)
            val srProf = b.getInt(0)
            val srCode = b.getShort(4).toInt() and 0xFFFF
            if (srProf != 0 || srCode != 0) {
                throw GuardBleStatusReportException(srProf, srCode)
            }
            return decoded
        }
        val expected = EXPECTED_RESPONSES[name]
        if (expected == null || decoded.prof != expected.first || decoded.mtype !in expected.second) {
            throw GuardBleExchangeException(
                String.format(Locale.US, "Unexpected response to %s: prof=0x%08x type=%d", name, decoded.prof, decoded.mtype),
            )
        }
        return decoded
    }

    companion object {
        private val EXPECTED_RESPONSES = mapOf(
            "Echo" to (0x00000001 to setOf(2)),
            "Identify" to (0x0000000E to setOf(2)),
            "GetNetworks" to (0x00000003 to setOf(12)),
            "AddNetworkV2" to (0x00000003 to setOf(4)),
        )
    }
}

/** Low-level Android BluetoothGatt WoBLE transport with serialized writes & ACK window control. */
@SuppressLint("MissingPermission")
private class AndroidWoBleTransport(
    private val context: Context,
    private val device: BluetoothDevice,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val framer = WoBleFramer()
    private val writeMutex = Mutex()
    private val rxFrames = Channel<ByteArray>(Channel.UNLIMITED)
    private val ackSignals = Channel<Unit>(Channel.CONFLATED)

    private val connectedDeferred = CompletableDeferred<Unit>()
    private val mtuDeferred = CompletableDeferred<Int>()
    private val servicesDeferred = CompletableDeferred<Unit>()
    private val readyDeferred = CompletableDeferred<Unit>()

    @Volatile private var gatt: BluetoothGatt? = null
    @Volatile private var c1Char: BluetoothGattCharacteristic? = null
    @Volatile private var c2Char: BluetoothGattCharacteristic? = null
    @Volatile private var pendingWrite: CompletableDeferred<Int>? = null
    @Volatile private var pendingDescriptorWrite: CompletableDeferred<Int>? = null

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                val err = GuardBleProvisionException("Bluetooth connection failed (GATT status $status).")
                connectedDeferred.completeExceptionally(err)
                servicesDeferred.completeExceptionally(err)
                readyDeferred.completeExceptionally(err)
                pendingWrite?.completeExceptionally(err)
                pendingDescriptorWrite?.completeExceptionally(err)
                ackSignals.close(err)
                rxFrames.close(err)
                return
            }
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                connectedDeferred.complete(Unit)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                val err = GuardBleProvisionException("Nest Guard disconnected during setup.")
                readyDeferred.completeExceptionally(err)
                pendingWrite?.completeExceptionally(err)
                pendingDescriptorWrite?.completeExceptionally(err)
                ackSignals.close(err)
                rxFrames.close(err)
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                mtuDeferred.complete(mtu)
            } else {
                mtuDeferred.completeExceptionally(GuardBleProvisionException("MTU negotiation failed (status $status)."))
            }
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                servicesDeferred.complete(Unit)
            } else {
                servicesDeferred.completeExceptionally(
                    GuardBleProvisionException("Failed to discover Nest Guard BLE services (status $status)."),
                )
            }
        }

        override fun onDescriptorWrite(g: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            pendingDescriptorWrite?.complete(status)
        }

        override fun onCharacteristicWrite(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            pendingWrite?.complete(status)
        }

        @Deprecated("Deprecated in Android 13; kept for API 26-32")
        override fun onCharacteristicChanged(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION")
            val value = characteristic.value ?: return
            handleC2Notify(value.copyOf())
        }

        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            handleC2Notify(value.copyOf())
        }
    }

    private fun handleC2Notify(data: ByteArray) {
        val res = synchronized(framer) { framer.handleRxPacket(data) }
        ackSignals.trySend(Unit)
        when (res.event) {
            WoBleRxEvent.READY -> readyDeferred.complete(Unit)
            WoBleRxEvent.FRAME -> {
                res.payload?.let { rxFrames.trySend(it) }
                val expectedSeq = synchronized(framer) { framer.rxLastSeq }
                scheduleDelayedAck(expectedSeq)
            }
            WoBleRxEvent.FRAG -> if (res.needsImmediateAck) {
                scope.launch {
                    runCatching { sendAckNow() }
                }
            }
            WoBleRxEvent.ACK -> {
                val ackSeq = synchronized(framer) {
                    if (framer.shouldScheduleAckForAckOnly) framer.rxLastSeq else null
                }
                if (ackSeq != null) {
                    scheduleDelayedAck(ackSeq)
                }
            }
        }
    }

    private suspend fun sendAckNow() {
        writeMutex.withLock {
            val pkt = synchronized(framer) {
                if (framer.hasUnackedRx) framer.buildStandaloneAck().second else null
            }
            if (pkt != null) writeC1Locked(pkt)
        }
    }

    private fun scheduleDelayedAck(expectedSeq: Int) {
        scope.launch {
            delay(150)
            writeMutex.withLock {
                val pkt = synchronized(framer) {
                    if (framer.hasUnackedRx && framer.rxLastSeq == expectedSeq) {
                        framer.buildStandaloneAck().second
                    } else {
                        null
                    }
                }
                if (pkt != null) runCatching { writeC1Locked(pkt) }
            }
        }
    }

    suspend fun connectAndHandshake(onHandshakeStart: () -> Unit) {
        val g = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
            ?: throw GuardBleProvisionException("Unable to open Bluetooth GATT connection.")
        gatt = g

        withTimeout(20_000L) { connectedDeferred.await() }

        // Negotiate larger MTU when supported so WoBLE frames fit in fewer packets.
        val negotiatedMtu = if (g.requestMtu(247)) {
            runCatching { withTimeout(3_000L) { mtuDeferred.await() } }.getOrNull()
        } else {
            null
        }
        if (negotiatedMtu != null) {
            synchronized(framer) {
                framer.maxFrag = (negotiatedMtu - 3).coerceAtLeast(20)
            }
        }

        if (!g.discoverServices()) {
            throw GuardBleProvisionException("Failed to start BLE service discovery.")
        }
        withTimeout(15_000L) { servicesDeferred.await() }

        val svc = g.getService(WoBleConstants.SERVICE_UUID)
            ?: throw GuardBleProvisionException("Nest Guard WoBLE service (0xFEAF) not found.")
        val c1 = svc.getCharacteristic(WoBleConstants.C1_UUID)
            ?: throw GuardBleProvisionException("Nest Guard WoBLE C1 characteristic missing.")
        val c2 = svc.getCharacteristic(WoBleConstants.C2_UUID)
            ?: throw GuardBleProvisionException("Nest Guard WoBLE C2 characteristic missing.")
        c1Char = c1
        c2Char = c2

        onHandshakeStart()

        // BTP requires writing capabilities handshake to C1 BEFORE subscribing to C2;
        // subscribing to C2 first causes Nest Guard 1.4-7 to reject/disconnect.
        writeMutex.withLock {
            writeC1Locked(WoBleConstants.HANDSHAKE_REQ)
        }

        if (!g.setCharacteristicNotification(c2, true)) {
            throw GuardBleProvisionException("Failed to enable WoBLE C2 notifications.")
        }
        val cccd = c2.getDescriptor(WoBleConstants.CCCD_UUID)
            ?: throw GuardBleProvisionException("Nest Guard WoBLE C2 CCCD descriptor missing.")
        val enableVal = if ((c2.properties and BluetoothGattCharacteristic.PROPERTY_INDICATE) != 0) {
            BluetoothGattDescriptor.ENABLE_INDICATION_VALUE
        } else {
            BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        }
        writeDescriptor(g, cccd, enableVal)

        withTimeout(15_000L) { readyDeferred.await() }

        // Honor Guard's selected fragment size, bounded by the link's negotiated ATT MTU if smaller.
        if (negotiatedMtu != null) {
            val attMax = (negotiatedMtu - 3).coerceAtLeast(20)
            synchronized(framer) {
                framer.maxFrag = minOf(framer.maxFrag, attMax)
            }
        }

        // BTP: acknowledge the Guard's capabilities handshake response (implicit sequence number 0).
        sendAckNow()
    }

    private suspend fun writeDescriptor(
        g: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
        value: ByteArray,
    ) {
        val done = CompletableDeferred<Int>()
        pendingDescriptorWrite = done
        val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeDescriptor(descriptor, value) == android.bluetooth.BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            descriptor.value = value
            @Suppress("DEPRECATION")
            g.writeDescriptor(descriptor)
        }
        if (!ok) {
            pendingDescriptorWrite = null
            throw GuardBleProvisionException("Failed to write BLE notification descriptor.")
        }
        val status = withTimeout(10_000L) { done.await() }
        pendingDescriptorWrite = null
        if (status != BluetoothGatt.GATT_SUCCESS) {
            throw GuardBleProvisionException("BLE descriptor write failed (status $status).")
        }
    }

    private suspend fun writeC1Locked(payload: ByteArray) {
        val g = gatt ?: throw GuardBleProvisionException("Bluetooth connection closed.")
        val c1 = c1Char ?: throw GuardBleProvisionException("WoBLE C1 characteristic unavailable.")
        val done = CompletableDeferred<Int>()
        pendingWrite = done
        val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeCharacteristic(c1, payload, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT) ==
                android.bluetooth.BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            c1.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            @Suppress("DEPRECATION")
            c1.value = payload
            @Suppress("DEPRECATION")
            g.writeCharacteristic(c1)
        }
        if (!ok) {
            pendingWrite = null
            throw GuardBleProvisionException("Failed to write WoBLE packet over Bluetooth.")
        }
        val status = withTimeout(10_000L) { done.await() }
        pendingWrite = null
        if (status != BluetoothGatt.GATT_SUCCESS) {
            throw GuardBleProvisionException("BLE write failed (status $status).")
        }
    }

    suspend fun sendFrame(rawWeave: ByteArray) {
        writeMutex.withLock {
            val msg = framer.prepareWeaveMessage(rawWeave)
            var offset = 0
            while (offset < msg.size) {
                val seq = synchronized(framer) { framer.txSeq }
                try {
                    withTimeout(10_000L) {
                        while (true) {
                            val canSend = synchronized(framer) { framer.canSendNext(seq) }
                            if (canSend) break
                            ackSignals.receive()
                        }
                    }
                } catch (e: TimeoutCancellationException) {
                    val lastAcked = synchronized(framer) { framer.lastAckedTx }
                    throw GuardBleProvisionException(
                        "No BTP acknowledgment from Nest Guard for 10s (lastAcked=$lastAcked, nextSeq=$seq).",
                        e,
                    )
                }
                val frag = synchronized(framer) { framer.buildFragment(msg, offset) }
                offset += frag.consumed
                writeC1Locked(frag.packet)
            }
        }
    }

    suspend fun waitRx(timeoutMs: Long = 15_000L): ByteArray {
        return try {
            withTimeout(timeoutMs) { rxFrames.receive() }
        } catch (e: GuardBleProvisionException) {
            throw e
        } catch (e: Exception) {
            throw GuardBleProvisionException("Timed out waiting for Nest Guard response over Bluetooth.", e)
        }
    }

    fun close() {
        scope.cancel()
        rxFrames.close()
        runCatching { gatt?.disconnect() }
        runCatching { gatt?.close() }
        gatt = null
    }
}
