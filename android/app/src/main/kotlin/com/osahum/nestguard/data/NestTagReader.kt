package com.osahum.nestguard.data

import android.nfc.Tag
import android.nfc.tech.IsoDep
import java.security.SecureRandom

data class NestTagScanResult(
    val deviceId: String? = null,
    val serial: String? = null,
    val publicKeyHex: String? = null,
    val challengeHex: String? = null,
    val signatureHex: String? = null,
    val vendor: String? = null,
    val product: String? = null,
    val revision: String? = null,
    val error: String? = null,
) {
    val ready: Boolean
        get() = error == null &&
            !deviceId.isNullOrBlank() &&
            !publicKeyHex.isNullOrBlank() &&
            !challengeHex.isNullOrBlank() &&
            !signatureHex.isNullOrBlank()
}

/**
 * Reads a Nest Tag (Nevis) over NFC ISO-DEP using the read-only pairing sequence:
 * 1. SELECT \xFFNestAuth\x00\x02 -> token ID & serial
 * 2. 80 02 00 00 00 -> 65-byte uncompressed NIST P-256 public key
 * 3. 80 03 00 00 10 <16B random challenge> 00 -> DER ECDSA signature proving key ownership
 */
object NestTagReader {
    private val SELECT_AID = byteArrayOf(
        0xFF.toByte(), 0x4E, 0x65, 0x73, 0x74, 0x41, 0x75, 0x74, 0x68, 0x00, 0x02,
    )
    private val APDU_SELECT = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, SELECT_AID.size.toByte()) + SELECT_AID
    private val APDU_SELECT_LE = APDU_SELECT + byteArrayOf(0x00)
    private val APDU_GET_PUBLIC_KEY = byteArrayOf(0x80.toByte(), 0x02, 0x00, 0x00, 0x00)
    private val rng = SecureRandom()

    private fun ByteArray.hexLower(): String = joinToString("") { "%02x".format(it) }
    private fun ByteArray.hexUpper(): String = joinToString("") { "%02X".format(it) }

    private fun statusWord(resp: ByteArray): Int =
        if (resp.size >= 2) {
            ((resp[resp.size - 2].toInt() and 0xFF) shl 8) or (resp[resp.size - 1].toInt() and 0xFF)
        } else {
            -1
        }

    private fun payload(resp: ByteArray): ByteArray =
        if (resp.size >= 2) resp.copyOfRange(0, resp.size - 2) else ByteArray(0)

    fun read(tag: Tag): NestTagScanResult {
        val iso = IsoDep.get(tag)
            ?: return NestTagScanResult(error = "That doesn't look like a Nest Tag.")

        try {
            iso.timeout = 3000
            iso.connect()

            // 1. Select the NestAuth applet
            var selResp = iso.transceive(APDU_SELECT)
            if (statusWord(selResp) != 0x9000) {
                selResp = iso.transceive(APDU_SELECT_LE)
            }
            if (statusWord(selResp) != 0x9000) {
                return NestTagScanResult(error = "That doesn't look like a Nest Tag.")
            }
            val desc = payload(selResp)
            if (desc.size < 19) {
                return NestTagScanResult(error = "Couldn't read the tag details. Hold it steady and try again.")
            }
            val vendor = "%04X".format(((desc[0].toInt() and 0xFF) shl 8) or (desc[1].toInt() and 0xFF))
            val product = "%04X".format(((desc[2].toInt() and 0xFF) shl 8) or (desc[3].toInt() and 0xFF))
            val revision = "%04X".format(((desc[4].toInt() and 0xFF) shl 8) or (desc[5].toInt() and 0xFF))
            val deviceId = desc.copyOfRange(10, 18).hexLower()
            val serialLen = desc[18].toInt() and 0xFF
            val serial = if (desc.size >= 19 + serialLen) {
                String(desc, 19, serialLen, Charsets.US_ASCII).trim()
            } else {
                ""
            }

            // 2. Read the tag's 65-byte uncompressed P-256 public key
            val pubResp = iso.transceive(APDU_GET_PUBLIC_KEY)
            if (statusWord(pubResp) != 0x9000) {
                return NestTagScanResult(
                    deviceId = deviceId,
                    serial = serial,
                    error = "Couldn't read the security key from this tag. Hold it steady and try again.",
                )
            }
            val pubKey = payload(pubResp)
            if (pubKey.size != 65 || pubKey[0] != 0x04.toByte()) {
                return NestTagScanResult(
                    deviceId = deviceId,
                    serial = serial,
                    error = "Unexpected security key format on this tag.",
                )
            }

            // 3. Sign a fresh 16-byte random challenge so the Home Hub can verify key ownership
            val challenge = ByteArray(16).also { rng.nextBytes(it) }
            val signCmd = byteArrayOf(0x80.toByte(), 0x03, 0x00, 0x00, 0x10) + challenge + byteArrayOf(0x00)
            val sigResp = iso.transceive(signCmd)
            if (statusWord(sigResp) != 0x9000) {
                return NestTagScanResult(
                    deviceId = deviceId,
                    serial = serial,
                    error = "Hold the tag against your phone a moment longer and try again.",
                )
            }
            val signature = payload(sigResp)
            if (signature.size < 8 || signature[0] != 0x30.toByte()) {
                return NestTagScanResult(
                    deviceId = deviceId,
                    serial = serial,
                    error = "Couldn't verify the tag signature. Please try again.",
                )
            }

            return NestTagScanResult(
                deviceId = deviceId,
                serial = serial,
                publicKeyHex = pubKey.hexLower(),
                challengeHex = challenge.hexLower(),
                signatureHex = signature.hexLower(),
                vendor = vendor,
                product = product,
                revision = revision,
            )
        } catch (_: Exception) {
            return NestTagScanResult(
                error = "Moved too soon. Hold your Nest Tag flat against the back of your phone until it finishes.",
            )
        } finally {
            try {
                iso.close()
            } catch (_: Exception) {
            }
        }
    }
}
