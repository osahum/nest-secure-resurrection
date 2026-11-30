package com.osahum.nestguard.ui.components

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.runtime.Composable
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.osahum.nestguard.data.PairingQrParser
import com.osahum.nestguard.data.PairingQrPayload
import com.osahum.nestguard.data.PairingQrResult

/**
 * Returns a lambda that launches an offline ZXing QR scanner (no Google Play Services required)
 * and parses Nest Secure Resurrection pairing QR codes (`nsr://connect?...` or JSON).
 */
@Composable
fun rememberPairingQrScanner(
    onParsed: (PairingQrPayload) -> Unit,
    onError: (String) -> Unit,
): () -> Unit {
    val launcher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@rememberLauncherForActivityResult
        when (val parsed = PairingQrParser.parse(raw)) {
            is PairingQrResult.Success -> onParsed(parsed.payload)
            is PairingQrResult.Error -> onError(parsed.message)
        }
    }
    return {
        val options = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("Scan the QR code from setup.sh or your server's /setup page")
            setBeepEnabled(false)
            setOrientationLocked(false)
        }
        launcher.launch(options)
    }
}
