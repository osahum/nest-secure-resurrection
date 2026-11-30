package com.osahum.nestguard.ui.screens

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.BluetoothSearching
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.osahum.nestguard.data.GuardBleDiscovery
import com.osahum.nestguard.data.GuardBleProvisionResult
import com.osahum.nestguard.data.GuardBleProvisionStage
import com.osahum.nestguard.data.GuardBleProvisioner
import com.osahum.nestguard.data.PairingQrPayload
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestGuardArtwork
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestScreen
import com.osahum.nestguard.ui.components.NestSecondaryButton
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.components.rememberPairingQrScanner
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestSage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun requiredBlePermissions(): Array<String> =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
    } else {
        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }

private fun hasBlePermissions(context: Context): Boolean =
    requiredBlePermissions().all {
        ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED
    }

@Composable
fun GuardWifiSetupScreen(
    onBack: () -> Unit,
    onScanPairingQr: (PairingQrPayload) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val provisioner = remember(context) { GuardBleProvisioner(context.applicationContext) }

    var scanning by remember { mutableStateOf(false) }
    var discovered by remember { mutableStateOf<List<GuardBleDiscovery>>(emptyList()) }
    var selectedGuard by remember { mutableStateOf<GuardBleDiscovery?>(null) }

    var entryKey by remember { mutableStateOf("") }
    var wifiSsid by remember { mutableStateOf("") }
    var wifiPassword by remember { mutableStateOf("") }
    var revealWifiPass by remember { mutableStateOf(false) }

    var provisioning by remember { mutableStateOf(false) }
    var activeStage by remember { mutableStateOf<GuardBleProvisionStage?>(null) }
    var result by remember { mutableStateOf<GuardBleProvisionResult?>(null) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var copiedHint by remember { mutableStateOf<String?>(null) }
    var activeJob by remember { mutableStateOf<Job?>(null) }

    DisposableEffect(Unit) {
        onDispose { activeJob?.cancel() }
    }

    val launchQrScanner = rememberPairingQrScanner(
        onParsed = { payload ->
            onScanPairingQr(payload)
            onBack()
        },
        onError = { msg -> errorMessage = msg },
    )

    fun startScan() {
        activeJob?.cancel()
        errorMessage = null
        scanning = true
        discovered = emptyList()
        activeJob = scope.launch {
            try {
                val found = withContext(Dispatchers.IO) {
                    provisioner.scanForGuards(durationMs = 10_000L) { live ->
                        scope.launch(Dispatchers.Main) {
                            discovered = live
                        }
                    }
                }
                discovered = found
                if (found.size == 1 && selectedGuard == null) {
                    selectedGuard = found.first()
                } else if (found.isEmpty()) {
                    errorMessage = "No Nest Guard found over Bluetooth. Make sure it is plugged in, nearby, and press its center button to wake it up."
                }
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                errorMessage = e.message ?: "Bluetooth scan failed."
            } finally {
                scanning = false
            }
        }
    }

    val blePermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { grants ->
        if (grants.values.all { it }) {
            startScan()
        } else {
            errorMessage = "Bluetooth permission is required to find and set up your Nest Guard."
        }
    }

    fun requestPermissionsAndScan() {
        if (hasBlePermissions(context)) {
            startScan()
        } else {
            blePermLauncher.launch(requiredBlePermissions())
        }
    }

    fun startProvisioning() {
        val target = selectedGuard ?: return
        activeJob?.cancel()
        errorMessage = null
        provisioning = true
        activeStage = GuardBleProvisionStage.CONNECTING
        activeJob = scope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    provisioner.provisionWifi(
                        deviceAddress = target.address,
                        peerNodeId = target.nodeId,
                        entryKey = entryKey,
                        ssid = wifiSsid,
                        wifiPassword = wifiPassword,
                        onStage = { st ->
                            scope.launch(Dispatchers.Main) { activeStage = st }
                        },
                    )
                }
                result = res
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                errorMessage = e.message ?: "Could not provision Wi-Fi on Nest Guard."
            } finally {
                provisioning = false
            }
        }
    }

    fun copyText(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        copiedHint = "$label copied"
    }

    val currentStep = when {
        result != null -> 4
        provisioning -> 3
        selectedGuard != null -> 2
        else -> 1
    }

    NestScreen(
        title = "Guard Wi-Fi setup",
        subtitle = "Factory-reset Nest Guard over Bluetooth",
        onBack = {
            activeJob?.cancel()
            onBack()
        },
        modifier = modifier,
    ) {
        BleSetupProgress(current = currentStep)
        Spacer(Modifier.height(4.dp))

        if (!errorMessage.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = nestTint(NestCrimson),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                    Icon(
                        Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = NestCrimson,
                        modifier = Modifier.size(22.dp),
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(
                        text = errorMessage.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        when (currentStep) {
            1 -> {
                NestGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        NestGuardArtwork(size = 110.dp, accentColor = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.height(14.dp))
                        Text(
                            text = "Put your Nest Guard on Wi-Fi",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "No computer or terminal needed. Plug in your factory-reset Nest Guard, stay nearby, and tap Scan below.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(18.dp))
                        NestPrimaryButton(
                            text = if (scanning) "Scanning nearby…" else "Scan for Nest Guard",
                            loading = scanning,
                            onClick = { requestPermissionsAndScan() },
                        )
                    }
                }

                if (discovered.isNotEmpty()) {
                    NestSectionHeader("Nearby Nest Guards")
                    NestGroupCard {
                        discovered.forEachIndexed { idx, guard ->
                            if (idx > 0) NestInsetDivider(startInset = 70.dp)
                            NestListRow(
                                title = guard.name.ifBlank { "Nest Guard" },
                                subtitle = "Node ID: ${guard.nodeIdHex}",
                                leading = {
                                    Box(
                                        modifier = Modifier
                                            .size(40.dp)
                                            .clip(CircleShape)
                                            .background(nestTint(MaterialTheme.colorScheme.primary)),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Icon(
                                            Icons.AutoMirrored.Rounded.BluetoothSearching,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                },
                                trailing = {
                                    NestStatusPill(text = "${guard.rssi} dBm", tint = NestSage, dot = false)
                                },
                                onClick = {
                                    activeJob?.cancel()
                                    scanning = false
                                    selectedGuard = guard
                                },
                            )
                        }
                    }
                }
            }

            2 -> {
                val target = selectedGuard!!
                NestGroupCard {
                    NestListRow(
                        title = target.name.ifBlank { "Nest Guard" },
                        subtitle = "Node ID: ${target.nodeIdHex}",
                        leading = {
                            NestGuardArtwork(size = 44.dp, accentColor = NestSage)
                        },
                        trailing = {
                            NestTextAction(
                                text = "Change",
                                onClick = {
                                    selectedGuard = null
                                    errorMessage = null
                                },
                            )
                        },
                        showChevron = false,
                    )
                }

                NestSectionHeader("6-character Entry Key")
                NestGroupCard {
                    Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                        val codeStyle = MaterialTheme.typography.headlineSmall.copy(
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 6.sp,
                            textAlign = TextAlign.Center,
                        )
                        OutlinedTextField(
                            value = entryKey,
                            onValueChange = { raw ->
                                entryKey = raw.filter { it.isLetterOrDigit() }.uppercase().take(6)
                            },
                            textStyle = codeStyle,
                            placeholder = {
                                Text(
                                    text = "ABC123",
                                    modifier = Modifier.fillMaxWidth(),
                                    style = codeStyle,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.4f),
                                )
                            },
                            singleLine = true,
                            shape = RoundedCornerShape(16.dp),
                            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Printed on the bottom of your Nest Guard (next to the QR code).",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.fillMaxWidth(),
                            textAlign = TextAlign.Center,
                        )
                    }
                }

                NestSectionHeader("Home Wi-Fi (WPA2)")
                NestGroupCard {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        OutlinedTextField(
                            value = wifiSsid,
                            onValueChange = { wifiSsid = it.take(32) },
                            label = { Text("Wi-Fi network name (SSID)") },
                            singleLine = true,
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = wifiPassword,
                            onValueChange = { wifiPassword = it.take(63) },
                            label = { Text("Wi-Fi password") },
                            singleLine = true,
                            shape = RoundedCornerShape(16.dp),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            visualTransformation = if (revealWifiPass) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { revealWifiPass = !revealWifiPass }) {
                                    Icon(
                                        imageVector = if (revealWifiPass) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                        contentDescription = if (revealWifiPass) "Hide password" else "Show password",
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Text(
                            text = "Your Wi-Fi password is sent directly over an encrypted PASE Bluetooth session to your Nest Guard.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                Spacer(Modifier.height(6.dp))
                val canStart = entryKey.length == 6 && wifiSsid.trim().isNotEmpty() && wifiPassword.length >= 8
                NestPrimaryButton(
                    text = "Connect Guard to Wi-Fi",
                    enabled = canStart,
                    onClick = { startProvisioning() },
                )
            }

            3 -> {
                val stages = listOf(
                    GuardBleProvisionStage.CONNECTING,
                    GuardBleProvisionStage.HANDSHAKE,
                    GuardBleProvisionStage.AUTHENTICATING,
                    GuardBleProvisionStage.CREATING_FABRIC,
                    GuardBleProvisionStage.PROVISIONING_WIFI,
                    GuardBleProvisionStage.TESTING_WIFI,
                )
                val activeIndex = stages.indexOf(activeStage).coerceAtLeast(0)

                NestGroupCard {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        NestGuardArtwork(size = 86.dp, accentColor = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.height(12.dp))
                        Text(
                            text = "Setting up your Nest Guard…",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Keep your phone close to the Nest Guard while it joins your Wi-Fi network.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(18.dp))
                        stages.forEachIndexed { idx, stage ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                when {
                                    idx < activeIndex -> Icon(
                                        Icons.Rounded.CheckCircle,
                                        contentDescription = null,
                                        tint = NestSage,
                                        modifier = Modifier.size(20.dp),
                                    )
                                    idx == activeIndex -> CircularProgressIndicator(
                                        modifier = Modifier.size(20.dp),
                                        strokeWidth = 2.2.dp,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                    else -> Box(
                                        modifier = Modifier
                                            .size(20.dp)
                                            .padding(5.dp)
                                            .clip(CircleShape)
                                            .background(MaterialTheme.colorScheme.outlineVariant),
                                    )
                                }
                                Spacer(Modifier.width(12.dp))
                                Text(
                                    text = stage.label,
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        fontWeight = if (idx == activeIndex) FontWeight.SemiBold else FontWeight.Normal,
                                    ),
                                    color = if (idx <= activeIndex) {
                                        MaterialTheme.colorScheme.onSurface
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                )
                            }
                        }
                    }
                }
            }

            else -> {
                val res = result!!
                NestGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(56.dp)
                                .clip(CircleShape)
                                .background(nestTint(NestSage)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.Rounded.Wifi,
                                contentDescription = null,
                                tint = NestSage,
                                modifier = Modifier.size(28.dp),
                            )
                        }
                        Spacer(Modifier.height(14.dp))
                        Text(
                            text = "Nest Guard joined ${res.ssid}",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = if (res.createdNewFabric) {
                                "Created a fresh local Weave Fabric and verified Wi-Fi connectivity."
                            } else {
                                "Verified Wi-Fi connectivity on your Nest Guard."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }
                }

                NestSectionHeader("Detected Nest Guard IDs")
                NestGroupCard {
                    NestListRow(
                        title = "Node ID",
                        subtitle = res.nodeIdHex,
                        showChevron = false,
                        trailing = {
                            IconButton(onClick = { copyText("Node ID", res.nodeIdHex) }) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy Node ID")
                            }
                        },
                    )
                    NestInsetDivider(startInset = 16.dp)
                    NestListRow(
                        title = "Fabric ID",
                        subtitle = res.fabricIdHex,
                        showChevron = false,
                        trailing = {
                            IconButton(onClick = { copyText("Fabric ID", res.fabricIdHex) }) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy Fabric ID")
                            }
                        },
                    )
                    if (copiedHint != null) {
                        NestInsetDivider(startInset = 16.dp)
                        Text(
                            text = copiedHint.orEmpty(),
                            style = MaterialTheme.typography.labelMedium,
                            color = NestHome,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                        )
                    }
                }

                NestSectionHeader("Next step")
                NestGroupCard {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "Finish enrolling on your server's /setup web page (or install.sh) using these IDs, then scan the server QR code below to connect this app.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        NestPrimaryButton(
                            text = "Scan server QR code",
                            onClick = launchQrScanner,
                        )
                        NestSecondaryButton(
                            text = "Copy both IDs for server setup",
                            onClick = {
                                copyText(
                                    "Guard IDs",
                                    "NSR_GUARD_NODE_ID=${res.nodeIdHex}\nNSR_FABRIC_ID=${res.fabricIdHex}",
                                )
                            },
                        )
                        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            NestTextAction(text = "Done", onClick = onBack)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BleSetupProgress(current: Int) {
    val labels = listOf("Scan", "Wi-Fi", "Connect", "Ready")
    val inactiveBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 6.dp),
        verticalAlignment = Alignment.Top,
    ) {
        labels.forEachIndexed { index, label ->
            val n = index + 1
            val done = n < current
            val active = n == current
            if (index > 0) {
                val lineColor by animateColorAsState(
                    if (n <= current) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                    label = "bleLine",
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .padding(top = 13.dp)
                        .height(2.dp)
                        .clip(CircleShape)
                        .background(lineColor),
                )
            }
            val circleColor by animateColorAsState(
                if (done || active) MaterialTheme.colorScheme.primary else inactiveBg,
                label = "bleCircle",
            )
            Column(
                modifier = Modifier.width(60.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier.size(26.dp).clip(CircleShape).background(circleColor),
                    contentAlignment = Alignment.Center,
                ) {
                    if (done) {
                        Icon(
                            Icons.Rounded.Check,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(15.dp),
                        )
                    } else {
                        Text(
                            text = n.toString(),
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                            color = if (active) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Spacer(Modifier.height(5.dp))
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                    ),
                    color = if (active) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}
