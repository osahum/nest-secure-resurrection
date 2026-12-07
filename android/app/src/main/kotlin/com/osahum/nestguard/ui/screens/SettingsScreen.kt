package com.osahum.nestguard.ui.screens

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bluetooth
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Remove
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.BuildConfig
import com.osahum.nestguard.data.ServerConfig
import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DiagnosticCheck
import com.osahum.nestguard.model.EmergencyContact
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.ScheduleFormatHelper
import com.osahum.nestguard.ui.components.DiagnosticsModalSheet
import com.osahum.nestguard.ui.components.NestAvatar
import com.osahum.nestguard.ui.components.NestBottomSheet
import com.osahum.nestguard.ui.components.NestDetectArtwork
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestGuardArtwork
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestSecondaryButton
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestTagArtwork
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.NestToggleRow
import com.osahum.nestguard.ui.components.NestTopBar
import com.osahum.nestguard.ui.components.TechnicalInfoModalSheet
import com.osahum.nestguard.ui.components.armModeColor
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.components.rememberPairingQrScanner
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestSage
import java.util.TimeZone
import kotlin.math.abs

@Composable
fun SettingsScreen(
    config: ServerConfig,
    status: GuardStatus,
    connectionTestResult: String?,
    diagnostics: List<DiagnosticCheck> = emptyList(),
    diagnosticsRunning: Boolean = false,
    onSaveConnection: (ServerConfig) -> Unit,
    onSavePreferencesOnly: (ServerConfig) -> Unit = onSaveConnection,
    onResetAlarmOptions: () -> Unit = {},
    onSaveEmergencyContacts: (List<EmergencyContact>) -> Unit = {},
    onTestConnection: (ServerConfig) -> Unit,
    onTestAlarmAlert: () -> Unit,
    onSaveTimezone: (String, Int) -> Unit,
    onSaveGuardPlacement: (room: String, label: String) -> Unit = { _, _ -> },
    onRunDiagnostics: () -> Unit = {},
    onOpenAlarmOptions: () -> Unit = {},
    onOpenGuardDevice: () -> Unit = {},
    onOpenDetectDevice: (String) -> Unit = {},
    onOpenAddDetect: () -> Unit = {},
    onOpenAddTag: () -> Unit = {},
    onOpenGuardWifiSetup: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current

    var showRename by remember { mutableStateOf(false) }
    var showContacts by remember { mutableStateOf(false) }
    var showHub by remember { mutableStateOf(false) }
    var showDiagnostics by remember { mutableStateOf(false) }
    var showTechInfo by remember { mutableStateOf(false) }
    var showResetConfirm by remember { mutableStateOf(false) }

    val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
    val canFullScreen = if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        nm.canUseFullScreenIntent()
    } else {
        true
    }

    val hubFailed = connectionTestResult?.startsWith("Failed") == true
    val hubSubtitle = when {
        !config.isConfigured -> "Needs setup"
        hubFailed -> "Can't reach your Home Hub right now"
        status.online -> "Connected · remote access ready"
        else -> "Saved · waiting for your Nest Guard"
    }
    val hubStatusLabel = when {
        !config.isConfigured -> "Setup"
        hubFailed -> "Offline"
        status.online -> "Online"
        else -> "Waiting"
    }
    val hubTint = when {
        !config.isConfigured -> NestAmber
        hubFailed -> NestCrimson
        status.online -> NestSage
        else -> NestAmber
    }
    val guardTitle = status.device.guardLabel.ifBlank { "Nest Guard" }
    val guardSubtitle = listOfNotNull(
        status.device.guardRoom.trim().ifBlank { null },
        if (status.online) "Online" else "Offline",
    ).joinToString(" · ")
    val guardAccent = when {
        status.effectiveAlarmState == AlarmState.ALARMING -> NestCrimson
        status.effectiveAlarmState == AlarmState.PREALARMING -> NestAmber
        status.armMode != ArmMode.DISARMED -> armModeColor(status.armMode)
        else -> null
    }
    val contactCount = config.emergencyContacts.size

    Column(modifier = modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        NestTopBar(title = "Settings")
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // ───────── Home and devices ─────────
            NestSectionHeader("Home and devices")
            NestGroupCard {
                NestListRow(
                    title = "Home name",
                    leading = { RowIcon(Icons.Rounded.Home, MaterialTheme.colorScheme.primary) },
                    trailingText = config.homeName,
                    onClick = { showRename = true },
                )
                NestInsetDivider(startInset = 70.dp)
                NestListRow(
                    title = guardTitle,
                    subtitle = guardSubtitle,
                    leading = {
                        NestGuardArtwork(
                            size = 40.dp,
                            accentColor = guardAccent,
                            isOffline = !status.online,
                        )
                    },
                    onClick = onOpenGuardDevice,
                )
                status.detects.forEach { det ->
                    NestInsetDivider(startInset = 70.dp)
                    val isWall = det.placementEnum == DetectPlacement.WALL
                    val isOpen = !isWall && det.openCloseState == "OPEN"
                    val stateLabel = when {
                        !det.online -> "Offline"
                        isWall -> if (det.motionDetected) "Movement" else "Quiet"
                        isOpen -> "Open"
                        det.openCloseState == "CLOSED" -> "Closed"
                        else -> "Online"
                    }
                    NestListRow(
                        title = det.fixtureLabel.ifBlank { "Nest Detect" },
                        subtitle = listOfNotNull(det.whereLabel.trim().ifBlank { null }, stateLabel).joinToString(" · "),
                        leading = {
                            NestDetectArtwork(
                                size = 40.dp,
                                placement = det.placement,
                                isOpen = isOpen,
                                isOffline = !det.online,
                            )
                        },
                        onClick = { onOpenDetectDevice(det.nodeId) },
                    )
                }
                NestInsetDivider(startInset = 70.dp)
                NestListRow(
                    title = "Add a Nest Detect",
                    subtitle = "Door, window or wall sensor",
                    leading = { RowIcon(Icons.Rounded.Add, MaterialTheme.colorScheme.primary) },
                    onClick = onOpenAddDetect,
                )
                NestInsetDivider(startInset = 70.dp)
                NestListRow(
                    title = "Add a Nest Tag",
                    subtitle = "Tap to arm and disarm",
                    leading = {
                        NestTagArtwork(
                            size = 40.dp,
                            active = true,
                        )
                    },
                    onClick = onOpenAddTag,
                )
                NestInsetDivider(startInset = 70.dp)
                NestListRow(
                    title = "Alarm options",
                    subtitle = "Countdowns, sensors and rules",
                    leading = { RowIcon(Icons.Rounded.Tune, MaterialTheme.colorScheme.primary) },
                    onClick = onOpenAlarmOptions,
                )
            }

            // ───────── Alerts and safety ─────────
            NestSectionHeader("Alerts and safety", modifier = Modifier.padding(top = 10.dp))
            NestGroupCard {
                NestToggleRow(
                    title = "Keep watching in the background",
                    subtitle = "Get alarm alerts even when the app is closed.",
                    checked = config.backgroundMonitorEnabled,
                    onCheckedChange = { onSaveConnection(config.copy(backgroundMonitorEnabled = it)) },
                )
                NestInsetDivider(startInset = 16.dp)
                NestToggleRow(
                    title = "Entry countdown alerts",
                    subtitle = "A countdown chime when someone comes in while armed.",
                    checked = config.preAlarmPhoneAlert,
                    onCheckedChange = { onSavePreferencesOnly(config.copy(preAlarmPhoneAlert = it)) },
                )
                NestInsetDivider(startInset = 16.dp)
                NestToggleRow(
                    title = "Power and offline alerts",
                    subtitle = "Know if your Nest Guard loses power or goes offline.",
                    checked = config.powerAndOfflineAlerts,
                    onCheckedChange = { onSavePreferencesOnly(config.copy(powerAndOfflineAlerts = it)) },
                )
                NestInsetDivider(startInset = 16.dp)
                NestToggleRow(
                    title = "Bedtime reminder",
                    subtitle = "A gentle nudge if security is still off at night.",
                    checked = config.remindMeEnabled,
                    onCheckedChange = { onSavePreferencesOnly(config.copy(remindMeEnabled = it)) },
                )
                if (config.remindMeEnabled) {
                    NestInsetDivider(startInset = 16.dp)
                    NestListRow(
                        title = "Remind me at",
                        showChevron = false,
                        trailing = {
                            Row(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(MaterialTheme.colorScheme.surfaceContainer)
                                    .padding(horizontal = 2.dp, vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                IconButton(
                                    onClick = {
                                        val m = (config.remindMeTimeMinutes - 30 + 1440) % 1440
                                        onSavePreferencesOnly(config.copy(remindMeTimeMinutes = m))
                                    },
                                    modifier = Modifier.size(38.dp),
                                ) {
                                    Icon(
                                        Icons.Rounded.Remove,
                                        contentDescription = "30 minutes earlier",
                                        tint = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                                Text(
                                    text = ScheduleFormatHelper.formatMinutes(config.remindMeTimeMinutes),
                                    style = MaterialTheme.typography.titleSmall.copy(
                                        fontWeight = FontWeight.SemiBold,
                                        fontFeatureSettings = "tnum",
                                    ),
                                    color = MaterialTheme.colorScheme.onSurface,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.width(74.dp),
                                )
                                IconButton(
                                    onClick = {
                                        val m = (config.remindMeTimeMinutes + 30) % 1440
                                        onSavePreferencesOnly(config.copy(remindMeTimeMinutes = m))
                                    },
                                    modifier = Modifier.size(38.dp),
                                ) {
                                    Icon(
                                        Icons.Rounded.Add,
                                        contentDescription = "30 minutes later",
                                        tint = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
                        },
                    )
                }
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "Emergency contacts",
                    subtitle = when (contactCount) {
                        0 -> "Add people to call quickly during an alarm"
                        1 -> "1 person"
                        else -> "$contactCount people"
                    },
                    onClick = { showContacts = true },
                )
                if (!canFullScreen && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    NestInsetDivider(startInset = 16.dp)
                    NestListRow(
                        title = "Show alarms on the lock screen",
                        subtitle = "Allow full-screen alerts so you never miss one.",
                        onClick = {
                            try {
                                context.startActivity(
                                    Intent(
                                        Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT,
                                        Uri.parse("package:${context.packageName}"),
                                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                )
                            } catch (_: Exception) {
                            }
                        },
                    )
                }
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "Send a test alert to this phone",
                    subtitle = "Previews the alarm screen on this phone. Your Nest Guard stays quiet.",
                    showChevron = false,
                    trailing = {
                        Text(
                            text = "Preview",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    },
                    onClick = onTestAlarmAlert,
                )
            }

            // ───────── Home Hub and system ─────────
            NestSectionHeader("Home Hub and system", modifier = Modifier.padding(top = 10.dp))
            NestGroupCard {
                NestListRow(
                    title = "Home Hub connection",
                    subtitle = hubSubtitle,
                    trailing = { NestStatusPill(text = hubStatusLabel, tint = hubTint) },
                    onClick = { showHub = true },
                )
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "Put factory-reset Guard on Wi-Fi (Bluetooth)",
                    subtitle = "Set up Wi-Fi & Weave Fabric over Bluetooth",
                    leading = { RowIcon(Icons.Rounded.Bluetooth, MaterialTheme.colorScheme.primary) },
                    onClick = onOpenGuardWifiSetup,
                )
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "System checkup",
                    subtitle = "Make sure everything is working",
                    onClick = {
                        onRunDiagnostics()
                        showDiagnostics = true
                    },
                )
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "Technical info",
                    subtitle = "Serial number, software and network",
                    onClick = { showTechInfo = true },
                )
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "Restore default alarm options",
                    subtitle = "Reset countdowns, reminders and alerts",
                    showChevron = false,
                    onClick = { showResetConfirm = true },
                )
            }

            Text(
                text = "Nest Guard · version ${BuildConfig.VERSION_NAME}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(top = 14.dp, bottom = 28.dp),
            )
        }
    }

    if (showRename) {
        var name by remember { mutableStateOf(config.homeName) }
        AlertDialog(
            onDismissRequest = { showRename = false },
            containerColor = MaterialTheme.colorScheme.surface,
            shape = RoundedCornerShape(24.dp),
            title = { Text("Name your home") },
            text = {
                NestField(
                    value = name,
                    onValueChange = { name = it },
                    label = "Home name",
                )
            },
            confirmButton = {
                NestTextAction(
                    text = "Save",
                    onClick = {
                        val trimmed = name.trim()
                        if (trimmed.isNotEmpty()) {
                            onSavePreferencesOnly(config.copy(homeName = trimmed))
                        }
                        showRename = false
                    },
                )
            },
            dismissButton = {
                NestTextAction(
                    text = "Cancel",
                    onClick = { showRename = false },
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            },
        )
    }

    if (showContacts) {
        EmergencyContactsSheet(
            contacts = config.emergencyContacts,
            onSave = onSaveEmergencyContacts,
            onDismiss = { showContacts = false },
        )
    }

    if (showHub) {
        HomeHubSheet(
            config = config,
            status = status,
            connectionTestResult = connectionTestResult,
            onSaveConnection = onSaveConnection,
            onTestConnection = onTestConnection,
            onSaveTimezone = onSaveTimezone,
            onDismiss = { showHub = false },
        )
    }

    if (showTechInfo) {
        TechnicalInfoModalSheet(
            homeName = config.homeName,
            status = status,
            onDismiss = { showTechInfo = false },
        )
    }

    if (showDiagnostics) {
        DiagnosticsModalSheet(
            checks = diagnostics,
            running = diagnosticsRunning,
            onRerun = onRunDiagnostics,
            onDismiss = { showDiagnostics = false },
        )
    }

    if (showResetConfirm) {
        AlertDialog(
            onDismissRequest = { showResetConfirm = false },
            containerColor = MaterialTheme.colorScheme.surface,
            shape = RoundedCornerShape(24.dp),
            title = { Text("Restore default alarm options?") },
            text = {
                Text(
                    "Passcode to arm, entry countdown alerts, power alerts, and the bedtime reminder will return to their default settings.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            },
            confirmButton = {
                NestTextAction(
                    text = "Restore",
                    onClick = {
                        onResetAlarmOptions()
                        showResetConfirm = false
                    },
                    color = NestAmber,
                )
            },
            dismissButton = {
                NestTextAction(
                    text = "Cancel",
                    onClick = { showResetConfirm = false },
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            },
        )
    }
}

// ───────────────────────── Emergency contacts ─────────────────────────

@Composable
private fun EmergencyContactsSheet(
    contacts: List<EmergencyContact>,
    onSave: (List<EmergencyContact>) -> Unit,
    onDismiss: () -> Unit,
) {
    var newName by remember { mutableStateOf("") }
    var newPhone by remember { mutableStateOf("") }
    NestBottomSheet(
        onDismiss = onDismiss,
        title = "Emergency contacts",
        subtitle = "Shown on the alarm screen so you can call someone with one tap.",
    ) {
        if (contacts.isNotEmpty()) {
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                contacts.forEachIndexed { i, c ->
                    if (i > 0) NestInsetDivider(startInset = 70.dp)
                    NestListRow(
                        title = c.name,
                        subtitle = c.phone,
                        leading = { NestAvatar(name = c.name, size = 40.dp) },
                        showChevron = false,
                        trailing = {
                            IconButton(
                                onClick = { onSave(contacts.filterNot { it.id == c.id }) },
                                modifier = Modifier.size(44.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.DeleteOutline,
                                    contentDescription = "Remove ${c.name}",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        },
                    )
                }
            }
            Spacer(Modifier.height(20.dp))
        }
        Text(
            text = "Add someone",
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(10.dp))
        NestField(value = newName, onValueChange = { newName = it }, label = "Name")
        Spacer(Modifier.height(10.dp))
        NestField(
            value = newPhone,
            onValueChange = { newPhone = it },
            label = "Phone number",
            keyboardType = KeyboardType.Phone,
        )
        Spacer(Modifier.height(16.dp))
        NestPrimaryButton(
            text = "Add contact",
            enabled = newName.isNotBlank() && newPhone.isNotBlank(),
            onClick = {
                val added = EmergencyContact(
                    id = "c_${System.currentTimeMillis()}",
                    name = newName.trim(),
                    phone = newPhone.trim(),
                )
                onSave(contacts + added)
                newName = ""
                newPhone = ""
            },
        )
    }
}

// ───────────────────────── Home Hub connection ─────────────────────────

private data class ZonePreset(val id: String, val title: String)

private val zonePresets = listOf(
    ZonePreset("Asia/Amman", "Amman"),
    ZonePreset("Asia/Dubai", "Dubai"),
    ZonePreset("Europe/London", "London"),
    ZonePreset("Europe/Paris", "Paris"),
    ZonePreset("America/New_York", "New York"),
    ZonePreset("America/Los_Angeles", "Los Angeles"),
)

private fun zoneOffsetMinutes(id: String): Int =
    TimeZone.getTimeZone(id).getOffset(System.currentTimeMillis()) / 60_000

private fun gmtLabel(offsetMinutes: Int): String {
    val sign = if (offsetMinutes >= 0) "+" else "-"
    val a = abs(offsetMinutes)
    val h = a / 60
    val m = a % 60
    return if (m == 0) "GMT$sign$h" else "GMT$sign$h:${m.toString().padStart(2, '0')}"
}

private fun friendlyZoneName(id: String): String = id.substringAfterLast('/').replace('_', ' ')

@Composable
private fun HomeHubSheet(
    config: ServerConfig,
    status: GuardStatus,
    connectionTestResult: String?,
    onSaveConnection: (ServerConfig) -> Unit,
    onTestConnection: (ServerConfig) -> Unit,
    onSaveTimezone: (String, Int) -> Unit,
    onDismiss: () -> Unit,
) {
    var url by remember { mutableStateOf(config.baseUrl) }
    var key by remember { mutableStateOf(config.apiToken) }
    var reveal by remember { mutableStateOf(false) }
    var zonesOpen by remember { mutableStateOf(false) }
    var qrError by remember { mutableStateOf<String?>(null) }

    val launchQrScanner = rememberPairingQrScanner(
        onParsed = { payload ->
            qrError = null
            url = payload.baseUrl
            key = payload.apiToken
            onSaveConnection(
                config.copy(
                    baseUrl = payload.baseUrl,
                    apiToken = payload.apiToken,
                    homeName = payload.homeName.ifBlank { config.homeName },
                ),
            )
        },
        onError = { msg -> qrError = msg },
    )

    val canSubmit = url.isNotBlank() && key.isNotBlank()
    fun candidate(): ServerConfig = config.copy(baseUrl = url.trim(), apiToken = key.trim())

    val result = connectionTestResult.orEmpty()
    val resultText: String?
    val resultTint: Color
    when {
        result.startsWith("Connected") -> {
            val detail = result
                .removePrefix("Connected")
                .trimStart(' ', '•', '·', '-')
                .replace(Regex("\\s*\\(\\d+\\s*ms\\)"), "")
                .trim()
            resultText = if (detail.isEmpty()) "Connected" else "Connected · $detail"
            resultTint = if (detail.contains("offline", ignoreCase = true)) NestAmber else NestSage
        }
        result.startsWith("Saved") -> {
            resultText = result
            resultTint = MaterialTheme.colorScheme.primary
        }
        result.startsWith("Failed") -> {
            resultText = "Couldn't connect. Check the server address and access key, then try again."
            resultTint = NestCrimson
        }
        else -> {
            resultText = null
            resultTint = MaterialTheme.colorScheme.primary
        }
    }

    val phoneZone = TimeZone.getDefault()
    val phoneZoneId = phoneZone.id
    val phoneOffset = phoneZone.getOffset(System.currentTimeMillis()) / 60_000
    val guardZoneId = status.settings.timezoneName
    val guardZoneLabel = "${friendlyZoneName(guardZoneId)} · ${gmtLabel(status.settings.utcOffsetMinutes)}"

    NestBottomSheet(
        onDismiss = onDismiss,
        title = "Home Hub connection",
        subtitle = "The link between this app and your Nest Guard at home.",
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            when {
                !config.isConfigured -> NestStatusPill("Needs setup", NestAmber)
                status.online -> NestStatusPill("Connected", NestSage)
                else -> NestStatusPill("Waiting for your Nest Guard", NestAmber)
            }
        }
        Spacer(Modifier.height(14.dp))

        NestPrimaryButton(
            text = "Scan server QR code",
            onClick = launchQrScanner,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = "Printed by setup.sh or shown in your server's /setup web portal.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (qrError != null) {
            Spacer(Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(nestTint(NestCrimson))
                    .padding(horizontal = 14.dp, vertical = 10.dp),
            ) {
                Text(
                    text = qrError.orEmpty(),
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = NestCrimson,
                )
            }
        }
        Spacer(Modifier.height(16.dp))

        NestField(
            value = url,
            onValueChange = { url = it },
            label = "Server address",
            keyboardType = KeyboardType.Uri,
        )
        Spacer(Modifier.height(12.dp))
        NestField(
            value = key,
            onValueChange = { key = it },
            label = "Access key",
            keyboardType = KeyboardType.Password,
            visualTransformation = if (reveal) VisualTransformation.None else PasswordVisualTransformation(),
            trailing = {
                IconButton(onClick = { reveal = !reveal }) {
                    Icon(
                        imageVector = if (reveal) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = if (reveal) "Hide access key" else "Show access key",
                    )
                }
            },
        )

        if (resultText != null) {
            Spacer(Modifier.height(14.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(nestTint(resultTint))
                    .padding(horizontal = 14.dp, vertical = 11.dp),
            ) {
                Text(
                    text = resultText,
                    style = MaterialTheme.typography.bodyMedium,
                    color = resultTint,
                )
            }
        }

        Spacer(Modifier.height(20.dp))
        NestPrimaryButton(
            text = "Save and connect",
            enabled = canSubmit,
            onClick = { onSaveConnection(candidate()) },
        )
        Spacer(Modifier.height(10.dp))
        NestSecondaryButton(
            text = "Test connection",
            enabled = canSubmit,
            onClick = { onTestConnection(candidate()) },
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 4.dp),
            horizontalArrangement = Arrangement.Center,
        ) {
            NestTextAction(
                text = "Restore built-in defaults",
                onClick = {
                    url = ServerConfig.DEFAULT_URL
                    key = ServerConfig.DEFAULT_TOKEN
                },
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Spacer(Modifier.height(14.dp))
        Text(
            text = "Time zone",
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 4.dp),
        )
        Spacer(Modifier.height(8.dp))
        NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
            NestListRow(
                title = "Nest Guard time zone",
                subtitle = guardZoneLabel,
                showChevron = false,
                trailing = {
                    Icon(
                        imageVector = if (zonesOpen) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (zonesOpen) "Hide time zones" else "Choose time zone",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                },
                onClick = { zonesOpen = !zonesOpen },
            )
            if (zonesOpen) {
                NestInsetDivider(startInset = 16.dp)
                NestListRow(
                    title = "Use this phone's time zone",
                    subtitle = "${friendlyZoneName(phoneZoneId)} · ${gmtLabel(phoneOffset)}",
                    showChevron = false,
                    trailing = {
                        if (guardZoneId == phoneZoneId) {
                            Icon(Icons.Rounded.Check, contentDescription = "Selected", tint = MaterialTheme.colorScheme.primary)
                        }
                    },
                    onClick = { onSaveTimezone(phoneZoneId, phoneOffset) },
                )
                zonePresets.forEach { zone ->
                    NestInsetDivider(startInset = 16.dp)
                    val offset = zoneOffsetMinutes(zone.id)
                    NestListRow(
                        title = zone.title,
                        subtitle = gmtLabel(offset),
                        showChevron = false,
                        trailing = {
                            if (guardZoneId == zone.id) {
                                Icon(Icons.Rounded.Check, contentDescription = "Selected", tint = MaterialTheme.colorScheme.primary)
                            }
                        },
                        onClick = { onSaveTimezone(zone.id, offset) },
                    )
                }
            }
        }
    }
}

// ───────────────────────── small building blocks ─────────────────────────

@Composable
private fun RowIcon(icon: ImageVector, tint: Color) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(nestTint(tint)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(imageVector = icon, contentDescription = null, tint = tint, modifier = Modifier.size(20.dp))
    }
}

@Composable
private fun NestField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    keyboardType: KeyboardType = KeyboardType.Text,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    trailing: (@Composable () -> Unit)? = null,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        shape = RoundedCornerShape(16.dp),
        visualTransformation = visualTransformation,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        trailingIcon = trailing,
        modifier = modifier.fillMaxWidth(),
    )
}
