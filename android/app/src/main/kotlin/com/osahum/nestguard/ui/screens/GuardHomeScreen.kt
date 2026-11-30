package com.osahum.nestguard.ui.screens

import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.BatteryStd
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.data.PairingQrPayload
import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.ArmState
import com.osahum.nestguard.model.CountdownHelper
import com.osahum.nestguard.model.DetectChime
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.EmergencyContact
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.ui.components.EmergencyPanicModalSheet
import com.osahum.nestguard.ui.components.NestDetectArtwork
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestGuardArtwork
import com.osahum.nestguard.ui.components.NestGuardDial
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestSecondaryButton
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestSegmentedControl
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.armModeColor
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.components.rememberPairingQrScanner
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestStone
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

@Composable
fun GuardHomeScreen(
    homeName: String,
    status: GuardStatus,
    pendingArmMode: ArmMode? = null,
    latestEvent: GuardEvent?,
    nowMs: Long,
    sseConnected: Boolean,
    isConfigured: Boolean,
    commandBusy: Boolean,
    bannerMessage: String?,
    onSelectMode: (ArmMode) -> Unit,
    onOpenHistory: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenGuardWifiSetup: () -> Unit = {},
    onScanPairingQr: (PairingQrPayload) -> Unit = {},
    onOpenAlarmScreen: () -> Unit,
    onOpenHealthAlerts: () -> Unit = {},
    onOpenAlarmOptions: () -> Unit = {},
    onOpenGuardDevice: () -> Unit = {},
    onOpenDetectDevice: (String) -> Unit = {},
    onOpenAddDetect: () -> Unit = {},
    onTriggerPanic: () -> Unit = {},
    onEndPanic: () -> Unit = {},
    emergencyContacts: List<EmergencyContact> = emptyList(),
    recentEvents: List<GuardEvent> = emptyList(),
    modifier: Modifier = Modifier,
) {
    var showEmergency by remember { mutableStateOf(false) }
    var qrError by remember { mutableStateOf<String?>(null) }
    val launchQrScanner = rememberPairingQrScanner(
        onParsed = { payload ->
            qrError = null
            onScanPairingQr(payload)
        },
        onError = { msg -> qrError = msg },
    )

    val effectiveAlarm = status.effectiveAlarmState
    val isAlarming = effectiveAlarm == AlarmState.ALARMING
    val isPrealarm = effectiveAlarm == AlarmState.PREALARMING
    val isArming = status.armState == ArmState.ARMING
    val isCountdown = isPrealarm || isArming
    val reachable = isConfigured && status.online

    val countdownTotal = when {
        effectiveAlarm == AlarmState.PREALARMING -> status.prealarmDurationSec
        status.armState == ArmState.ARMING -> status.exitAllowanceSec
        else -> 60
    }
    val countdownRemaining = when {
        effectiveAlarm == AlarmState.PREALARMING ->
            CountdownHelper.remainingSeconds(status.prealarmEndTimeMs, nowMs, status.prealarmDurationSec)
        status.armState == ArmState.ARMING ->
            CountdownHelper.remainingSeconds(status.expectedArmTimeMs, nowMs, status.exitAllowanceSec)
        else -> 0
    }

    val panicActive = status.panicState != AlarmState.NOT_ALARMING
    val selectedMode = pendingArmMode ?: status.armMode
    val isArmed = status.armMode != ArmMode.DISARMED

    // ── Atmosphere ──
    val dark = nestIsDark()
    val washTarget = when {
        !isConfigured || !status.online -> NestStone.copy(alpha = if (dark) 0.14f else 0.10f)
        isAlarming -> NestCrimson.copy(alpha = if (dark) 0.30f else 0.22f)
        isCountdown -> NestAmber.copy(alpha = if (dark) 0.26f else 0.20f)
        selectedMode == ArmMode.HOME_AND_GUARDING -> NestHome.copy(alpha = if (dark) 0.24f else 0.16f)
        selectedMode == ArmMode.AWAY_AND_GUARDING -> NestAway.copy(alpha = if (dark) 0.24f else 0.16f)
        else -> Color(0xFFB8A98F).copy(alpha = if (dark) 0.10f else 0.24f)
    }
    val wash by animateColorAsState(washTarget, animationSpec = tween(700), label = "homeWash")

    // ── Status line ──
    val statusText: String
    val statusDot: Color
    when {
        !isConfigured -> {
            statusText = "Set up your Home Hub in Settings"
            statusDot = NestAmber
        }
        !status.online -> {
            statusText = "Can't reach Nest Guard"
            statusDot = NestCrimson
        }
        isAlarming -> {
            statusText = "Alarm is sounding"
            statusDot = NestCrimson
        }
        pendingArmMode != null -> {
            statusText = "Updating…"
            statusDot = NestStone
        }
        isPrealarm -> {
            statusText = "Entry countdown"
            statusDot = NestAmber
        }
        isArming -> {
            statusText = "Getting ready"
            statusDot = NestAmber
        }
        !sseConnected -> {
            statusText = "Reconnecting…"
            statusDot = NestAmber
        }
        status.armMode == ArmMode.HOME_AND_GUARDING -> {
            statusText = "Protected"
            statusDot = NestHome
        }
        status.armMode == ArmMode.AWAY_AND_GUARDING -> {
            statusText = "Watching your home"
            statusDot = NestAway
        }
        else -> {
            statusText = "Security is off"
            statusDot = NestStone
        }
    }
    val animatedDot by animateColorAsState(statusDot, label = "statusDot")

    // ── Attention banner ──
    val attention: BannerSpec? = when {
        !isConfigured -> BannerSpec(
            icon = Icons.Rounded.Settings,
            accent = NestAmber,
            text = "Finish setting up your Home Hub to get started.",
            onClick = onOpenSettings,
        )
        isAlarming -> BannerSpec(
            icon = Icons.Rounded.NotificationsActive,
            accent = NestCrimson,
            text = "Alarm is sounding. Tap to open it.",
            onClick = onOpenAlarmScreen,
        )
        isPrealarm -> BannerSpec(
            icon = Icons.Rounded.Timer,
            accent = NestAmber,
            text = "Someone came in. Tap to see the countdown.",
            onClick = onOpenAlarmScreen,
        )
        status.tamperState == "TAMPERED" -> BannerSpec(
            icon = Icons.Rounded.GppMaybe,
            accent = NestCrimson,
            text = "Nest Guard was moved or opened.",
            onClick = onOpenHealthAlerts,
        )
        !status.online -> BannerSpec(
            icon = Icons.Rounded.WifiOff,
            accent = NestAmber,
            text = "Can't reach Nest Guard. We'll keep trying.",
            onClick = null,
        )
        !status.power.acPresent -> BannerSpec(
            icon = Icons.Rounded.BatteryStd,
            accent = NestAmber,
            text = "Power is out. Nest Guard is running on its battery.",
            onClick = onOpenHealthAlerts,
        )
        status.blockingIssues.isNotEmpty() -> BannerSpec(
            icon = Icons.Rounded.WarningAmber,
            accent = NestAmber,
            text = "Something needs a look before Guard can turn on.",
            onClick = onOpenHealthAlerts,
        )
        status.power.batteryHealth in listOf("LOW", "VERY_LOW") -> BannerSpec(
            icon = Icons.Rounded.BatteryStd,
            accent = NestAmber,
            text = "Nest Guard's backup battery is low.",
            onClick = onOpenHealthAlerts,
        )
        status.healthAlerts.isNotEmpty() -> BannerSpec(
            icon = Icons.Rounded.WarningAmber,
            accent = NestAmber,
            text = if (status.healthAlerts.size == 1) {
                friendlyAlertText(status.healthAlerts.first().title)
            } else {
                "${status.healthAlerts.size} things need your attention."
            },
            onClick = onOpenHealthAlerts,
        )
        else -> null
    }
    val messageBanner: BannerSpec? = bannerMessage?.takeIf { it.isNotBlank() }?.let {
        BannerSpec(
            icon = Icons.Rounded.GppMaybe,
            accent = NestAway,
            text = it,
            onClick = null,
        )
    }

    val caption = captionFor(
        isConfigured = isConfigured,
        online = status.online,
        isAlarming = isAlarming,
        isPrealarm = isPrealarm,
        isArming = isArming,
        pendingArmMode = pendingArmMode,
        armMode = status.armMode,
    )

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState()),
    ) {
        // ── Atmosphere + header + hero ──
        Box(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .background(Brush.verticalGradient(listOf(wash, wash.copy(alpha = 0f)))),
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .animateContentSize(),
            ) {
                // Header
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 20.dp, end = 16.dp, top = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = homeName,
                            style = MaterialTheme.typography.headlineMedium,
                            color = MaterialTheme.colorScheme.onBackground,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(Modifier.height(2.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(animatedDot),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = statusText,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    Spacer(Modifier.width(12.dp))
                    val emergencyAlarming = isAlarming || panicActive
                    val quietContainer = if (dark) {
                        MaterialTheme.colorScheme.surface.copy(alpha = 0.80f)
                    } else {
                        MaterialTheme.colorScheme.surface.copy(alpha = 0.84f)
                    }
                    val quietBorder = if (dark) {
                        Color.White.copy(alpha = 0.08f)
                    } else {
                        Color.White.copy(alpha = 0.72f)
                    }
                    val emergencyContainer by animateColorAsState(
                        if (emergencyAlarming) NestCrimson else quietContainer,
                        label = "emergencyContainer",
                    )
                    val emergencyTint by animateColorAsState(
                        if (emergencyAlarming) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                        label = "emergencyTint",
                    )
                    QuietIconButton(
                        icon = if (emergencyAlarming) Icons.Rounded.Warning else Icons.Outlined.Shield,
                        contentDescription = "Emergency",
                        container = emergencyContainer,
                        tint = emergencyTint,
                        borderColor = if (emergencyAlarming) Color.Transparent else quietBorder,
                        onClick = { showEmergency = true },
                    )
                    Spacer(Modifier.width(8.dp))
                    QuietIconButton(
                        icon = Icons.Rounded.Add,
                        contentDescription = "Add a Nest Detect",
                        container = quietContainer,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        borderColor = quietBorder,
                        onClick = onOpenAddDetect,
                    )
                }

                // Attention banners (only when something needs a look)
                if (!isConfigured) {
                    Spacer(Modifier.height(14.dp))
                    NestGroupCard(modifier = Modifier.padding(horizontal = 16.dp)) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 18.dp, vertical = 18.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(
                                text = "Connect your Home Hub",
                                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                                color = MaterialTheme.colorScheme.onSurface,
                                textAlign = TextAlign.Center,
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "Scan the QR code printed by setup.sh or open your server's /setup web page to connect automatically.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )
                            if (qrError != null) {
                                Spacer(Modifier.height(10.dp))
                                Text(
                                    text = qrError.orEmpty(),
                                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                                    color = NestCrimson,
                                    textAlign = TextAlign.Center,
                                )
                            }
                            Spacer(Modifier.height(14.dp))
                            NestPrimaryButton(
                                text = "Scan server QR code",
                                onClick = launchQrScanner,
                            )
                            Spacer(Modifier.height(10.dp))
                            NestSecondaryButton(
                                text = "Put factory-reset Guard on Wi-Fi (Bluetooth)",
                                onClick = onOpenGuardWifiSetup,
                            )
                            Spacer(Modifier.height(6.dp))
                            NestTextAction(
                                text = "Enter manually in Settings",
                                onClick = onOpenSettings,
                            )
                        }
                    }
                } else if (attention != null) {
                    Spacer(Modifier.height(12.dp))
                    AttentionBanner(spec = attention, modifier = Modifier.padding(horizontal = 16.dp))
                }
                if (messageBanner != null) {
                    Spacer(Modifier.height(8.dp))
                    AttentionBanner(spec = messageBanner, modifier = Modifier.padding(horizontal = 16.dp))
                }

                // Hero dial
                Spacer(Modifier.height(12.dp))
                val dialModifier = if (isAlarming || isPrealarm) {
                    Modifier.clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        role = Role.Button,
                        onClick = onOpenAlarmScreen,
                    )
                } else {
                    Modifier
                }
                Box(
                    modifier = Modifier.fillMaxWidth(),
                    contentAlignment = Alignment.Center,
                ) {
                    NestGuardDial(
                        online = reachable,
                        armMode = status.armMode,
                        armState = status.armState,
                        alarmState = effectiveAlarm,
                        countdownRemainingSec = countdownRemaining,
                        countdownTotalSec = countdownTotal,
                        hasBlockingIssues = status.blockingIssues.isNotEmpty(),
                        pendingArmMode = pendingArmMode,
                        modifier = dialModifier,
                    )
                }

                // Mode dock
                Spacer(Modifier.height(18.dp))
                NestSegmentedControl(
                    options = listOf(ArmMode.DISARMED, ArmMode.HOME_AND_GUARDING, ArmMode.AWAY_AND_GUARDING),
                    selected = selectedMode,
                    label = { modeLabel(it) },
                    onSelect = onSelectMode,
                    modifier = Modifier
                        .padding(horizontal = 20.dp)
                        .alpha(if (isConfigured) 1f else 0.5f),
                    enabled = isConfigured && !commandBusy,
                    height = 52.dp,
                    iconFor = { modeIcon(it) },
                    accentFor = { armModeColor(it) },
                )
                Spacer(Modifier.height(10.dp))
                Crossfade(
                    targetState = caption,
                    label = "modeCaption",
                    modifier = Modifier.fillMaxWidth(),
                ) { text ->
                    Text(
                        text = text,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 28.dp),
                    )
                }
                Spacer(Modifier.height(16.dp))
            }
        }

        // ── Devices ──
        Column(modifier = Modifier.padding(horizontal = 16.dp)) {
            val deviceCount = 1 + status.detects.size
            NestSectionHeader(
                title = "Your devices",
                trailing = {
                    Text(
                        text = if (deviceCount == 1) "1 device" else "$deviceCount devices",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(end = 6.dp),
                    )
                },
            )
            Spacer(Modifier.height(8.dp))
            NestGroupCard {
                val guardRoom = status.device.guardRoom.takeIf { it.isNotBlank() }
                val guardLabel = status.device.guardLabel.ifBlank { "Nest Guard" }
                val powerText = when {
                    !status.online -> "Offline"
                    !status.power.acPresent -> "On battery" + (status.power.batteryPct?.let { " $it%" } ?: "")
                    else -> "Plugged in"
                }
                val guardAccent = when {
                    !status.online -> null
                    isAlarming -> NestCrimson
                    isCountdown || status.blockingIssues.isNotEmpty() -> NestAmber
                    status.armMode == ArmMode.DISARMED -> null
                    else -> armModeColor(status.armMode)
                }
                val guardPill: Pair<String, Color>? = when {
                    !status.online -> "Offline" to NestStone
                    status.tamperState == "TAMPERED" -> "Moved" to NestCrimson
                    status.power.batteryHealth in listOf("LOW", "VERY_LOW") -> "Low battery" to NestAmber
                    status.blockingIssues.isNotEmpty() -> "Needs attention" to NestAmber
                    else -> null
                }
                val guardTrailing: (@Composable () -> Unit)? = if (guardPill != null) {
                    { NestStatusPill(text = guardPill.first, tint = guardPill.second) }
                } else {
                    null
                }
                NestListRow(
                    title = guardLabel,
                    subtitle = listOfNotNull(guardRoom, powerText).joinToString(" • "),
                    leading = {
                        NestGuardArtwork(
                            size = 52.dp,
                            accentColor = guardAccent,
                            isOffline = !status.online,
                        )
                    },
                    trailing = guardTrailing,
                    onClick = onOpenGuardDevice,
                )

                if (status.detects.isEmpty()) {
                    NestInsetDivider(startInset = 82.dp)
                    NestListRow(
                        title = "Add a Nest Detect",
                        subtitle = "Keep an eye on a door, window or room",
                        leading = {
                            Box(
                                modifier = Modifier
                                    .size(52.dp)
                                    .clip(CircleShape)
                                    .background(nestTint(MaterialTheme.colorScheme.primary)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Add,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(22.dp),
                                )
                            }
                        },
                        onClick = onOpenAddDetect,
                    )
                } else {
                    status.detects.forEach { detect ->
                        NestInsetDivider(startInset = 82.dp)
                        DetectRow(
                            detect = detect,
                            armMode = status.armMode,
                            onClick = { onOpenDetectDevice(detect.nodeId) },
                        )
                    }
                }
            }

            // ── Recent activity ──
            NestSectionHeader(
                title = "Recent activity",
                modifier = Modifier.padding(top = 12.dp),
                trailing = { NestTextAction(text = "See all", onClick = onOpenHistory) },
            )
            Spacer(Modifier.height(4.dp))
            val events = recentEvents.ifEmpty { listOfNotNull(latestEvent) }.take(3)
            NestGroupCard(onClick = onOpenHistory) {
                if (events.isEmpty()) {
                    Text(
                        text = "Nothing to report yet. Activity will show up here.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 22.dp),
                    )
                } else {
                    events.forEachIndexed { index, event ->
                        if (index > 0) NestInsetDivider(startInset = 58.dp)
                        ActivityRow(event = event, nowMs = nowMs)
                    }
                }
            }
        }

        Spacer(Modifier.height(24.dp))
    }

    if (showEmergency) {
        EmergencyPanicModalSheet(
            isAlarming = panicActive,
            contacts = emergencyContacts,
            commandBusy = commandBusy,
            onTriggerPanic = onTriggerPanic,
            onEndPanic = {
                onEndPanic()
                showEmergency = false
            },
            onDismiss = { showEmergency = false },
        )
    }
}

// ───────────────────────── pieces ─────────────────────────

private data class BannerSpec(
    val icon: ImageVector,
    val accent: Color,
    val text: String,
    val onClick: (() -> Unit)?,
)

@Composable
private fun QuietIconButton(
    icon: ImageVector,
    contentDescription: String,
    container: Color,
    tint: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    borderColor: Color = Color.Transparent,
) {
    Box(
        modifier = modifier
            .size(42.dp)
            .clip(CircleShape)
            .background(container)
            .then(
                if (borderColor != Color.Transparent) {
                    Modifier.border(1.dp, borderColor, CircleShape)
                } else {
                    Modifier
                },
            )
            .clickable(role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = tint,
            modifier = Modifier.size(21.dp),
        )
    }
}

@Composable
private fun AttentionBanner(spec: BannerSpec, modifier: Modifier = Modifier) {
    val dark = nestIsDark()
    val shape = RoundedCornerShape(18.dp)
    val base = modifier
        .fillMaxWidth()
        .clip(shape)
        .background(nestTint(spec.accent))
        .border(
            width = 1.dp,
            color = spec.accent.copy(alpha = if (dark) 0.28f else 0.20f),
            shape = shape,
        )
    val clickable = if (spec.onClick != null) base.clickable(role = Role.Button, onClick = spec.onClick) else base
    Row(
        modifier = clickable.padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(34.dp)
                .clip(CircleShape)
                .background(spec.accent.copy(alpha = if (dark) 0.22f else 0.14f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = spec.icon,
                contentDescription = null,
                tint = spec.accent,
                modifier = Modifier.size(19.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Text(
            text = spec.text,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        if (spec.onClick != null) {
            Spacer(Modifier.width(6.dp))
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = null,
                tint = spec.accent,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

@Composable
private fun DetectRow(detect: DetectSensor, armMode: ArmMode, onClick: () -> Unit) {
    val wall = detect.placementEnum == DetectPlacement.WALL
    val isOpen = !wall && detect.openCloseState == "OPEN"
    val tampered = detect.tamperState == "TAMPERED"
    val batteryIssue = detect.hasBatteryIssue
    val motionArmed = (armMode == ArmMode.AWAY_AND_GUARDING && detect.awayEnabled) ||
        (armMode == ArmMode.HOME_AND_GUARDING && detect.homeEnabled)
    val title = detect.fixtureLabel.ifBlank { detect.whereLabel }.ifBlank { "Nest Detect" }

    val stateText = when {
        !detect.online -> "Offline"
        tampered -> "Moved or opened"
        wall -> when {
            !detect.motionDetected -> "All quiet"
            motionArmed -> "Motion detected"
            else -> "Recent movement"
        }
        isOpen -> "Open right now"
        detect.openCloseState == "CLOSED" -> "Closed"
        else -> "Ready"
    }
    val pill: Pair<String, Color>? = when {
        !detect.online -> null
        tampered -> "Moved" to NestCrimson
        detect.isBatteryCritical -> "Replace battery" to NestCrimson
        detect.isBatteryDegraded -> "Aging battery" to NestAmber
        batteryIssue -> "Low battery" to NestAmber
        isOpen -> "Open" to NestAmber
        wall && detect.motionDetected && motionArmed -> "Motion" to NestAmber
        else -> null
    }
    val chimeHint = if (pill == null && detect.online && !wall && detect.chimeEnum != DetectChime.OFF) "Chime on" else null
    val subtitle = listOfNotNull(
        detect.whereLabel.takeIf { it.isNotBlank() && !it.equals(title, ignoreCase = true) },
        stateText,
        chimeHint,
    ).joinToString(" • ")

    val detectTrailing: (@Composable () -> Unit)? = if (pill != null) {
        { NestStatusPill(text = pill.first, tint = pill.second) }
    } else {
        null
    }
    NestListRow(
        title = title,
        subtitle = subtitle,
        leading = {
            NestDetectArtwork(
                size = 52.dp,
                placement = detect.placement,
                isOpen = isOpen || (wall && detect.motionDetected && motionArmed),
                isOffline = !detect.online,
            )
        },
        trailing = detectTrailing,
        onClick = onClick,
    )
}

@Composable
private fun ActivityRow(event: GuardEvent, nowMs: Long) {
    val title = friendlyEventTitle(event)
    val subtitle = friendlyEventSubtitle(event)
    val time = formatRelativeTime(event.tsMs, nowMs)
    val accent = eventColor(event)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(28.dp)
                .clip(CircleShape)
                .background(nestTint(accent)),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(accent),
            )
        }
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle.isNotBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (time.isNotBlank()) {
            Spacer(Modifier.width(10.dp))
            Text(
                text = time,
                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
            )
        }
    }
}

// ───────────────────────── helpers ─────────────────────────

private fun modeLabel(mode: ArmMode): String = when (mode) {
    ArmMode.DISARMED -> "Off"
    ArmMode.HOME_AND_GUARDING -> "Home"
    ArmMode.AWAY_AND_GUARDING -> "Away"
}

private fun modeIcon(mode: ArmMode): ImageVector = when (mode) {
    ArmMode.DISARMED -> Icons.Rounded.LockOpen
    ArmMode.HOME_AND_GUARDING -> Icons.Rounded.Home
    ArmMode.AWAY_AND_GUARDING -> Icons.Rounded.Lock
}

private fun captionFor(
    isConfigured: Boolean,
    online: Boolean,
    isAlarming: Boolean,
    isPrealarm: Boolean,
    isArming: Boolean,
    pendingArmMode: ArmMode?,
    armMode: ArmMode,
): String = when {
    !isConfigured -> "Connect your Home Hub to start protecting your home"
    !online -> "Nest Guard isn't responding right now"
    isAlarming -> "Open the alarm to silence it"
    pendingArmMode != null -> when (pendingArmMode) {
        ArmMode.DISARMED -> "Turning security off…"
        ArmMode.HOME_AND_GUARDING -> "Switching to Home…"
        ArmMode.AWAY_AND_GUARDING -> "Switching to Away…"
    }
    isPrealarm -> "Enter your passcode to turn it off"
    isArming -> "Leave now – Guard is getting ready"
    else -> when (armMode) {
        ArmMode.DISARMED -> "Alarm is off • Open chime still works"
        ArmMode.HOME_AND_GUARDING -> "Watching doors and windows"
        ArmMode.AWAY_AND_GUARDING -> "Watching doors, windows and indoor motion"
    }
}

private fun friendlyAlertText(title: String): String {
    val clean = title.trim()
    if (clean.isBlank() || clean.contains("Guard Notice", ignoreCase = true) || clean.contains("(Code", ignoreCase = true)) {
        return "Something needs your attention."
    }
    return if (clean.endsWith(".") || clean.endsWith("!") || clean.endsWith("?")) clean else "$clean."
}

private val codeSuffix = Regex("\\s*\\(Code[^)]*\\)")

private fun friendlyEventTitle(event: GuardEvent): String {
    val raw = event.title.trim()
    val technical = raw.contains("Guard Notice", ignoreCase = true) || raw.contains("(Code", ignoreCase = true)
    if (raw.isNotBlank() && !technical) return raw
    return when (event.kind) {
        "ALARM" -> "Alarm went off"
        "PANIC" -> "Emergency alarm"
        "TAMPER" -> "Nest Guard was moved"
        "PREALARM" -> "Entry countdown started"
        "POWER_OUT" -> "Power went out"
        "BATTERY_DEGRADED" -> "Battery aging"
        "ARMED_HOME" -> "Home is guarded"
        "ARMED_AWAY" -> "Away is guarded"
        "DISARMED" -> "Security turned off"
        else -> {
            val stripped = raw.replace("Guard Notice", "", ignoreCase = true).replace(codeSuffix, "").trim(' ', ':', '-', '–')
            stripped.ifBlank { "Something needed attention" }
        }
    }
}

private fun friendlyEventSubtitle(event: GuardEvent): String {
    val raw = event.subtitle.replace(codeSuffix, "").replace("Guard Notice", "", ignoreCase = true).trim(' ', ':', '-', '–')
    return if (raw.contains("Code ", ignoreCase = true)) "" else raw
}

private fun eventColor(event: GuardEvent): Color {
    val severity = event.severity.lowercase(Locale.US)
    return when {
        event.kind in listOf("ALARM", "TAMPER", "PANIC") ||
            severity in listOf("critical", "alarm", "error", "danger") -> NestCrimson
        event.kind in listOf("PREALARM", "POWER_OUT", "BATTERY_DEGRADED") || severity == "warning" -> NestAmber
        event.kind == "ARMED_HOME" -> NestHome
        event.kind == "ARMED_AWAY" -> NestAway
        else -> NestStone
    }
}

private fun formatRelativeTime(tsMs: Long, nowMs: Long): String {
    if (tsMs <= 0L) return ""
    val diff = nowMs - tsMs
    if (diff < 60_000L) return "Just now"
    if (diff < 3_600_000L) return "${diff / 60_000L} min ago"
    val event = Calendar.getInstance().apply { timeInMillis = tsMs }
    val today = Calendar.getInstance().apply { timeInMillis = nowMs }
    val sameDay = event.get(Calendar.YEAR) == today.get(Calendar.YEAR) &&
        event.get(Calendar.DAY_OF_YEAR) == today.get(Calendar.DAY_OF_YEAR)
    if (sameDay) return SimpleDateFormat("h:mm a", Locale.US).format(Date(tsMs))
    val yesterday = (today.clone() as Calendar).apply { add(Calendar.DAY_OF_YEAR, -1) }
    val isYesterday = event.get(Calendar.YEAR) == yesterday.get(Calendar.YEAR) &&
        event.get(Calendar.DAY_OF_YEAR) == yesterday.get(Calendar.DAY_OF_YEAR)
    return if (isYesterday) "Yesterday" else SimpleDateFormat("MMM d", Locale.US).format(Date(tsMs))
}
