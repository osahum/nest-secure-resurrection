package com.osahum.nestguard.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Sensors
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.ArmState
import com.osahum.nestguard.model.DetectChime
import com.osahum.nestguard.model.DetectPathlight
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.DetectSettingsUpdate
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.PredefinedRooms
import com.osahum.nestguard.ui.DetectCalibrationPolicy
import com.osahum.nestguard.ui.DetectCalibrationState
import com.osahum.nestguard.ui.components.DetectCalibrationSheet
import com.osahum.nestguard.ui.components.NestBottomSheet
import com.osahum.nestguard.ui.components.NestChoiceRow
import com.osahum.nestguard.ui.components.NestDetectArtwork
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestScreen
import com.osahum.nestguard.ui.components.NestSecondaryButton
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestToggleRow
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestStone
import java.util.Locale

private enum class DetectSheet { NAME, ROOM, PLACEMENT, TEST }

private fun placementWord(p: DetectPlacement): String = when (p) {
    DetectPlacement.DOOR -> "Door"
    DetectPlacement.WINDOW -> "Window"
    DetectPlacement.WALL -> "Wall"
}

private fun prettyUtc(raw: String?): String {
    if (raw.isNullOrBlank()) return "Not yet"
    val cleaned = raw.replace('T', ' ').substringBefore('.').removeSuffix("Z").trim()
    return "$cleaned UTC"
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DetectDeviceScreen(
    detect: DetectSensor,
    guardStatus: GuardStatus,
    events: List<GuardEvent> = emptyList(),
    saving: Boolean = false,
    testBusy: Boolean = false,
    onBack: () -> Unit,
    onUpdateSettings: (DetectSettingsUpdate) -> Unit,
    onSetTestMode: (String) -> Unit = {},
    onDelete: () -> Unit = {},
    onSeeAllActivity: (() -> Unit)? = null,
    calibrationState: DetectCalibrationState = DetectCalibrationState(),
    onStartCalibration: () -> Unit = {},
    onBeginPlacementGuidance: () -> Unit = {},
    onProceedOpenCloseTest: () -> Unit = {},
    onRetryCalibrationStep: () -> Unit = {},
    onContinueAfterOpenCloseTimeout: () -> Unit = {},
    onFinishCalibration: () -> Unit = {},
    onRestartCalibration: () -> Unit = {},
    onCancelCalibration: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    var sheet by remember { mutableStateOf<DetectSheet?>(null) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var detailsOpen by remember { mutableStateOf(false) }

    val placement = detect.placementEnum
    val isWall = placement == DetectPlacement.WALL
    val calibrationRecommended = DetectCalibrationPolicy.needsAttention(detect)
    val showCalibrationSheet = calibrationState.active &&
        !calibrationState.fromPairing &&
        calibrationState.nodeId.equals(detect.nodeId, ignoreCase = true)
    val latestShowCalibration by rememberUpdatedState(showCalibrationSheet)
    val latestCancelCalibration by rememberUpdatedState(onCancelCalibration)

    DisposableEffect(Unit) {
        onDispose {
            if (latestShowCalibration) {
                latestCancelCalibration()
            }
        }
    }
    val isDisarmed = guardStatus.armMode == ArmMode.DISARMED && guardStatus.armState == ArmState.DISARMED
    val motionArmed = (guardStatus.armMode == ArmMode.AWAY_AND_GUARDING && detect.awayEnabled) ||
        (guardStatus.armMode == ArmMode.HOME_AND_GUARDING && detect.homeEnabled)
    val name = detect.fixtureLabel.ifBlank { "Nest Detect" }
    val tampered = detect.tamperState == "TAMPERED"
    val batteryIssue = detect.hasBatteryIssue
    val voltageText = detect.batteryVoltageV?.let { String.format(Locale.US, "%.2f V", it) }
    val batteryWord = when {
        !detect.online -> "Unknown"
        detect.isBatteryCritical -> "Critical"
        detect.isBatteryDegraded -> "Aging"
        batteryIssue -> "Low"
        else -> "Good"
    }
    val batteryHeroValue = when {
        !detect.online -> "Unknown"
        voltageText != null -> "$batteryWord · $voltageText"
        else -> batteryWord
    }
    val batteryHeroColor = when {
        !detect.online -> MaterialTheme.colorScheme.onSurfaceVariant
        detect.isBatteryCritical -> NestCrimson
        batteryIssue -> NestAmber
        else -> MaterialTheme.colorScheme.onSurface
    }

    // Live state → pill text, colour and a calm one-line sentence.
    val stateText: String
    val stateTint: Color
    val sentence: String
    when {
        !detect.online -> {
            stateText = "Offline"
            stateTint = NestStone
            sentence = "$name isn't responding. Press its button to wake it up."
        }
        tampered -> {
            stateText = "Cover opened"
            stateTint = NestCrimson
            sentence = "The cover on $name has been opened."
        }
        isWall -> if (detect.motionDetected) {
            stateText = "Movement"
            stateTint = if (motionArmed) NestAmber else NestStone
            sentence = "Movement noticed near $name"
        } else {
            stateText = "Quiet"
            stateTint = NestHome
            sentence = "All is quiet near $name"
        }
        detect.openCloseState == "OPEN" -> {
            stateText = "Open"
            stateTint = NestAmber
            sentence = "$name is open"
        }
        detect.openCloseState == "CLOSED" -> {
            stateText = "Closed"
            stateTint = NestHome
            sentence = "$name is closed"
        }
        else -> {
            stateText = "Connected"
            stateTint = NestStone
            sentence = "Waiting for $name to check in"
        }
    }
    val visualOpen = detect.online && if (isWall) (detect.motionDetected && motionArmed) else detect.openCloseState == "OPEN"

    NestScreen(
        title = name,
        subtitle = detect.whereLabel.ifBlank { null },
        onBack = onBack,
        modifier = modifier,
    ) {
        // Subtle saving indicator – reserves its space so nothing jumps.
        Box(modifier = Modifier.fillMaxWidth().height(3.dp)) {
            if (saving || testBusy) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().clip(CircleShape),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = Color.Transparent,
                )
            }
        }

        // ── Studio Hero ──
        NestGroupCard {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                NestDetectArtwork(
                    size = 136.dp,
                    placement = detect.placement,
                    isOpen = visualOpen,
                    isOffline = !detect.online,
                )
                Spacer(Modifier.height(18.dp))
                NestStatusPill(text = stateText, tint = stateTint)
                Spacer(Modifier.height(10.dp))
                Text(
                    text = sentence,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.Center,
                )
            }
            NestInsetDivider(startInset = 16.dp)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                DetectHeroStat(
                    label = "Mounted on",
                    value = placementWord(placement),
                    valueColor = MaterialTheme.colorScheme.onSurface,
                    alignment = Alignment.Start,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(12.dp))
                DetectHeroStat(
                    label = "Battery",
                    value = batteryHeroValue,
                    valueColor = batteryHeroColor,
                    alignment = Alignment.End,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        if (detect.online && batteryIssue) {
            Spacer(Modifier.height(12.dp))
            BatteryHealthAlertCard(detect = detect)
        }

        if (calibrationRecommended) {
            Spacer(Modifier.height(12.dp))
            CalibrationAttentionCard(
                name = name,
                placement = placement,
                openCloseState = detect.openCloseState,
                onStartCalibration = onStartCalibration,
            )
        }

        // ── Recent activity ──
        NestSectionHeader("Recent activity")
        SensorRecentActivityCard(
            events = events,
            emptyMessage = "No recent activity from $name yet",
            maxRows = 5,
            onSeeAll = onSeeAllActivity,
        )

        // ── Everyday ──
        val isDoor = placement == DetectPlacement.DOOR
        val isWindow = placement == DetectPlacement.WINDOW
        NestSectionHeader("Everyday")
        NestGroupCard {
            if (!isWindow) {
                NestChoiceRow(
                    title = "Pathlight",
                    subtitle = "Lights your way in the dark",
                    options = DetectPathlight.entries.toList(),
                    selected = detect.pathlightEnum,
                    label = { it.label },
                    onSelect = { onUpdateSettings(DetectSettingsUpdate(pathlightMode = it.wireName)) },
                )
            }
            if (!isWall) {
                if (!isWindow) NestInsetDivider()
                NestChoiceRow(
                    title = "Open chime",
                    subtitle = "Plays a soft tone on Nest Guard when opened",
                    options = DetectChime.entries.toList(),
                    selected = detect.chimeEnum,
                    label = {
                        when (it) {
                            DetectChime.OFF -> "Off"
                            DetectChime.SINGLE -> "Short"
                            DetectChime.DOUBLE -> "Long"
                        }
                    },
                    onSelect = { onUpdateSettings(DetectSettingsUpdate(chimeMode = it.wireName)) },
                )
                NestInsetDivider()
                NestToggleRow(
                    title = "Quiet Open",
                    subtitle = if (isWindow) {
                        "Press the sensor's button to open this window without a chime or alarm"
                    } else {
                        "Press the sensor's button to open this door without a chime or alarm"
                    },
                    checked = detect.quietOpenEnabled,
                    onCheckedChange = { onUpdateSettings(DetectSettingsUpdate(quietOpenEnabled = it)) },
                )
            }
            if (isDoor) {
                NestInsetDivider()
                NestToggleRow(
                    title = "Motion sensing",
                    subtitle = "Notice movement near this door",
                    checked = detect.motionEnabled,
                    onCheckedChange = { onUpdateSettings(DetectSettingsUpdate(motionEnabled = it)) },
                )
            }
        }

        // ── Where it lives ──
        NestSectionHeader("Where it lives")
        NestGroupCard {
            NestListRow(
                title = "Name",
                trailingText = name,
                onClick = { sheet = DetectSheet.NAME },
            )
            NestInsetDivider()
            NestListRow(
                title = "Room",
                trailingText = detect.whereLabel,
                onClick = { sheet = DetectSheet.ROOM },
            )
            NestInsetDivider()
            NestListRow(
                title = "Mounted on",
                trailingText = placementWord(placement),
                onClick = { sheet = DetectSheet.PLACEMENT },
            )
        }

        // ── Active during ──
        val activeTriggerPhrase = when (placement) {
            DetectPlacement.WALL -> "movement is noticed"
            DetectPlacement.WINDOW -> "this window opens"
            DetectPlacement.DOOR -> if (detect.motionEnabled) "this door opens or notices movement" else "this door opens"
        }
        NestSectionHeader("Active during")
        NestGroupCard {
            NestToggleRow(
                title = "Home",
                subtitle = "Alert me if $activeTriggerPhrase while Home & Guarding is on",
                checked = detect.homeEnabled,
                onCheckedChange = { onUpdateSettings(DetectSettingsUpdate(homeEnabled = it)) },
                leading = { ModeDot(NestHome) },
            )
            NestInsetDivider(startInset = 40.dp)
            NestToggleRow(
                title = "Away",
                subtitle = "Alert me if $activeTriggerPhrase while Away & Guarding is on",
                checked = detect.awayEnabled,
                onCheckedChange = { onUpdateSettings(DetectSettingsUpdate(awayEnabled = it)) },
                leading = { ModeDot(NestAway) },
            )
        }

        // ── Check & details ──
        NestSectionHeader("Check & details")
        NestGroupCard {
            if (!isWall) {
                NestListRow(
                    title = "Set up open & close sensing",
                    subtitle = "Calibrate magnet placement and open/close sensing",
                    trailing = if (calibrationRecommended) {
                        { NestStatusPill(text = "Recommended", tint = NestAmber, dot = false) }
                    } else {
                        null
                    },
                    onClick = onStartCalibration,
                )
                NestInsetDivider()
            }
            NestListRow(
                title = "Test this sensor",
                subtitle = "See it react in real time",
                onClick = { sheet = DetectSheet.TEST },
            )
            NestInsetDivider()
            NestListRow(
                title = "Device details",
                showChevron = false,
                onClick = { detailsOpen = !detailsOpen },
                trailing = {
                    Icon(
                        imageVector = if (detailsOpen) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                },
            )
            AnimatedVisibility(visible = detailsOpen) {
                Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 14.dp)) {
                    DetailLine("Battery health", batteryWord)
                    detect.batteryVoltageV?.let {
                        DetailLine("Cell voltage", String.format(Locale.US, "%.2f V", it))
                    }
                    detect.batteryResistanceOhm?.let {
                        DetailLine("Internal resistance", String.format(Locale.US, "%.2f Ω", it))
                    }
                    detect.batteryTemperatureC?.let {
                        DetailLine("Sensor temp", String.format(Locale.US, "%.1f °C", it))
                    }
                    detect.batteryMeasuredUtc?.let {
                        DetailLine("Battery checked", prettyUtc(it))
                    }
                    DetailLine("Last seen", prettyUtc(detect.lastSeenUtc))
                    DetailLine("Software version", detect.swVersion ?: "Unknown")
                    DetailLine("Button presses", detect.buttonPresses.toString())
                    DetailLine("Serial", detect.serialNumber ?: "Pending")
                    DetailLine("ID", detect.nodeId.ifBlank { "Unknown" })
                }
            }
            NestInsetDivider()
            NestListRow(
                title = "Remove this sensor",
                subtitle = if (isDisarmed) null else "Turn off Nest Guard first to remove sensors",
                destructive = isDisarmed,
                showChevron = false,
                onClick = if (isDisarmed && !saving) ({ showDeleteConfirm = true }) else null,
            )
        }
    }

    // ── Sheets ──
    when (sheet) {
        DetectSheet.NAME -> {
            var draft by remember { mutableStateOf(detect.fixtureLabel) }
            val cleaned = draft.trim()
            NestBottomSheet(
                onDismiss = { sheet = null },
                title = "Name",
                subtitle = "Something you'll recognize, like “Front door”.",
            ) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it.take(40) },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(16.dp))
                NestPrimaryButton(
                    text = "Save",
                    enabled = cleaned.isNotEmpty() && cleaned != detect.fixtureLabel,
                    onClick = {
                        onUpdateSettings(DetectSettingsUpdate(fixtureLabel = cleaned))
                        sheet = null
                    },
                )
            }
        }

        DetectSheet.ROOM -> {
            NestBottomSheet(
                onDismiss = { sheet = null },
                title = "Room",
                subtitle = "Where is this sensor?",
            ) {
                val cleanedRoomLabel = detect.whereLabel.trim()
                val matchedRoomId = PredefinedRooms.all
                    .firstOrNull { it.name.equals(cleanedRoomLabel, ignoreCase = true) }
                    ?.id
                val selectedRoomId = matchedRoomId ?: if (cleanedRoomLabel.isEmpty()) detect.whereId else -1
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    PredefinedRooms.all.forEach { room ->
                        DetectChoiceChip(
                            text = room.name,
                            selected = room.id == selectedRoomId,
                            onClick = {
                                onUpdateSettings(DetectSettingsUpdate(whereId = room.id, whereLabel = room.name))
                                sheet = null
                            },
                        )
                    }
                }
            }
        }

        DetectSheet.PLACEMENT -> {
            NestBottomSheet(
                onDismiss = { sheet = null },
                title = "Mounted on",
                subtitle = "A wall sensor watches for movement only.",
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DetectPlacement.entries.forEach { item ->
                        DetectChoiceChip(
                            text = placementWord(item),
                            selected = item == placement,
                            onClick = {
                                onUpdateSettings(
                                    DetectSettingsUpdate(
                                        placement = item.wireName,
                                        majorFixtureType = item.majorType,
                                        minorFixtureType = item.defaultMinor,
                                        motionEnabled = when (item) {
                                            DetectPlacement.WALL -> true
                                            DetectPlacement.WINDOW -> false
                                            DetectPlacement.DOOR -> null
                                        },
                                        quietOpenEnabled = if (item == DetectPlacement.WALL) false else null,
                                        chimeMode = if (item == DetectPlacement.WALL) DetectChime.OFF.wireName else null,
                                        pathlightMode = if (item == DetectPlacement.WINDOW) DetectPathlight.OFF.wireName else null,
                                    ),
                                )
                                sheet = null
                            },
                        )
                    }
                }
            }
        }

        DetectSheet.TEST -> {
            val isWindowTest = placement == DetectPlacement.WINDOW
            NestBottomSheet(
                onDismiss = { sheet = null },
                title = "Test this sensor",
                subtitle = if (detect.online) {
                    when (placement) {
                        DetectPlacement.WALL -> "Walk past the sensor and watch it react."
                        DetectPlacement.WINDOW -> "Open and close the window to see it react."
                        DetectPlacement.DOOR -> "Open and close the door to see it react."
                    }
                } else {
                    "Press the sensor's button to wake it up first."
                },
            ) {
                val testActive = detect.online && if (isWall) detect.motionDetected else detect.openCloseState == "OPEN"
                val testPillTint = if (isWall && detect.motionDetected) NestHome else stateTint
                Column(
                    modifier = Modifier.fillMaxWidth().padding(bottom = 18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    NestDetectArtwork(
                        size = 104.dp,
                        placement = detect.placement,
                        isOpen = testActive,
                        isOffline = !detect.online,
                    )
                    Spacer(Modifier.height(12.dp))
                    NestStatusPill(text = stateText, tint = testPillTint)
                }
                if (!isWall) {
                    NestPrimaryButton(
                        text = "Start open & close test",
                        enabled = detect.online,
                        loading = testBusy,
                        onClick = { onSetTestMode("OPEN_CLOSE_TEST") },
                    )
                    if (!isWindowTest) {
                        Spacer(Modifier.height(10.dp))
                    }
                }
                if (isWall) {
                    NestPrimaryButton(
                        text = "Start movement test",
                        enabled = detect.online,
                        loading = testBusy,
                        onClick = { onSetTestMode("PIR_TEST") },
                    )
                } else if (!isWindowTest) {
                    NestSecondaryButton(
                        text = "Test movement instead",
                        enabled = detect.online && !testBusy,
                        onClick = { onSetTestMode("PIR_TEST") },
                    )
                }
            }
        }

        null -> Unit
    }

    if (showCalibrationSheet) {
        DetectCalibrationSheet(
            state = calibrationState,
            onBeginPlacement = onBeginPlacementGuidance,
            onProceedOpenClose = onProceedOpenCloseTest,
            onRetryStep = onRetryCalibrationStep,
            onContinueAfterTimeout = onContinueAfterOpenCloseTimeout,
            onFinishVerify = onFinishCalibration,
            onRestart = onRestartCalibration,
            onCancel = onCancelCalibration,
            onCompleteDone = onCancelCalibration,
        )
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("Remove $name?") },
            text = {
                Text("It will stop protecting this spot and disappear from your Nest Guard. You can add it again any time.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteConfirm = false
                        onDelete()
                    },
                ) { Text("Remove", color = NestCrimson, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = { TextButton(onClick = { showDeleteConfirm = false }) { Text("Keep it") } },
        )
    }
}

@Composable
private fun DetectHeroStat(
    label: String,
    value: String,
    valueColor: Color,
    alignment: Alignment.Horizontal,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier, horizontalAlignment = alignment) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun CalibrationAttentionCard(
    name: String,
    placement: DetectPlacement,
    openCloseState: String,
    onStartCalibration: () -> Unit,
) {
    val fixtureWord = if (placement == DetectPlacement.WINDOW) "window" else "door"
    val body = if (openCloseState.equals("OPEN", ignoreCase = true)) {
        "Stuck showing Open after a reset? Run the 3-step magnet setup so $name reports open and closed accurately."
    } else {
        "Run the 3-step magnet setup so $name accurately detects when this $fixtureWord opens and closes."
    }
    NestGroupCard {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
        ) {
            Row(verticalAlignment = Alignment.Top) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(NestAmber.copy(alpha = 0.14f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Sensors,
                        contentDescription = null,
                        tint = NestAmber,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Set up open & close sensing",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = body,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            NestSecondaryButton(
                text = "Set up open & close sensing",
                onClick = onStartCalibration,
                color = NestAmber,
            )
        }
    }
}

@Composable
private fun BatteryHealthAlertCard(detect: DetectSensor) {
    val accent = if (detect.isBatteryCritical) NestCrimson else NestAmber
    val title = when {
        detect.isBatteryCritical -> "Replace CR123A battery now"
        detect.isBatteryDegraded -> "Aging CR123A battery"
        else -> "Low battery"
    }
    val metrics = listOfNotNull(
        detect.batteryVoltageV?.let { String.format(Locale.US, "%.2f V", it) },
        detect.batteryResistanceOhm?.let { String.format(Locale.US, "%.2f Ω", it) },
        detect.batteryTemperatureC?.let { String.format(Locale.US, "%.1f °C", it) },
    ).joinToString("  ·  ")
    val body = detect.batteryHealthReason?.takeIf { it.isNotBlank() }
        ?: "Battery resistance is elevated. Replace the CR123A lithium cell to prevent false triggers."

    NestGroupCard {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(accent.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.BatteryAlert,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(20.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = body,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (metrics.isNotBlank()) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = metrics,
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontWeight = FontWeight.SemiBold,
                            fontFeatureSettings = "tnum",
                        ),
                        color = accent,
                    )
                }
            }
        }
    }
}

@Composable
private fun ModeDot(color: Color) {
    Box(
        modifier = Modifier
            .size(10.dp)
            .clip(CircleShape)
            .background(color),
    )
}

@Composable
private fun DetailLine(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(12.dp))
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f),
        )
    }
}

/** Pill-shaped selectable chip shared by the Detect screens. */
@Composable
internal fun DetectChoiceChip(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val unselectedBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    val bg by animateColorAsState(
        if (selected) MaterialTheme.colorScheme.primary else unselectedBg,
        label = "detectChipBg",
    )
    val fg by animateColorAsState(
        if (selected) Color.White else MaterialTheme.colorScheme.onSurface,
        label = "detectChipFg",
    )
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = bg,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge.copy(
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            ),
            color = fg,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
        )
    }
}
