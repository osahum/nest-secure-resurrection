package com.osahum.nestguard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.DirectionsWalk
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.HealthAndSafety
import androidx.compose.material.icons.rounded.Info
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.DiagnosticCheck
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardHardwareOptions
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.LastContactHelper
import com.osahum.nestguard.model.PredefinedRoom
import com.osahum.nestguard.model.PredefinedRooms
import com.osahum.nestguard.ui.components.DiagnosticsModalSheet
import com.osahum.nestguard.ui.components.NestBottomSheet
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestGuardArtwork
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestScreen
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestToggleRow
import com.osahum.nestguard.ui.components.TechnicalInfoModalSheet
import com.osahum.nestguard.ui.components.armModeColor
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestStone

@Composable
fun GuardDeviceScreen(
    homeName: String = "Home",
    status: GuardStatus,
    events: List<GuardEvent> = emptyList(),
    diagnostics: List<DiagnosticCheck>,
    diagnosticsRunning: Boolean,
    motionTestActive: Boolean,
    motionTestBusy: Boolean,
    saving: Boolean = false,
    onBack: () -> Unit,
    onUpdateOptions: ((GuardHardwareOptions) -> GuardHardwareOptions) -> Unit,
    onSetMotionWalkTest: (Boolean) -> Unit,
    onRunDiagnostics: () -> Unit,
    onSeeAllActivity: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val opts = status.guardOptions
    var showNameSheet by remember { mutableStateOf(false) }
    var showMicWarning by remember { mutableStateOf(false) }
    var showCheckup by remember { mutableStateOf(false) }
    var showTechInfo by remember { mutableStateOf(false) }

    val displayLabel = opts.guardLabel.ifBlank { "Nest Guard" }
    val displayRoom = opts.guardRoom.trim()

    val testRunning = motionTestActive || status.installationMode == "PIR_TEST"

    // Leaving the screen always ends a running walk test (same as closing the old test dialog).
    val latestTestRunning by rememberUpdatedState(testRunning)
    val latestSetTest by rememberUpdatedState(onSetMotionWalkTest)
    DisposableEffect(Unit) {
        onDispose { if (latestTestRunning) latestSetTest(false) }
    }

    val alarming = status.effectiveAlarmState == AlarmState.ALARMING
    val batteryLow = status.power.batteryHealth == "LOW" || status.power.batteryHealth == "VERY_LOW"
    val pillText: String
    val pillColor: Color
    when {
        !status.online -> { pillText = "Offline"; pillColor = NestCrimson }
        alarming -> { pillText = "Alarm sounding"; pillColor = NestCrimson }
        status.tamperState != "CLEAR" -> { pillText = "Tamper alert"; pillColor = NestCrimson }
        !status.power.acPresent -> { pillText = "On battery"; pillColor = NestAmber }
        batteryLow -> { pillText = "Battery low"; pillColor = NestAmber }
        status.blockingIssues.isNotEmpty() -> { pillText = "Needs attention"; pillColor = NestAmber }
        else -> { pillText = "Working well"; pillColor = NestHome }
    }

    val artworkAccent: Color? = when {
        !status.online -> null
        alarming || status.tamperState != "CLEAR" -> NestCrimson
        !status.power.acPresent || batteryLow -> NestAmber
        status.armMode != ArmMode.DISARMED -> armModeColor(status.armMode)
        else -> NestHome
    }

    val powerSummary = buildString {
        append(if (status.power.acPresent) "Plugged in" else "On battery")
        status.power.batteryPct?.let { append(" · $it%") }
    }
    val powerWarning = !status.power.acPresent || batteryLow
    val lastContact = LastContactHelper.formatLastContact(status.subscription, status.online)

    NestScreen(
        title = "Nest Guard",
        subtitle = displayRoom.ifBlank { null },
        onBack = onBack,
        modifier = modifier,
    ) {
        Box(modifier = Modifier.fillMaxWidth().height(3.dp)) {
            if (saving) {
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
                NestGuardArtwork(
                    size = 152.dp,
                    accentColor = artworkAccent,
                    isOffline = !status.online,
                )
                Spacer(Modifier.height(18.dp))
                Text(
                    text = displayLabel,
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.Center,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (displayRoom.isNotBlank()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = displayRoom,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.height(12.dp))
                NestStatusPill(text = pillText, tint = pillColor)
                if (status.ambientMotionDetected && opts.motionDetectionEnabled) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Movement noticed just now",
                        style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                        color = NestAway,
                        textAlign = TextAlign.Center,
                    )
                }
            }
            NestInsetDivider(startInset = 16.dp)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                HeroStatColumn(
                    label = "Power",
                    value = powerSummary,
                    valueColor = if (powerWarning) NestAmber else MaterialTheme.colorScheme.onSurface,
                    alignment = Alignment.Start,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(12.dp))
                HeroStatColumn(
                    label = "Last contact",
                    value = lastContact,
                    valueColor = MaterialTheme.colorScheme.onSurface,
                    alignment = Alignment.End,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // ── Recent activity ──
        NestSectionHeader("Recent activity")
        SensorRecentActivityCard(
            events = events,
            emptyMessage = "No recent Nest Guard activity yet",
            maxRows = 5,
            onSeeAll = onSeeAllActivity,
        )

        // ── Sound and light ──
        NestSectionHeader("Sound and light")
        NestGroupCard {
            NestToggleRow(
                title = "Notice movement indoors",
                subtitle = "Spots movement near Nest Guard and lights the way at night",
                checked = opts.motionDetectionEnabled,
                onCheckedChange = { checked -> onUpdateOptions { it.copy(motionDetectionEnabled = checked) } },
            )
            NestInsetDivider(startInset = 16.dp)
            NestToggleRow(
                title = "Listen for glass breaking",
                subtitle = "Uses the microphone to recognize the sound of breaking glass",
                checked = opts.microphoneEnabled,
                onCheckedChange = { checked ->
                    if (!checked && (opts.homeGlassBreakEnabled || opts.awayGlassBreakEnabled)) {
                        showMicWarning = true
                    } else {
                        onUpdateOptions { it.copy(microphoneEnabled = checked) }
                    }
                },
            )
        }

        // ── Where it lives ──
        NestSectionHeader("Where it lives")
        NestGroupCard {
            NestListRow(
                title = "Name and room",
                subtitle = listOf(displayLabel, displayRoom.ifBlank { "No room chosen" }).joinToString(" · "),
                onClick = { showNameSheet = true },
            )
        }

        // ── Checks ──
        NestSectionHeader("Checks")
        NestGroupCard {
            val motionNow = status.ambientMotionDetected
            NestToggleRow(
                title = "Test motion detection",
                subtitle = when {
                    motionTestBusy -> "Getting ready…"
                    testRunning && motionNow -> "Movement spotted!"
                    testRunning -> "Walk in front of Nest Guard — it lights up when it sees you"
                    else -> "Lights up when Nest Guard sees movement"
                },
                checked = testRunning,
                enabled = !motionTestBusy,
                onCheckedChange = { checked -> onSetMotionWalkTest(checked) },
                leading = {
                    DeviceIconBadge(
                        Icons.AutoMirrored.Rounded.DirectionsWalk,
                        if (testRunning && motionNow) NestHome else NestAway,
                    )
                },
            )
            NestInsetDivider(startInset = 70.dp)
            NestListRow(
                title = "System checkup",
                subtitle = if (diagnosticsRunning) "Checking…" else "Make sure everything is connected and working",
                leading = {
                    DeviceIconBadge(Icons.Rounded.HealthAndSafety, NestHome)
                },
                onClick = {
                    showCheckup = true
                    onRunDiagnostics()
                },
            )
            NestInsetDivider(startInset = 70.dp)
            NestListRow(
                title = "Technical info",
                subtitle = "Serial number, software version and more",
                leading = {
                    DeviceIconBadge(Icons.Rounded.Info, NestStone)
                },
                onClick = { showTechInfo = true },
            )
        }
    }

    if (showNameSheet) {
        val initialRoom = PredefinedRooms.all.firstOrNull {
            it.id == opts.whereId || it.name.equals(opts.guardRoom, ignoreCase = true)
        }
        NameAndRoomSheet(
            initialName = displayLabel,
            initialRoom = initialRoom,
            onDismiss = { showNameSheet = false },
            onSave = { name, room ->
                onUpdateOptions {
                    it.copy(
                        guardLabel = name,
                        whereId = room?.id ?: it.whereId,
                        guardRoom = room?.name ?: it.guardRoom,
                    )
                }
                showNameSheet = false
            },
        )
    }

    if (showMicWarning) {
        AlertDialog(
            onDismissRequest = { showMicWarning = false },
            title = { Text("Stop listening for glass breaking?") },
            text = {
                Text(
                    "Nest Guard needs its microphone to hear glass breaking. Turning it off also switches off glass-break detection at home and when away.",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showMicWarning = false
                        onUpdateOptions {
                            it.copy(
                                microphoneEnabled = false,
                                homeGlassBreakEnabled = false,
                                awayGlassBreakEnabled = false,
                            )
                        }
                    },
                ) { Text("Turn off", color = NestCrimson) }
            },
            dismissButton = {
                TextButton(onClick = { showMicWarning = false }) { Text("Keep on") }
            },
        )
    }

    if (showCheckup) {
        DiagnosticsModalSheet(
            checks = diagnostics,
            running = diagnosticsRunning,
            onRerun = onRunDiagnostics,
            onDismiss = { showCheckup = false },
        )
    }

    if (showTechInfo) {
        TechnicalInfoModalSheet(
            homeName = homeName,
            status = status,
            onDismiss = { showTechInfo = false },
        )
    }
}

@Composable
private fun HeroStatColumn(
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
private fun NameAndRoomSheet(
    initialName: String,
    initialRoom: PredefinedRoom?,
    onDismiss: () -> Unit,
    onSave: (String, PredefinedRoom?) -> Unit,
) {
    var name by remember { mutableStateOf(initialName) }
    var room by remember { mutableStateOf(initialRoom) }

    NestBottomSheet(
        onDismiss = onDismiss,
        title = "Name and room",
        subtitle = "Nest Guard says its room out loud in alerts.",
    ) {
        OutlinedTextField(
            value = name,
            onValueChange = { if (it.length <= 40) name = it },
            label = { Text("Name") },
            singleLine = true,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(20.dp))
        Text(
            text = "Room",
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(8.dp))
        PredefinedRooms.all.chunked(2).forEach { pair ->
            Row(
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                pair.forEach { r ->
                    RoomTile(
                        label = r.name,
                        selected = room?.id == r.id,
                        onClick = { room = r },
                        modifier = Modifier.weight(1f),
                    )
                }
                if (pair.size == 1) Spacer(Modifier.weight(1f))
            }
        }
        Spacer(Modifier.height(12.dp))
        NestPrimaryButton(
            text = "Save",
            onClick = { onSave(name.trim().ifEmpty { "Nest Guard" }, room) },
        )
    }
}

@Composable
private fun RoomTile(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val primary = MaterialTheme.colorScheme.primary
    val unselectedBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainerLow
    }
    Surface(
        onClick = onClick,
        modifier = modifier.heightIn(min = 48.dp),
        shape = RoundedCornerShape(14.dp),
        color = if (selected) nestTint(primary) else unselectedBg,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium.copy(
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                ),
                color = if (selected) primary else MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            if (selected) {
                Icon(Icons.Rounded.Check, contentDescription = null, tint = primary, modifier = Modifier.size(18.dp))
            }
        }
    }
}

@Composable
private fun DeviceIconBadge(icon: ImageVector, tint: Color) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(nestTint(tint)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(imageVector = icon, contentDescription = null, tint = tint, modifier = Modifier.size(22.dp))
    }
}
