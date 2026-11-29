package com.osahum.nestguard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.GuardHardwareOptions
import com.osahum.nestguard.ui.components.NestBottomSheet
import com.osahum.nestguard.ui.components.NestDetectArtwork
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestScreen
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestSegmentedControl
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.NestToggleRow
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome

private enum class DelayPickerTarget { EXIT, HOME_ENTRY, AWAY_ENTRY }

@Composable
fun AlarmOptionsScreen(
    options: GuardHardwareOptions,
    passcodeToArmLocal: Boolean,
    detects: List<DetectSensor> = emptyList(),
    saving: Boolean = false,
    onBack: () -> Unit,
    onUpdateOptions: (transform: (GuardHardwareOptions) -> GuardHardwareOptions, syncPasscodeToArm: Boolean?) -> Unit,
    onToggleDetectMode: (nodeId: String, armMode: ArmMode, enabled: Boolean) -> Unit = { _, _, _ -> },
    onResetDefaults: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var sensorMode by remember { mutableStateOf(ArmMode.AWAY_AND_GUARDING) }
    var delayPickerTarget by remember { mutableStateOf<DelayPickerTarget?>(null) }
    var showResetConfirm by remember { mutableStateOf(false) }

    val effectivePasscodeToArm = options.armingRequiresAuth || passcodeToArmLocal
    val atHome = sensorMode == ArmMode.HOME_AND_GUARDING

    NestScreen(
        title = "Alarm options",
        onBack = onBack,
        modifier = modifier,
    ) {
        Box(modifier = Modifier.fillMaxWidth().height(3.dp)) {
            if (saving) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = Color.Transparent,
                )
            }
        }

        // ── Timing ──
        NestSectionHeader("Timing")
        NestGroupCard {
            NestListRow(
                title = "Time to leave",
                subtitle = "How long you have to get out after turning on Away",
                trailing = { DelayValueLabel(GuardHardwareOptions.formatDelayLabel(options.exitAllowanceSec)) },
                onClick = { delayPickerTarget = DelayPickerTarget.EXIT },
            )
            NestInsetDivider(startInset = 16.dp)
            NestListRow(
                title = "Time to disarm at home",
                subtitle = "How long you have to disarm before the alarm sounds while you're home",
                trailing = { DelayValueLabel(GuardHardwareOptions.formatDelayLabel(options.prealarmHomeSec)) },
                onClick = { delayPickerTarget = DelayPickerTarget.HOME_ENTRY },
            )
            NestInsetDivider(startInset = 16.dp)
            NestListRow(
                title = "Time to disarm when away",
                subtitle = "How long you have to disarm after coming in while you're away",
                trailing = { DelayValueLabel(GuardHardwareOptions.formatDelayLabel(options.prealarmAwaySec)) },
                onClick = { delayPickerTarget = DelayPickerTarget.AWAY_ENTRY },
            )
        }

        // ── Behavior ──
        NestSectionHeader("Behavior")
        NestGroupCard {
            NestToggleRow(
                title = "Require passcode to arm",
                subtitle = "Ask for a passcode before turning on Home or Away",
                checked = effectivePasscodeToArm,
                onCheckedChange = { checked ->
                    onUpdateOptions({ it.copy(armingRequiresAuth = checked) }, checked)
                },
            )
            NestInsetDivider(startInset = 16.dp)
            NestToggleRow(
                title = "Ignore pets",
                subtitle = "Reduce false alarms from pets up to 40 lb (18 kg)",
                checked = options.petRejectionEnabled,
                onCheckedChange = { checked ->
                    onUpdateOptions({ it.copy(petRejectionEnabled = checked) }, null)
                },
            )
            NestInsetDivider(startInset = 16.dp)
            NestToggleRow(
                title = "Quiet Open",
                subtitle = "Press the button on a Nest Detect to open a door without a chime or alarm",
                checked = options.bypassFeatureEnabled,
                onCheckedChange = { checked ->
                    onUpdateOptions({ it.copy(bypassFeatureEnabled = checked) }, null)
                },
            )
        }

        // ── What stays on ──
        NestSectionHeader("What stays on")
        NestSegmentedControl(
            options = listOf(ArmMode.HOME_AND_GUARDING, ArmMode.AWAY_AND_GUARDING),
            selected = sensorMode,
            label = { if (it == ArmMode.HOME_AND_GUARDING) "At home" else "Away" },
            onSelect = { sensorMode = it },
            accentFor = { if (it == ArmMode.HOME_AND_GUARDING) NestHome else NestAway },
        )
        NestGroupCard {
            NestToggleRow(
                title = "Notice movement indoors",
                subtitle = if (options.motionDetectionEnabled) {
                    if (atHome) "Sound the alarm if movement is seen while you're home" else "Sound the alarm if movement is seen while you're away"
                } else {
                    "Turn on indoor movement in Nest Guard settings first"
                },
                checked = (if (atHome) options.homeMotionEnabled else options.awayMotionEnabled) && options.motionDetectionEnabled,
                enabled = options.motionDetectionEnabled,
                onCheckedChange = { checked ->
                    if (atHome) {
                        onUpdateOptions({ it.copy(homeMotionEnabled = checked) }, null)
                    } else {
                        onUpdateOptions({ it.copy(awayMotionEnabled = checked) }, null)
                    }
                },
            )
            NestInsetDivider(startInset = 16.dp)
            NestToggleRow(
                title = "Listen for glass breaking",
                subtitle = if (options.microphoneEnabled) {
                    if (atHome) "Sound the alarm if glass breaks while you're home" else "Sound the alarm if glass breaks while you're away"
                } else {
                    "Turn on glass-break listening in Nest Guard settings first"
                },
                checked = (if (atHome) options.homeGlassBreakEnabled else options.awayGlassBreakEnabled) && options.microphoneEnabled,
                enabled = options.microphoneEnabled,
                onCheckedChange = { checked ->
                    if (atHome) {
                        onUpdateOptions({ it.copy(homeGlassBreakEnabled = checked) }, null)
                    } else {
                        onUpdateOptions({ it.copy(awayGlassBreakEnabled = checked) }, null)
                    }
                },
            )
        }

        if (detects.isNotEmpty()) {
            NestSectionHeader(if (atHome) "Nest Detect sensors at home" else "Nest Detect sensors when away")
            NestGroupCard {
                detects.forEachIndexed { index, det ->
                    if (index > 0) NestInsetDivider(startInset = 70.dp)
                    NestToggleRow(
                        title = det.fixtureLabel.ifBlank { "Nest Detect" },
                        subtitle = listOfNotNull(
                            det.whereLabel.trim().ifBlank { null },
                            det.placementEnum.label,
                        ).joinToString(" · "),
                        checked = if (atHome) det.homeEnabled else det.awayEnabled,
                        onCheckedChange = { checked ->
                            onToggleDetectMode(
                                det.nodeId,
                                if (atHome) ArmMode.HOME_AND_GUARDING else ArmMode.AWAY_AND_GUARDING,
                                checked,
                            )
                        },
                        leading = {
                            NestDetectArtwork(
                                size = 40.dp,
                                placement = det.placement,
                                isOpen = false,
                                isOffline = !det.online,
                            )
                        },
                    )
                }
            }
        }

        Box(
            modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
            contentAlignment = Alignment.Center,
        ) {
            NestTextAction(
                text = "Restore default options",
                onClick = { showResetConfirm = true },
                color = NestCrimson,
            )
        }
    }

    delayPickerTarget?.let { target ->
        val title: String
        val subtitle: String
        val choices: List<Int>
        val currentSec: Int
        when (target) {
            DelayPickerTarget.EXIT -> {
                title = "Time to leave"
                subtitle = "How long you have to get out after turning on Away."
                choices = GuardHardwareOptions.EXIT_DELAY_OPTIONS
                currentSec = options.exitAllowanceSec
            }
            DelayPickerTarget.HOME_ENTRY -> {
                title = "Time to disarm at home"
                subtitle = "How long you have to disarm before the alarm sounds while you're home."
                choices = GuardHardwareOptions.PREALARM_DELAY_OPTIONS
                currentSec = options.prealarmHomeSec
            }
            DelayPickerTarget.AWAY_ENTRY -> {
                title = "Time to disarm when away"
                subtitle = "How long you have to disarm after coming in while you're away."
                choices = GuardHardwareOptions.PREALARM_DELAY_OPTIONS
                currentSec = options.prealarmAwaySec
            }
        }
        NestBottomSheet(
            onDismiss = { delayPickerTarget = null },
            title = title,
            subtitle = subtitle,
        ) {
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                choices.forEachIndexed { index, sec ->
                    if (index > 0) NestInsetDivider(startInset = 16.dp)
                    DelayChoiceRow(
                        label = GuardHardwareOptions.formatDelayLabel(sec),
                        selected = sec == currentSec,
                        onClick = {
                            onUpdateOptions(
                                { cur ->
                                    when (target) {
                                        DelayPickerTarget.EXIT -> cur.copy(exitAllowanceSec = sec)
                                        DelayPickerTarget.HOME_ENTRY -> cur.copy(prealarmHomeSec = sec)
                                        DelayPickerTarget.AWAY_ENTRY -> cur.copy(prealarmAwaySec = sec)
                                    }
                                },
                                null,
                            )
                            delayPickerTarget = null
                        },
                    )
                }
            }
        }
    }

    if (showResetConfirm) {
        AlertDialog(
            onDismissRequest = { showResetConfirm = false },
            containerColor = MaterialTheme.colorScheme.surface,
            shape = RoundedCornerShape(24.dp),
            title = { Text("Restore default options?") },
            text = {
                Text(
                    "Time to leave (1 min), time to disarm (30 sec), passcode to arm (off), and your sensor settings will return to their defaults.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            },
            confirmButton = {
                NestTextAction(
                    text = "Restore",
                    onClick = {
                        showResetConfirm = false
                        onResetDefaults()
                    },
                    color = NestCrimson,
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

@Composable
private fun DelayValueLabel(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodyMedium.copy(
            fontWeight = FontWeight.Medium,
            fontFeatureSettings = "tnum",
        ),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = 1,
    )
}

@Composable
private fun DelayChoiceRow(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val primary = MaterialTheme.colorScheme.primary
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .background(if (selected) nestTint(primary) else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyLarge.copy(
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                fontFeatureSettings = "tnum",
            ),
            color = if (selected) primary else MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
        if (selected) {
            Icon(
                imageVector = Icons.Rounded.Check,
                contentDescription = "Selected",
                tint = primary,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}
