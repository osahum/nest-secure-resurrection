package com.osahum.nestguard.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.osahum.nestguard.model.DetectChime
import com.osahum.nestguard.model.DetectPathlight
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.DetectSettingsUpdate
import com.osahum.nestguard.model.PredefinedRooms
import com.osahum.nestguard.ui.DetectCalibrationPolicy
import com.osahum.nestguard.ui.DetectCalibrationState
import com.osahum.nestguard.ui.components.DetectCalibrationContent
import com.osahum.nestguard.ui.components.NestDetectArtwork
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestScreen
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestToggleRow
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestHome

private fun addPlacementWord(p: DetectPlacement): String = when (p) {
    DetectPlacement.DOOR -> "Door"
    DetectPlacement.WINDOW -> "Window"
    DetectPlacement.WALL -> "Wall"
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AddDetectScreen(
    pairing: Boolean,
    pairError: String?,
    pairedSensor: DetectSensor?,
    liveSensors: List<DetectSensor>,
    saving: Boolean,
    onBack: () -> Unit,
    onPair: (setupCode: String, placement: String, whereId: Int, whereLabel: String, fixtureLabel: String) -> Unit,
    onSaveConfig: (nodeId: String, update: DetectSettingsUpdate) -> Unit,
    onDone: () -> Unit,
    calibrationState: DetectCalibrationState = DetectCalibrationState(),
    onStartCalibration: (nodeId: String, placement: DetectPlacement, fixtureLabel: String, initialOpenCloseState: String) -> Boolean = { _, _, _, _ -> false },
    onBeginPlacementGuidance: () -> Unit = {},
    onProceedOpenCloseTest: () -> Unit = {},
    onRetryCalibrationStep: () -> Unit = {},
    onContinueAfterOpenCloseTimeout: () -> Unit = {},
    onFinishCalibration: () -> Unit = {},
    onRestartCalibration: () -> Unit = {},
    onCancelCalibration: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    var setupCode by remember { mutableStateOf("") }
    var placement by remember { mutableStateOf(DetectPlacement.DOOR) }
    var whereId by remember { mutableIntStateOf(0) }
    var whereLabel by remember { mutableStateOf("Entryway") }
    var fixtureLabel by remember { mutableStateOf("Front Door") }
    var nameEdited by remember { mutableStateOf(false) }
    var quietOpen by remember { mutableStateOf(true) }
    // Defaults the old flow always saved alongside placement.
    val pathlight = DetectPathlight.LOW
    val chime = DetectChime.SINGLE

    val activeSensor = pairedSensor?.let { ps ->
        liveSensors.firstOrNull { it.nodeId == ps.nodeId } ?: ps
    }
    val inCalibration = calibrationState.active && calibrationState.fromPairing
    val currentStep = when {
        inCalibration -> 4
        pairedSensor != null -> 3
        pairing -> 2
        else -> 1
    }
    val latestInCalibration by rememberUpdatedState(inCalibration)
    val latestCancelCalibration by rememberUpdatedState(onCancelCalibration)

    DisposableEffect(Unit) {
        onDispose {
            if (latestInCalibration) {
                latestCancelCalibration()
            }
        }
    }

    NestScreen(
        title = if (inCalibration) "Set up open & close sensing" else "Add a Nest Detect",
        onBack = {
            if (inCalibration) onCancelCalibration()
            onBack()
        },
        modifier = modifier,
    ) {
        AddDetectProgress(
            current = currentStep,
            showCalibrate = DetectCalibrationPolicy.requiresCalibration(placement) || inCalibration,
        )
        Spacer(Modifier.height(4.dp))

        when (currentStep) {
            1 -> {
                // ── Step 1: get ready ──
                NestGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        NestDetectArtwork(
                            size = 136.dp,
                            placement = placement.wireName,
                            isOpen = false,
                            isOffline = false,
                        )
                        Spacer(Modifier.height(18.dp))
                        Text(
                            text = "Let's wake up your Detect",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(18.dp))
                        InstructionLine(1, "Pull the tab or press the button on the Detect until it flashes")
                        Spacer(Modifier.height(12.dp))
                        InstructionLine(2, "Find the 6-character setup code under the battery cover, next to the QR code")
                    }
                }

                if (!pairError.isNullOrBlank()) {
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = nestTint(NestAmber),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                            Icon(
                                Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = NestAmber,
                                modifier = Modifier.size(22.dp),
                            )
                            Spacer(Modifier.width(12.dp))
                            Column {
                                Text(
                                    "We couldn't connect",
                                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    "Check the setup code, wake the Detect again so it flashes, and keep it close to your Nest Guard. Then try once more.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    pairError,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                                )
                            }
                        }
                    }
                }

                NestSectionHeader("Setup code")
                NestGroupCard {
                    Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                        val codeStyle = MaterialTheme.typography.headlineSmall.copy(
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 6.sp,
                            textAlign = TextAlign.Center,
                        )
                        OutlinedTextField(
                            value = setupCode,
                            onValueChange = { raw ->
                                setupCode = raw.filter { it.isLetterOrDigit() }.uppercase().take(6)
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
                            "Six letters and numbers, no spaces.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.fillMaxWidth(),
                            textAlign = TextAlign.Center,
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                NestPrimaryButton(
                    text = "Connect",
                    enabled = setupCode.length == 6 && !pairing,
                    onClick = {
                        val codeCopy = setupCode
                        setupCode = ""
                        onPair(codeCopy, placement.wireName, whereId, whereLabel, fixtureLabel)
                    },
                )
            }

            2 -> {
                // ── Step 2: connecting ──
                NestGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 24.dp, vertical = 36.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        ConnectingRing(placement = placement.wireName)
                        Spacer(Modifier.height(24.dp))
                        Text(
                            text = "Connecting to your Nest Guard…",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Keep the Detect close to your Nest Guard. This can take up to a minute, so there's no need to do anything else.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }

            3 -> {
                // ── Step 3: place it ──
                val targetId = activeSensor?.nodeId.orEmpty()
                val live = activeSensor
                NestGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        NestDetectArtwork(
                            size = 112.dp,
                            placement = placement.wireName,
                            isOpen = live?.online == true && live.placementEnum != DetectPlacement.WALL && live.openCloseState == "OPEN",
                            isOffline = live?.online != true,
                        )
                        Spacer(Modifier.height(14.dp))
                        Text(
                            text = "Your Detect is connected",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Tell us where it will live so it knows what to watch for.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(12.dp))
                        if (live?.online == true) {
                            NestStatusPill(text = "Online", tint = NestHome)
                        } else {
                            NestStatusPill(text = "Waiting to check in", tint = NestAmber)
                        }
                    }
                }

                NestSectionHeader("Mounted on")
                NestGroupCard {
                    Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            DetectPlacement.entries.forEach { item ->
                                DetectChoiceChip(
                                    text = addPlacementWord(item),
                                    selected = item == placement,
                                    onClick = {
                                        placement = item
                                        if (!nameEdited) fixtureLabel = "$whereLabel ${addPlacementWord(item)}"
                                    },
                                )
                            }
                        }
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = when (placement) {
                                DetectPlacement.DOOR -> "Watches for opening, closing, and movement near the door."
                                DetectPlacement.WINDOW -> "Watches for opening and closing on this window."
                                DetectPlacement.WALL -> "Mounted solo on a wall to watch for movement only."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                NestSectionHeader("Room")
                NestGroupCard {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth().padding(16.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        PredefinedRooms.all.forEach { room ->
                            DetectChoiceChip(
                                text = room.name,
                                selected = room.id == whereId,
                                onClick = {
                                    whereId = room.id
                                    whereLabel = room.name
                                    if (!nameEdited) fixtureLabel = "${room.name} ${addPlacementWord(placement)}"
                                },
                            )
                        }
                    }
                }

                NestSectionHeader("Name")
                NestGroupCard {
                    Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                        OutlinedTextField(
                            value = fixtureLabel,
                            onValueChange = {
                                fixtureLabel = it.take(40)
                                nameEdited = true
                            },
                            placeholder = { Text("e.g. Front door") },
                            singleLine = true,
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    NestInsetDivider(startInset = 16.dp)
                    NestToggleRow(
                        title = "Quiet Open",
                        subtitle = "Press the sensor's button to open without a chime or alarm",
                        checked = quietOpen,
                        onCheckedChange = { quietOpen = it },
                    )
                }

                Spacer(Modifier.height(8.dp))
                val needsCalibration = DetectCalibrationPolicy.requiresCalibration(placement)
                NestPrimaryButton(
                    text = if (needsCalibration) "Save & set up sensing" else "Done",
                    enabled = !saving,
                    loading = saving,
                    onClick = {
                        val finalLabel = fixtureLabel.ifBlank { "Nest Detect" }
                        if (targetId.isNotEmpty()) {
                            onSaveConfig(
                                targetId,
                                DetectSettingsUpdate(
                                    placement = placement.wireName,
                                    majorFixtureType = placement.majorType,
                                    minorFixtureType = placement.defaultMinor,
                                    whereId = whereId,
                                    whereLabel = whereLabel,
                                    fixtureLabel = finalLabel,
                                    quietOpenEnabled = quietOpen,
                                    pathlightMode = pathlight.wireName,
                                    chimeMode = chime.wireName,
                                    motionEnabled = true,
                                ),
                            )
                        }
                        if (needsCalibration && targetId.isNotEmpty()) {
                            val started = onStartCalibration(
                                targetId,
                                placement,
                                finalLabel,
                                live?.openCloseState ?: "UNKNOWN",
                            )
                            if (!started) onDone()
                        } else {
                            onDone()
                        }
                    },
                )
            }

            else -> {
                // ── Step 4: calibrate open & close sensing (DOOR / WINDOW only) ──
                DetectCalibrationContent(
                    state = calibrationState,
                    skipLabel = "Skip for now",
                    onBeginPlacement = onBeginPlacementGuidance,
                    onProceedOpenClose = onProceedOpenCloseTest,
                    onRetryStep = onRetryCalibrationStep,
                    onContinueAfterTimeout = onContinueAfterOpenCloseTimeout,
                    onFinishVerify = onFinishCalibration,
                    onRestart = onRestartCalibration,
                    onSkipOrCancel = {
                        onCancelCalibration()
                        onDone()
                    },
                    onCompleteDone = {
                        onCancelCalibration()
                        onDone()
                    },
                )
            }
        }
    }
}

@Composable
private fun InstructionLine(number: Int, text: String) {
    val badgeBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        Box(
            modifier = Modifier
                .size(26.dp)
                .clip(CircleShape)
                .background(badgeBg),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = number.toString(),
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(12.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f).padding(top = 3.dp),
        )
    }
}

@Composable
private fun AddDetectProgress(
    current: Int,
    showCalibrate: Boolean = true,
) {
    val labels = if (showCalibrate) {
        listOf("Get ready", "Connect", "Place it", "Calibrate")
    } else {
        listOf("Get ready", "Connect", "Place it")
    }
    val stepWidth = if (showCalibrate) 64.dp else 72.dp
    val inactiveCircleBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        labels.forEachIndexed { index, label ->
            val n = index + 1
            val done = n < current
            val active = n == current
            if (index > 0) {
                val lineColor by animateColorAsState(
                    if (n <= current) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                    label = "addDetectLine",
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
                if (done || active) MaterialTheme.colorScheme.primary else inactiveCircleBg,
                label = "addDetectCircle",
            )
            Column(
                modifier = Modifier.width(stepWidth),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier.size(28.dp).clip(CircleShape).background(circleColor),
                    contentAlignment = Alignment.Center,
                ) {
                    if (done) {
                        Icon(
                            Icons.Rounded.Check,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(16.dp),
                        )
                    } else {
                        Text(
                            text = n.toString(),
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                            color = if (active) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium.copy(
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

@Composable
private fun ConnectingRing(
    placement: String,
    modifier: Modifier = Modifier,
) {
    val transition = rememberInfiniteTransition(label = "connecting")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1400, easing = LinearEasing)),
        label = "ringAngle",
    )
    val pulse by transition.animateFloat(
        initialValue = 0.94f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(1100, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "ringPulse",
    )
    val ring = MaterialTheme.colorScheme.primary
    Box(modifier = modifier.size(164.dp), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokeW = 5.dp.toPx()
            val inset = strokeW / 2f + 4.dp.toPx()
            val arcSize = Size(this.size.width - inset * 2f, this.size.height - inset * 2f)
            drawCircle(
                color = ring.copy(alpha = 0.06f),
                radius = (this.size.minDimension / 2f) * pulse,
            )
            drawArc(
                color = ring.copy(alpha = 0.16f),
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokeW),
            )
            drawArc(
                color = ring,
                startAngle = angle,
                sweepAngle = 100f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokeW, cap = StrokeCap.Round),
            )
        }
        NestDetectArtwork(
            size = 104.dp,
            placement = placement,
            isOpen = false,
            isOffline = false,
        )
    }
}
