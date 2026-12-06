package com.osahum.nestguard.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.ui.DetectCalibrationPhase
import com.osahum.nestguard.ui.DetectCalibrationStage
import com.osahum.nestguard.ui.DetectCalibrationState
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestStone

@Composable
fun DetectCalibrationSheet(
    state: DetectCalibrationState,
    onBeginPlacement: () -> Unit,
    onProceedOpenClose: () -> Unit,
    onRetryStep: () -> Unit,
    onContinueAfterTimeout: () -> Unit,
    onFinishVerify: () -> Unit,
    onRestart: () -> Unit,
    onCancel: () -> Unit,
    onCompleteDone: () -> Unit,
) {
    NestBottomSheet(
        onDismiss = {
            if (state.phase is DetectCalibrationPhase.Completed ||
                state.phase is DetectCalibrationPhase.VerificationFailed
            ) {
                onCompleteDone()
            } else {
                onCancel()
            }
        },
        title = "Set up open & close sensing",
        subtitle = state.fixtureLabel,
    ) {
        DetectCalibrationContent(
            state = state,
            skipLabel = "Cancel",
            onBeginPlacement = onBeginPlacement,
            onProceedOpenClose = onProceedOpenClose,
            onRetryStep = onRetryStep,
            onContinueAfterTimeout = onContinueAfterTimeout,
            onFinishVerify = onFinishVerify,
            onRestart = onRestart,
            onSkipOrCancel = onCancel,
            onCompleteDone = onCompleteDone,
            wrapInCard = false,
        )
    }
}

@Composable
fun DetectCalibrationContent(
    state: DetectCalibrationState,
    onBeginPlacement: () -> Unit,
    onProceedOpenClose: () -> Unit,
    onRetryStep: () -> Unit,
    onContinueAfterTimeout: () -> Unit,
    onFinishVerify: () -> Unit,
    onRestart: () -> Unit,
    onSkipOrCancel: () -> Unit,
    onCompleteDone: () -> Unit,
    modifier: Modifier = Modifier,
    skipLabel: String = if (state.fromPairing) "Skip for now" else "Cancel",
    wrapInCard: Boolean = true,
) {
    val phase = state.phase
    val fixtureWord = state.fixtureWord
    val fixtureTitle = fixtureWord.replaceFirstChar { it.uppercase() }
    val showGreenRing = phase is DetectCalibrationPhase.PlacementSettling ||
        phase is DetectCalibrationPhase.PlacementSettled ||
        phase is DetectCalibrationPhase.Completed

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        CalibrationStageStepper(
            currentStage = state.stage,
            completedAll = phase is DetectCalibrationPhase.Completed,
        )

        val body: @Composable () -> Unit = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = if (wrapInCard) 20.dp else 4.dp, vertical = if (wrapInCard) 22.dp else 8.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                CalibrationArtworkHero(
                    placementWire = state.placement.wireName,
                    isOpen = state.liveOpenCloseState.equals("OPEN", ignoreCase = true) && !showGreenRing,
                    showSteadyGreenRing = showGreenRing,
                    showCompletedBadge = phase is DetectCalibrationPhase.Completed,
                )

                Spacer(Modifier.height(14.dp))
                LiveSensorStatePill(
                    openCloseState = state.liveOpenCloseState,
                    detectedOverride = (phase as? DetectCalibrationPhase.OpenClosePrompt)?.takeIf { it.detected },
                )
                Spacer(Modifier.height(14.dp))

                when (phase) {
                    DetectCalibrationPhase.Inactive,
                    DetectCalibrationPhase.ReadyForPlacement,
                    -> {
                        Text(
                            text = "Close the $fixtureWord",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Make sure the Detect and magnet are mounted and the $fixtureWord is fully closed before starting magnet placement.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(14.dp))
                        WakeDetectTipBanner()
                    }

                    is DetectCalibrationPhase.SendingPlacementGuidance -> {
                        BusyStageBlock(
                            title = "Starting magnet placement…",
                            detail = "Contacting Detect (attempt ${phase.attempt} of ${phase.maxAttempts})",
                        )
                        Spacer(Modifier.height(14.dp))
                        WakeDetectTipBanner()
                    }

                    is DetectCalibrationPhase.PlacementSettling -> {
                        Text(
                            text = "Check for a steady green ring",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "With the $fixtureWord closed, the light ring on your Detect should glow steady green. Adjust the magnet closer if it's off or flashing.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(16.dp))
                        val progress = if (phase.totalSeconds > 0) {
                            1f - (phase.secondsRemaining.toFloat() / phase.totalSeconds.toFloat())
                        } else {
                            1f
                        }
                        LinearProgressIndicator(
                            progress = { progress.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(CircleShape),
                            color = NestHome,
                            trackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Settling magnet calibration · ${phase.secondsRemaining}s remaining",
                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    DetectCalibrationPhase.PlacementSettled -> {
                        Text(
                            text = "Steady green ring confirmed?",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Magnet placement has settled. Keep the $fixtureWord closed and continue to the open & close test.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }

                    is DetectCalibrationPhase.SendingOpenCloseTest -> {
                        BusyStageBlock(
                            title = "Starting open & close test…",
                            detail = "Switching Detect mode (attempt ${phase.attempt} of ${phase.maxAttempts})",
                        )
                        Spacer(Modifier.height(14.dp))
                        WakeDetectTipBanner()
                    }

                    is DetectCalibrationPhase.OpenClosePrompt -> {
                        OpenCloseRoundStrip(
                            currentRound = phase.round,
                            totalRounds = phase.totalRounds,
                            expectingOpen = phase.expectingOpen,
                            detected = phase.detected,
                        )
                        Spacer(Modifier.height(12.dp))
                        val headline = when {
                            phase.detected && phase.expectingOpen -> "$fixtureTitle open detected"
                            phase.detected && !phase.expectingOpen -> "$fixtureTitle closed detected"
                            phase.expectingOpen -> "Open the $fixtureWord"
                            else -> "Close the $fixtureWord"
                        }
                        Text(
                            text = headline,
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        when {
                            phase.detected -> {
                                Text(
                                    text = "Great — moving to the next step…",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = NestHome,
                                    textAlign = TextAlign.Center,
                                )
                            }

                            phase.timedOut -> {
                                TimeoutWarningBanner(
                                    fixtureWord = fixtureWord,
                                    expectingOpen = phase.expectingOpen,
                                    currentState = state.liveOpenCloseState,
                                )
                            }

                            else -> {
                                Text(
                                    text = "Round ${phase.round} of ${phase.totalRounds} · Waiting for sensor to report ${if (phase.expectingOpen) "Open" else "Closed"}…",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                                Spacer(Modifier.height(14.dp))
                                LinearProgressIndicator(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(5.dp)
                                        .clip(CircleShape),
                                    color = MaterialTheme.colorScheme.primary,
                                    trackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                )
                            }
                        }
                    }

                    is DetectCalibrationPhase.ReadyForIdle -> {
                        Text(
                            text = "Keep the $fixtureWord closed",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "We'll return your Detect to normal monitoring and verify it reports Closed.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }

                    is DetectCalibrationPhase.SendingIdle -> {
                        BusyStageBlock(
                            title = "Returning to normal mode…",
                            detail = "Finishing setup (attempt ${phase.attempt} of ${phase.maxAttempts})",
                        )
                        Spacer(Modifier.height(14.dp))
                        WakeDetectTipBanner()
                    }

                    is DetectCalibrationPhase.VerifyingClosed -> {
                        BusyStageBlock(
                            title = "Verifying Closed state…",
                            detail = "Keep the $fixtureWord closed while we confirm the final reading.",
                        )
                    }

                    is DetectCalibrationPhase.Completed -> {
                        Text(
                            text = "Open & close sensing is ready!",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Open the $fixtureWord once to confirm Nest Guard chimes.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        if (!phase.allChecksSmooth) {
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = "Some test steps were slow to report—open and close it once more to be sure.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )
                        }
                    }

                    is DetectCalibrationPhase.VerificationFailed -> {
                        Text(
                            text = "Still reporting ${prettyOpenCloseLabel(phase.finalState)}",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "With the $fixtureWord closed, the Detect reported ${prettyOpenCloseLabel(phase.finalState)} instead of Closed. Check the magnet alignment so the ring glows steady green in Step 1, then run setup again.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }

                    is DetectCalibrationPhase.Error -> {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = nestTint(NestAmber),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(14.dp),
                                verticalAlignment = Alignment.Top,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = NestAmber,
                                    modifier = Modifier.size(22.dp),
                                )
                                Spacer(Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "Detect didn't respond",
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = "Press the Detect's button once if it's asleep, then try again.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = phase.message,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.75f),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        if (wrapInCard) {
            NestGroupCard { body() }
        } else {
            body()
        }

        // ── Actions ──
        when (phase) {
            DetectCalibrationPhase.Inactive,
            DetectCalibrationPhase.ReadyForPlacement,
            -> {
                NestPrimaryButton(
                    text = "Start magnet check",
                    onClick = onBeginPlacement,
                )
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            is DetectCalibrationPhase.SendingPlacementGuidance,
            is DetectCalibrationPhase.SendingOpenCloseTest,
            is DetectCalibrationPhase.SendingIdle,
            is DetectCalibrationPhase.VerifyingClosed,
            -> {
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            is DetectCalibrationPhase.PlacementSettling -> {
                NestPrimaryButton(
                    text = "Continue in ${phase.secondsRemaining}s",
                    enabled = false,
                    onClick = {},
                )
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            DetectCalibrationPhase.PlacementSettled -> {
                NestPrimaryButton(
                    text = "Continue to open & close test",
                    onClick = onProceedOpenClose,
                )
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            is DetectCalibrationPhase.OpenClosePrompt -> {
                if (phase.timedOut) {
                    NestPrimaryButton(
                        text = "Try again",
                        onClick = onRetryStep,
                    )
                    NestSecondaryButton(
                        text = "Continue anyway",
                        onClick = onContinueAfterTimeout,
                    )
                }
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            is DetectCalibrationPhase.ReadyForIdle -> {
                NestPrimaryButton(
                    text = "Finish & verify",
                    onClick = onFinishVerify,
                )
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            is DetectCalibrationPhase.Completed -> {
                NestPrimaryButton(
                    text = "Done",
                    onClick = onCompleteDone,
                    color = NestHome,
                )
            }

            is DetectCalibrationPhase.VerificationFailed -> {
                NestPrimaryButton(
                    text = "Run setup again",
                    onClick = onRestart,
                )
                NestSecondaryButton(
                    text = "Close",
                    onClick = onCompleteDone,
                )
            }

            is DetectCalibrationPhase.Error -> {
                NestPrimaryButton(
                    text = "Try again",
                    onClick = onRetryStep,
                )
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    NestTextAction(
                        text = skipLabel,
                        onClick = onSkipOrCancel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun CalibrationStageStepper(
    currentStage: DetectCalibrationStage,
    completedAll: Boolean,
) {
    val stages = DetectCalibrationStage.entries
    val inactiveCircleBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp, vertical = 4.dp),
        verticalAlignment = Alignment.Top,
    ) {
        stages.forEachIndexed { index, stage ->
            val done = completedAll || stage.stepNumber < currentStage.stepNumber
            val active = !completedAll && stage == currentStage
            if (index > 0) {
                val lineColor by animateColorAsState(
                    if (done || active) NestHome else MaterialTheme.colorScheme.outlineVariant,
                    label = "calStepLine",
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .padding(top = 12.dp)
                        .height(2.dp)
                        .clip(CircleShape)
                        .background(lineColor),
                )
            }
            val circleColor by animateColorAsState(
                when {
                    done -> NestHome
                    active -> MaterialTheme.colorScheme.primary
                    else -> inactiveCircleBg
                },
                label = "calStepCircle",
            )
            Column(
                modifier = Modifier.width(84.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(26.dp)
                        .clip(CircleShape)
                        .background(circleColor),
                    contentAlignment = Alignment.Center,
                ) {
                    if (done) {
                        Icon(
                            imageVector = Icons.Rounded.Check,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(15.dp),
                        )
                    } else {
                        Text(
                            text = stage.stepNumber.toString(),
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                            color = if (active) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Spacer(Modifier.height(5.dp))
                Text(
                    text = stage.label,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontWeight = if (active || done) FontWeight.SemiBold else FontWeight.Medium,
                    ),
                    color = if (active || done) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

@Composable
private fun CalibrationArtworkHero(
    placementWire: String,
    isOpen: Boolean,
    showSteadyGreenRing: Boolean,
    showCompletedBadge: Boolean,
    size: Dp = 136.dp,
) {
    val dark = nestIsDark()
    val pulse = if (showSteadyGreenRing && !showCompletedBadge) {
        val transition = rememberInfiniteTransition(label = "greenRing")
        val value by transition.animateFloat(
            initialValue = 0.90f,
            targetValue = 1.0f,
            animationSpec = infiniteRepeatable(
                animation = tween(1400, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "greenRingPulse",
        )
        value
    } else {
        1f
    }

    Box(modifier = Modifier.size(size), contentAlignment = Alignment.Center) {
        if (showSteadyGreenRing) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val c = Offset(this.size.width / 2f, this.size.height / 2f)
                val r = this.size.minDimension / 2f
                drawCircle(
                    brush = Brush.radialGradient(
                        colorStops = arrayOf(
                            0.45f to NestHome.copy(alpha = (if (dark) 0.34f else 0.22f) * pulse),
                            0.85f to NestHome.copy(alpha = (if (dark) 0.14f else 0.08f) * pulse),
                            1.00f to Color.Transparent,
                        ),
                        center = c,
                        radius = r,
                    ),
                    radius = r,
                    center = c,
                )
                drawCircle(
                    color = NestHome,
                    radius = r - 3.dp.toPx(),
                    center = c,
                    style = Stroke(width = 3.dp.toPx()),
                )
            }
        }

        NestDetectArtwork(
            size = if (showSteadyGreenRing) size - 20.dp else size - 12.dp,
            placement = placementWire,
            isOpen = isOpen,
            isOffline = false,
        )

        if (showCompletedBadge) {
            Box(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(4.dp)
                    .size(34.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surface),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = null,
                    tint = NestHome,
                    modifier = Modifier.size(28.dp),
                )
            }
        }
    }
}

@Composable
private fun LiveSensorStatePill(
    openCloseState: String,
    detectedOverride: DetectCalibrationPhase.OpenClosePrompt?,
) {
    if (detectedOverride != null) {
        val label = if (detectedOverride.expectingOpen) "Detected: Open" else "Detected: Closed"
        NestStatusPill(text = label, tint = NestHome)
        return
    }
    val (label, tint) = when {
        openCloseState.equals("CLOSED", ignoreCase = true) -> "Live state: Closed" to NestHome
        openCloseState.equals("OPEN", ignoreCase = true) -> "Live state: Open" to NestAmber
        else -> "Live state: Checking…" to NestStone
    }
    NestStatusPill(text = label, tint = tint)
}

@Composable
private fun OpenCloseRoundStrip(
    currentRound: Int,
    totalRounds: Int,
    expectingOpen: Boolean,
    detected: Boolean,
) {
    val totalSteps = totalRounds * 2
    val currentIndex = ((currentRound - 1) * 2) + if (expectingOpen) 0 else 1
    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        for (i in 0 until totalSteps) {
            val isOpenStep = i % 2 == 0
            val label = if (isOpenStep) "Open" else "Close"
            val done = i < currentIndex || (i == currentIndex && detected)
            val active = i == currentIndex && !detected
            val bg = when {
                done -> nestTint(NestHome)
                active -> nestTint(MaterialTheme.colorScheme.primary)
                else -> MaterialTheme.colorScheme.surfaceContainer
            }
            val fg = when {
                done -> NestHome
                active -> MaterialTheme.colorScheme.primary
                else -> MaterialTheme.colorScheme.onSurfaceVariant
            }
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(bg)
                    .padding(horizontal = 10.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (done) {
                    Icon(
                        imageVector = Icons.Rounded.Check,
                        contentDescription = null,
                        tint = fg,
                        modifier = Modifier.size(13.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                }
                Text(
                    text = "${(i / 2) + 1}·$label",
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontWeight = if (active || done) FontWeight.SemiBold else FontWeight.Medium,
                    ),
                    color = fg,
                    maxLines = 1,
                )
            }
        }
    }
}

@Composable
private fun BusyStageBlock(
    title: String,
    detail: String,
) {
    CircularProgressIndicator(
        modifier = Modifier.size(28.dp),
        strokeWidth = 2.75.dp,
        color = MaterialTheme.colorScheme.primary,
    )
    Spacer(Modifier.height(12.dp))
    Text(
        text = title,
        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
        color = MaterialTheme.colorScheme.onSurface,
        textAlign = TextAlign.Center,
    )
    Spacer(Modifier.height(4.dp))
    Text(
        text = detail,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
    )
}

@Composable
private fun WakeDetectTipBanner() {
    val bg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.TouchApp,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(18.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = "Press the Detect's button once if it's asleep.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun TimeoutWarningBanner(
    fixtureWord: String,
    expectingOpen: Boolean,
    currentState: String,
) {
    val actionWord = if (expectingOpen) "opening" else "closing"
    val expectedLabel = if (expectingOpen) "Open" else "Closed"
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = nestTint(NestAmber),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = NestAmber,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text = "Still reporting ${prettyOpenCloseLabel(currentState)} instead of $expectedLabel. Try $actionWord the $fixtureWord again, or press the Detect's button once to wake it.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}

private fun prettyOpenCloseLabel(raw: String): String = when {
    raw.equals("OPEN", ignoreCase = true) -> "Open"
    raw.equals("CLOSED", ignoreCase = true) -> "Closed"
    else -> "Unknown"
}
