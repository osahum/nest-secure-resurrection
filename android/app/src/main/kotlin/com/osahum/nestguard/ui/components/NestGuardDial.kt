package com.osahum.nestguard.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.ArmState
import com.osahum.nestguard.model.CountdownHelper
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome

/**
 * The Nest Guard, reimagined as a matte ceramic dome: soft ambient shadow, daylight sheen on the rim,
 * and a recessed channel where the light ring lives. The ring colour is the single source of truth for state.
 */
@Composable
fun NestGuardDial(
    online: Boolean,
    armMode: ArmMode,
    armState: ArmState,
    alarmState: AlarmState,
    countdownRemainingSec: Int,
    countdownTotalSec: Int,
    hasBlockingIssues: Boolean,
    pendingArmMode: ArmMode? = null,
    modifier: Modifier = Modifier,
) {
    val dark = nestIsDark()
    val isAlarming = alarmState == AlarmState.ALARMING
    val isCountdown = alarmState == AlarmState.PREALARMING || armState == ArmState.ARMING
    val isGuarding = online && !isAlarming && !isCountdown &&
        (armMode == ArmMode.HOME_AND_GUARDING || armMode == ArmMode.AWAY_AND_GUARDING)

    val litColor = when {
        isAlarming -> NestCrimson
        !online -> Color.Transparent
        isCountdown || hasBlockingIssues -> NestAmber
        armMode == ArmMode.HOME_AND_GUARDING -> NestHome
        armMode == ArmMode.AWAY_AND_GUARDING -> NestAway
        else -> Color.Transparent
    }
    val ringColor by animateColorAsState(litColor, tween(500), label = "ringColor")

    val transition = rememberInfiniteTransition(label = "dial")
    val breathe by transition.animateFloat(
        initialValue = 0.10f,
        targetValue = if (isAlarming) 0.50f else 0.24f,
        animationSpec = infiniteRepeatable(
            tween(if (isAlarming) 700 else 2600, easing = FastOutSlowInEasing),
            RepeatMode.Reverse,
        ),
        label = "breathe",
    )
    val ripple by transition.animateFloat(
        initialValue = 0.80f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(tween(1200, easing = LinearEasing), RepeatMode.Restart),
        label = "ripple",
    )

    val targetSweep = if (isCountdown && countdownTotalSec > 0) {
        (countdownRemainingSec.toFloat() / countdownTotalSec.toFloat()).coerceIn(0f, 1f)
    } else {
        1f
    }
    val sweep by animateFloatAsState(targetSweep, tween(900, easing = LinearEasing), label = "sweep")

    val domeTop = if (dark) Color(0xFF32373E) else Color(0xFFFFFFFF)
    val domeBottom = if (dark) Color(0xFF1D2126) else Color(0xFFECEAE3)
    val channel = if (dark) Color(0xFF131619) else Color(0xFFE5E2DA)
    val unlit = if (dark) Color(0xFF3A4047) else Color(0xFFD8D4CC)
    val outerRim = if (dark) Color.White.copy(alpha = 0.08f) else Color.Black.copy(alpha = 0.06f)

    val stateWord = when {
        isAlarming -> "Alarm"
        !online -> "Offline"
        armMode == ArmMode.HOME_AND_GUARDING -> "Home"
        armMode == ArmMode.AWAY_AND_GUARDING -> "Away"
        else -> "Off"
    }
    val a11y = "Nest Guard: $stateWord"
    val legibleAccent = if (dark && ringColor != Color.Transparent) {
        lerp(ringColor, Color.White, 0.22f)
    } else {
        ringColor
    }
    val legibleCrimson = if (dark) lerp(NestCrimson, Color.White, 0.22f) else NestCrimson
    val legibleAmber = if (dark) lerp(NestAmber, Color.White, 0.18f) else NestAmber

    Box(
        modifier = modifier.size(268.dp).semantics { contentDescription = a11y },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(size.width / 2f, size.height / 2f)
            val r = size.minDimension / 2f - 24.dp.toPx()

            if (isAlarming) {
                drawCircle(
                    color = NestCrimson.copy(alpha = (1f - ripple) * 0.45f),
                    radius = (size.minDimension / 2f) * ripple + 2.dp.toPx(),
                    center = c,
                    style = Stroke(width = 3.dp.toPx()),
                )
            }
            if (ringColor != Color.Transparent) {
                drawCircle(
                    brush = Brush.radialGradient(
                        listOf(ringColor.copy(alpha = breathe), Color.Transparent),
                        center = c,
                        radius = r + 24.dp.toPx(),
                    ),
                    radius = r + 24.dp.toPx(),
                    center = c,
                )
            }

            // Soft multi-layer ambient shadow under the ceramic dome
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(Color.Black.copy(alpha = if (dark) 0.56f else 0.15f), Color.Transparent),
                    center = c + Offset(0f, 12.dp.toPx()),
                    radius = r + 16.dp.toPx(),
                ),
                radius = r + 16.dp.toPx(),
                center = c + Offset(0f, 12.dp.toPx()),
            )
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(Color.Black.copy(alpha = if (dark) 0.44f else 0.09f), Color.Transparent),
                    center = c + Offset(0f, 4.dp.toPx()),
                    radius = r + 4.dp.toPx(),
                ),
                radius = r + 4.dp.toPx(),
                center = c + Offset(0f, 4.dp.toPx()),
            )

            // Ceramic body
            drawCircle(
                brush = Brush.linearGradient(
                    listOf(domeTop, domeBottom),
                    start = Offset(c.x - r, c.y - r),
                    end = Offset(c.x + r, c.y + r),
                ),
                radius = r,
                center = c,
            )

            // Crisp architectural rim hairline
            drawCircle(
                color = outerRim,
                radius = r - 0.5.dp.toPx(),
                center = c,
                style = Stroke(width = 1.dp.toPx()),
            )

            // Recessed light channel
            val channelR = r - 14.dp.toPx()
            val topLeft = Offset(c.x - channelR, c.y - channelR)
            val arcSize = Size(channelR * 2f, channelR * 2f)
            drawCircle(color = channel, radius = channelR, center = c, style = Stroke(width = 11.dp.toPx()))

            // Subtle concave dish sheen inside the light channel
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(
                        Color.White.copy(alpha = if (dark) 0.045f else 0.55f),
                        Color.Transparent,
                    ),
                    center = c - Offset(0f, channelR * 0.28f),
                    radius = channelR * 0.95f,
                ),
                radius = channelR - 6.dp.toPx(),
                center = c,
            )

            // Inner lip highlight
            drawCircle(
                color = Color.White.copy(alpha = if (dark) 0.06f else 0.72f),
                radius = channelR - 5.5.dp.toPx(),
                center = c,
                style = Stroke(width = 1.dp.toPx()),
            )

            // Diffused LED light ring
            if (ringColor == Color.Transparent) {
                drawCircle(color = unlit, radius = channelR, center = c, style = Stroke(width = 3.5.dp.toPx()))
            } else {
                drawArc(
                    color = ringColor.copy(alpha = 0.28f),
                    startAngle = -90f,
                    sweepAngle = 360f * sweep,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = 13.dp.toPx(), cap = StrokeCap.Round),
                )
                drawArc(
                    color = ringColor,
                    startAngle = -90f,
                    sweepAngle = 360f * sweep,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = 6.5.dp.toPx(), cap = StrokeCap.Round),
                )
                drawArc(
                    color = Color.White.copy(alpha = if (dark) 0.26f else 0.36f),
                    startAngle = -90f,
                    sweepAngle = 360f * sweep,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
                )
            }

            // Daylight sheen on the upper-left ceramic rim
            drawArc(
                color = Color.White.copy(alpha = if (dark) 0.14f else 0.92f),
                startAngle = 195f,
                sweepAngle = 80f,
                useCenter = false,
                topLeft = Offset(c.x - r + 1.5.dp.toPx(), c.y - r + 1.5.dp.toPx()),
                size = Size((r - 1.5.dp.toPx()) * 2f, (r - 1.5.dp.toPx()) * 2f),
                style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
            )
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            val onSurface = MaterialTheme.colorScheme.onSurface
            val muted = MaterialTheme.colorScheme.onSurfaceVariant
            if (isCountdown) {
                val remaining = countdownRemainingSec.coerceAtLeast(0)
                Text(
                    text = if (remaining >= 60) CountdownHelper.formatMmSs(remaining) else "$remaining",
                    style = MaterialTheme.typography.displayLarge.copy(
                        fontSize = if (remaining >= 60) 50.sp else 58.sp,
                        fontWeight = FontWeight.Light,
                    ),
                    color = onSurface,
                    maxLines = 1,
                    softWrap = false,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (alarmState == AlarmState.PREALARMING) "Time to disarm" else "Time to leave",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = legibleAmber,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                val icon = when {
                    isAlarming -> Icons.Rounded.NotificationsActive
                    !online -> Icons.Rounded.WifiOff
                    hasBlockingIssues -> Icons.Rounded.GppMaybe
                    armMode == ArmMode.HOME_AND_GUARDING -> Icons.Rounded.Home
                    armMode == ArmMode.AWAY_AND_GUARDING -> Icons.Rounded.Lock
                    else -> Icons.Rounded.LockOpen
                }
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = when {
                        isAlarming -> legibleCrimson
                        isGuarding -> legibleAccent
                        hasBlockingIssues -> legibleAmber
                        else -> muted
                    },
                    modifier = Modifier.size(24.dp),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stateWord,
                    style = MaterialTheme.typography.displayMedium.copy(
                        fontSize = 38.sp,
                        lineHeight = 42.sp,
                        fontWeight = FontWeight.Medium,
                    ),
                    color = if (isAlarming) legibleCrimson else onSurface,
                    textAlign = TextAlign.Center,
                    maxLines = 1,
                )
                Spacer(Modifier.height(2.dp))
                val sub = when {
                    isAlarming -> "Intrusion detected"
                    !online -> "Can't reach Guard"
                    pendingArmMode != null -> "Updating…"
                    hasBlockingIssues -> "Needs attention"
                    armMode != ArmMode.DISARMED -> "Guarding"
                    else -> "Not guarding"
                }
                Text(
                    text = sub,
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontWeight = if (isGuarding || isAlarming) FontWeight.Medium else FontWeight.Normal,
                    ),
                    color = when {
                        isAlarming -> legibleCrimson
                        isGuarding -> legibleAccent
                        hasBlockingIssues -> legibleAmber
                        else -> muted
                    },
                    textAlign = TextAlign.Center,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
