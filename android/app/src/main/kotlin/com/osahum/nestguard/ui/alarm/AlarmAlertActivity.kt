package com.osahum.nestguard.ui.alarm

import android.app.KeyguardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.osahum.nestguard.alarm.AlarmNotificationManager
import com.osahum.nestguard.alarm.AlarmSoundPlayer
import com.osahum.nestguard.data.GuardApiClient
import com.osahum.nestguard.data.SettingsPrefs
import com.osahum.nestguard.model.CountdownHelper
import com.osahum.nestguard.model.EmergencyContact
import com.osahum.nestguard.ui.components.NestAvatar
import com.osahum.nestguard.ui.components.NestBottomSheet
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.PinPadModalSheet
import com.osahum.nestguard.ui.theme.NestAlabaster
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestGuardTheme
import com.osahum.nestguard.ui.theme.NestHome
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class AlarmAlertActivity : ComponentActivity() {
    private val apiClient = GuardApiClient()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
            (getSystemService(KEYGUARD_SERVICE) as? KeyguardManager)?.requestDismissKeyguard(this, null)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                    WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON,
            )
        }
        enableEdgeToEdge()

        val level = intent.getStringExtra(EXTRA_LEVEL) ?: "ALARMING"
        val source = intent.getStringExtra(EXTRA_SOURCE) ?: "Activity detected at Nest Guard"
        val prealarmSec = intent.getIntExtra(EXTRA_PREALARM_SEC, 30)
        val isTest = intent.getBooleanExtra(EXTRA_IS_TEST, false)

        setContent {
            NestGuardTheme(darkTheme = true) {
                var showPinPad by remember { mutableStateOf(false) }
                var showContacts by remember { mutableStateOf(false) }
                var showGuidance by remember { mutableStateOf(false) }
                var pinError by remember { mutableStateOf<String?>(null) }
                var submitting by remember { mutableStateOf(false) }
                val scope = rememberCoroutineScope()
                val prefs = remember { SettingsPrefs(this) }
                val cfg = remember { prefs.load() }

                AlarmAlertContent(
                    level = level,
                    source = source,
                    initialCountdownSec = prealarmSec,
                    isTest = isTest,
                    onSilencePhone = {
                        AlarmSoundPlayer.stopAlarm()
                        AlarmNotificationManager.cancelAlarmNotification(this)
                        finish()
                    },
                    onTapDisarm = {
                        pinError = null
                        showPinPad = true
                    },
                    onCallContact = { showContacts = true },
                    onShowGuidance = { showGuidance = true },
                )

                if (showPinPad) {
                    PinPadModalSheet(
                        title = "Turn off alarm",
                        subtitle = if (isTest) "Test preview · enter any 4 digits to close" else "Enter your Nest Guard passcode",
                        errorMessage = pinError,
                        submitting = submitting,
                        onDismiss = { showPinPad = false },
                        onSubmitPin = { pin ->
                            if (isTest) {
                                AlarmSoundPlayer.stopAlarm()
                                AlarmNotificationManager.cancelAlarmNotification(this)
                                finish()
                                return@PinPadModalSheet
                            }
                            submitting = true
                            pinError = null
                            scope.launch {
                                try {
                                    val res = apiClient.disarmGuard(prefs.load(), pin)
                                    if (res.ok) {
                                        AlarmSoundPlayer.stopAlarm()
                                        AlarmNotificationManager.cancelAlarmNotification(this@AlarmAlertActivity)
                                        finish()
                                    } else {
                                        pinError = res.error ?: res.detail.ifBlank {
                                            "Couldn't turn off the alarm. Check your passcode and try again."
                                        }
                                    }
                                } catch (e: Exception) {
                                    pinError = e.message ?: "Incorrect passcode"
                                } finally {
                                    submitting = false
                                }
                            }
                        },
                    )
                }

                if (showContacts) {
                    EmergencyContactsSheet(
                        contacts = cfg.emergencyContacts,
                        onDial = { number ->
                            val dial = Intent(Intent.ACTION_DIAL, Uri.parse("tel:${Uri.encode(number)}"))
                            startActivity(dial)
                        },
                        onDismiss = { showContacts = false },
                    )
                }

                if (showGuidance) {
                    AlarmGuidanceSheet(onDismiss = { showGuidance = false })
                }
            }
        }
    }

    companion object {
        const val EXTRA_LEVEL = "extra_level"
        const val EXTRA_SOURCE = "extra_source"
        const val EXTRA_PREALARM_SEC = "extra_prealarm_sec"
        const val EXTRA_ARM_MODE = "extra_arm_mode"
        const val EXTRA_IS_TEST = "extra_is_test"
    }
}

@Composable
private fun EmergencyContactsSheet(
    contacts: List<EmergencyContact>,
    onDial: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    NestBottomSheet(
        onDismiss = onDismiss,
        title = "Call someone you trust",
        subtitle = if (contacts.isEmpty()) {
            "No contacts saved yet. Add people in Settings under Emergency contacts, or call emergency services."
        } else {
            "Tap a contact to open your phone dialer."
        },
    ) {
        if (contacts.isNotEmpty()) {
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                contacts.forEachIndexed { index, c ->
                    if (index > 0) NestInsetDivider(startInset = 70.dp)
                    NestListRow(
                        title = c.name,
                        subtitle = c.phone,
                        leading = { NestAvatar(name = c.name, size = 40.dp) },
                        showChevron = false,
                        trailing = {
                            Icon(
                                imageVector = Icons.Rounded.Call,
                                contentDescription = "Call ${c.name}",
                                tint = NestHome,
                            )
                        },
                        onClick = { onDial(c.phone) },
                    )
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
        NestPrimaryButton(
            text = "Call emergency services (911)",
            onClick = { onDial("911") },
            color = NestCrimson,
        )
    }
}

@Composable
private fun AlarmGuidanceSheet(onDismiss: () -> Unit) {
    NestBottomSheet(
        onDismiss = onDismiss,
        title = "What to do during an alarm",
        subtitle = "Stay calm and take these steps in order.",
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            GuidanceStep(
                number = "1",
                text = "If you're away and think someone broke in, stay outside and keep your distance.",
            )
            GuidanceStep(
                number = "2",
                text = "Call family or local emergency services using \"Call a contact\".",
            )
            GuidanceStep(
                number = "3",
                text = "If it was a mistake, enter your passcode to silence Nest Guard right away.",
            )
        }
        Spacer(modifier = Modifier.height(20.dp))
        NestPrimaryButton(text = "Got it", onClick = onDismiss)
    }
}

@Composable
private fun GuidanceStep(number: String, text: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            modifier = Modifier
                .padding(top = 2.dp)
                .size(24.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surfaceContainer),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = number,
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        Text(
            text = text,
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
fun AlarmAlertContent(
    level: String,
    source: String,
    initialCountdownSec: Int,
    isTest: Boolean,
    onSilencePhone: () -> Unit,
    onTapDisarm: () -> Unit,
    onCallContact: () -> Unit = {},
    onShowGuidance: () -> Unit = {},
) {
    val isCritical = level == "ALARMING"
    val accent = if (isCritical) NestCrimson else NestAmber
    val deepTop = if (isCritical) Color(0xFF3E0F0C) else Color(0xFF3D2506)
    // Slightly pulled toward the deep tone so white text keeps strong contrast at the bottom.
    val bottom = if (isCritical) accent else lerp(accent, deepTop, 0.24f)
    val onAccentInk = deepTop

    var remainingSec by remember(initialCountdownSec) { mutableIntStateOf(initialCountdownSec) }
    LaunchedEffect(level, initialCountdownSec) {
        if (!isCritical) {
            while (remainingSec > 0) {
                delay(1000L)
                remainingSec -= 1
            }
        }
    }

    val wave = rememberInfiniteTransition(label = "alarmPulse").animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(3600, easing = LinearEasing), RepeatMode.Restart),
        label = "pulseWave",
    )

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(deepTop, bottom)))
            .drawBehind {
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(Color.White.copy(alpha = 0.16f), Color.Transparent),
                        center = Offset(size.width / 2f, size.height * 0.34f),
                        radius = size.width * 0.92f,
                    ),
                )
            }
            .systemBarsPadding()
            .padding(horizontal = 24.dp, vertical = 16.dp),
    ) {
        val compact = maxHeight < 740.dp
        val pulseSize = if (compact) 180.dp else 212.dp
        val medallionSize = if (compact) 92.dp else 104.dp
        val iconSize = if (compact) 42.dp else 48.dp
        val countdownFontSize = if (compact) 60.sp else 68.sp
        val countdownLineHeight = if (compact) 66.sp else 74.sp

        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Surface(
                color = Color.White.copy(alpha = 0.14f),
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(0.75.dp, Color.White.copy(alpha = 0.18f)),
            ) {
                Text(
                    text = when {
                        isTest -> "Test alert"
                        isCritical -> "Security alarm"
                        else -> "Entry detected"
                    },
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = Color.White,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                )
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Box(
                    modifier = Modifier.size(pulseSize),
                    contentAlignment = Alignment.Center,
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val c = Offset(size.width / 2f, size.height / 2f)
                        val rMax = size.minDimension / 2f
                        val rMin = rMax * 0.48f
                        for (i in 0 until 3) {
                            val p = (wave.value + i / 3f) % 1f
                            drawCircle(
                                color = Color.White.copy(alpha = (1f - p) * 0.34f),
                                radius = rMin + (rMax - rMin) * p,
                                center = c,
                                style = Stroke(width = 2.dp.toPx()),
                            )
                        }
                        drawCircle(
                            color = Color.White.copy(alpha = 0.12f),
                            radius = rMax * 0.60f,
                            center = c,
                        )
                    }
                    Box(
                        modifier = Modifier
                            .size(medallionSize)
                            .clip(CircleShape)
                            .background(NestAlabaster),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = if (isCritical) Icons.Rounded.NotificationsActive else Icons.Rounded.Timer,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(iconSize),
                        )
                    }
                }

                Spacer(modifier = Modifier.height(if (compact) 14.dp else 18.dp))

                if (isCritical) {
                    Text(
                        text = "Alarm",
                        style = MaterialTheme.typography.displayMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = Color.White,
                        textAlign = TextAlign.Center,
                    )
                } else {
                    Text(
                        text = "Time to disarm",
                        style = MaterialTheme.typography.titleMedium,
                        color = Color.White.copy(alpha = 0.86f),
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = CountdownHelper.formatMmSs(remainingSec),
                        style = MaterialTheme.typography.displayLarge.copy(
                            fontSize = countdownFontSize,
                            lineHeight = countdownLineHeight,
                            fontWeight = FontWeight.Light,
                            fontFeatureSettings = "tnum",
                        ),
                        color = Color.White,
                        textAlign = TextAlign.Center,
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = source,
                    style = MaterialTheme.typography.titleLarge,
                    color = Color.White,
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = if (isCritical) {
                        "Your siren is sounding. Enter your passcode to turn it off."
                    } else {
                        "Disarm before the countdown ends to keep the siren quiet."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color.White.copy(alpha = 0.84f),
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(horizontal = 8.dp),
                )
            }

            Button(
                onClick = onTapDisarm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = NestAlabaster,
                    contentColor = onAccentInk,
                ),
                shape = RoundedCornerShape(30.dp),
                elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(58.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.LockOpen,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = if (isCritical) "Turn off alarm" else "Disarm now",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                AlertSecondaryPillButton(
                    icon = Icons.Rounded.Call,
                    label = "Call a contact",
                    onClick = onCallContact,
                    modifier = Modifier.weight(1f),
                )
                AlertSecondaryPillButton(
                    icon = Icons.Rounded.Info,
                    label = "What to do",
                    onClick = onShowGuidance,
                    modifier = Modifier.weight(1f),
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            TextButton(
                onClick = onSilencePhone,
                colors = ButtonDefaults.textButtonColors(contentColor = Color.White.copy(alpha = 0.82f)),
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text("Silence this phone", style = MaterialTheme.typography.labelLarge)
            }
        }
    }
}

@Composable
private fun AlertSecondaryPillButton(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Button(
        onClick = onClick,
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(22.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = Color.White.copy(alpha = 0.14f),
            contentColor = Color.White,
        ),
        border = BorderStroke(0.75.dp, Color.White.copy(alpha = 0.20f)),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            modifier = Modifier.size(16.dp),
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
