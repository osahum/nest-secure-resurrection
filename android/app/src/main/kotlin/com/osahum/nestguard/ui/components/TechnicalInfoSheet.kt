package com.osahum.nestguard.ui.components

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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.model.DiagnosticCheck
import com.osahum.nestguard.model.DiagnosticStatus
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.HealthAlert
import com.osahum.nestguard.model.LastContactHelper
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome

// ───────────────────────── technical info ─────────────────────────

@Composable
fun TechnicalInfoModalSheet(
    homeName: String,
    status: GuardStatus,
    onDismiss: () -> Unit,
) {
    NestBottomSheet(onDismiss = onDismiss) {
        TechnicalInfoContent(
            homeName = homeName,
            status = status,
            onClose = onDismiss,
        )
    }
}

@Composable
fun TechnicalInfoContent(
    homeName: String,
    status: GuardStatus,
    onClose: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val device = status.device
    val power = status.power
    val cell = device.cellular
    val sheetGroupColor = MaterialTheme.colorScheme.surfaceContainerLow

    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = "Technical info",
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
        val where = listOf(device.guardRoom, device.guardLabel, homeName)
            .filter { it.isNotBlank() }
            .joinToString(" · ")
        if (where.isNotBlank()) {
            Spacer(Modifier.height(2.dp))
            Text(
                text = where,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Handy if you ever need to talk to support. Press and hold a value to copy it.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        SelectionContainer {
            Column(modifier = Modifier.fillMaxWidth()) {
                TechSection("Nest Guard")
                NestGroupCard(containerColor = sheetGroupColor) {
                    TechRow("Model", device.modelLabel)
                    NestInsetDivider()
                    TechRow("Product", device.product)
                    NestInsetDivider()
                    TechRow("Serial number", device.serialNumber ?: "—")
                    NestInsetDivider()
                    TechRow("Device ID", device.nodeId.ifBlank { "—" })
                    NestInsetDivider()
                    TechRow("Software version", device.swVersion ?: "—")
                    NestInsetDivider()
                    TechRow("Hardware revision", device.hwRevision?.toString() ?: "—")
                    NestInsetDivider()
                    TechRow("Manufactured", device.mfgDate ?: "—")
                    NestInsetDivider()
                    TechRow("Network ID", device.fabricId ?: "—")
                }

                TechSection("Power")
                NestGroupCard(containerColor = sheetGroupColor) {
                    TechRow("Mains power", if (power.acPresent) "Plugged in" else "Not plugged in")
                    NestInsetDivider()
                    TechRow(
                        "Backup battery",
                        if (power.batteryMv != null) {
                            val health = when (power.batteryHealth) {
                                "VERY_LOW", "LOW" -> "Low"
                                "OK" -> "Good"
                                else -> "Unknown"
                            }
                            val extra = if (power.charging) ", charging" else ""
                            "$health · ${power.batteryPct ?: 0}% (${power.batteryMv} mV$extra)"
                        } else {
                            "Unknown"
                        },
                    )
                }

                TechSection("Connection")
                NestGroupCard(containerColor = sheetGroupColor) {
                    TechRow("Status", if (status.online) "Online" else "Offline")
                    NestInsetDivider()
                    TechRow("Last contact", LastContactHelper.formatLastContact(status.subscription, status.online))
                    NestInsetDivider()
                    TechRow(
                        "Updates received",
                        "${status.subscription.notifyCount} updates · ${status.subscription.keepaliveCount} check-ins",
                    )
                    NestInsetDivider()
                    TechRow("Key ID", status.subscription.keyId ?: "—")
                    NestInsetDivider()
                    TechRow("Cellular backup", listOfNotNull(cell?.vendor, cell?.model).joinToString(" ").ifBlank { "Unavailable" })
                    NestInsetDivider()
                    TechRow("Cellular firmware", cell?.firmware ?: "—")
                    NestInsetDivider()
                    TechRow("Cellular region", cell?.country ?: "—")
                }

                TechSection("Checks")
                NestGroupCard(containerColor = sheetGroupColor) {
                    TechRow("Tamper", if (status.tamperState == "CLEAR") "All clear" else status.tamperState)
                    NestInsetDivider()
                    TechRow("Movement", if (status.ambientMotionDetected) "Movement seen" else "None right now")
                }
            }
        }

        if (onClose != null) {
            Spacer(Modifier.height(20.dp))
            NestPrimaryButton(text = "Done", onClick = onClose)
        }
    }
}

@Composable
private fun TechSection(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(start = 6.dp, top = 20.dp, bottom = 8.dp),
    )
}

@Composable
private fun TechRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 13.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.42f),
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(0.58f),
        )
    }
}

// ───────────────────────── health alerts ─────────────────────────

@Composable
fun HealthAlertsModalSheet(
    alerts: List<HealthAlert>,
    onDismiss: () -> Unit,
) {
    NestBottomSheet(onDismiss = onDismiss) {
        HealthAlertsContent(
            alerts = alerts,
            onClose = onDismiss,
        )
    }
}

@Composable
fun HealthAlertsContent(
    alerts: List<HealthAlert>,
    onClose: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = if (alerts.isEmpty()) "All good" else "Needs your attention",
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = when {
                alerts.isEmpty() -> "Nest Guard is healthy and ready."
                alerts.size == 1 -> "1 thing to look at"
                else -> "${alerts.size} things to look at"
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(16.dp))

        if (alerts.isEmpty()) {
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                NestListRow(
                    title = "Nothing to worry about",
                    subtitle = "Power, battery, tamper and passcode all look fine.",
                    leading = { SheetIconBadge(Icons.Rounded.CheckCircle, NestHome) },
                    showChevron = false,
                )
            }
        } else {
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                alerts.forEachIndexed { index, alert ->
                    if (index > 0) NestInsetDivider(startInset = 70.dp)
                    val critical = alert.severity == "critical"
                    val accent = if (critical) NestCrimson else NestAmber
                    val icon = when {
                        alert.kind == "BATTERY_DEGRADED" || alert.kind == "BATTERY_LOW" ->
                            Icons.Rounded.BatteryAlert
                        critical -> Icons.Rounded.NotificationsActive
                        else -> Icons.Rounded.WarningAmber
                    }
                    NestListRow(
                        title = alert.title,
                        subtitle = alert.body,
                        leading = { SheetIconBadge(icon, accent) },
                        showChevron = false,
                    )
                }
            }
        }

        if (onClose != null) {
            Spacer(Modifier.height(20.dp))
            NestPrimaryButton(text = "Done", onClick = onClose)
        }
    }
}

// ───────────────────────── system checkup ─────────────────────────

@Composable
fun DiagnosticsModalSheet(
    checks: List<DiagnosticCheck>,
    running: Boolean,
    onRerun: () -> Unit,
    onDismiss: () -> Unit,
) {
    val allGood = checks.isNotEmpty() && checks.all { it.status == DiagnosticStatus.PASS }
    NestBottomSheet(
        onDismiss = onDismiss,
        title = "System checkup",
        subtitle = "Making sure Nest Guard is connected, powered and ready to sound the alarm.",
    ) {
        Box(modifier = Modifier.fillMaxWidth().height(4.dp)) {
            if (running) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = Color.Transparent,
                )
            }
        }
        Spacer(Modifier.height(8.dp))

        if (checks.isEmpty()) {
            Text(
                text = if (running) "Checking…" else "No results yet.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 12.dp),
            )
        } else {
            if (!running) {
                NestStatusPill(
                    text = if (allGood) "Everything looks good" else "A few things need a look",
                    tint = if (allGood) NestHome else NestAmber,
                )
                Spacer(Modifier.height(12.dp))
            }
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                checks.forEachIndexed { index, chk ->
                    if (index > 0) NestInsetDivider(startInset = 70.dp)
                    val (icon, tint) = when (chk.status) {
                        DiagnosticStatus.PASS -> Icons.Rounded.CheckCircle to NestHome
                        DiagnosticStatus.WARN -> Icons.Rounded.WarningAmber to NestAmber
                        DiagnosticStatus.FAIL -> Icons.Rounded.ErrorOutline to NestCrimson
                    }
                    NestListRow(
                        title = chk.label,
                        subtitle = chk.detail,
                        leading = { SheetIconBadge(icon, tint) },
                        showChevron = false,
                    )
                }
            }
        }

        Spacer(Modifier.height(20.dp))
        NestPrimaryButton(text = "Check again", onClick = onRerun, enabled = !running, loading = running)
        Spacer(Modifier.height(4.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
            NestTextAction(text = "Close", onClick = onDismiss)
        }
    }
}

@Composable
private fun SheetIconBadge(icon: ImageVector, tint: Color) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(CircleShape)
            .background(nestTint(tint)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(imageVector = icon, contentDescription = null, tint = tint, modifier = Modifier.size(22.dp))
    }
}
