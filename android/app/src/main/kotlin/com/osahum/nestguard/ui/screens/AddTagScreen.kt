package com.osahum.nestguard.ui.screens

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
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
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.data.NestTagScanResult
import com.osahum.nestguard.model.GuardUser
import com.osahum.nestguard.model.NfcTag
import com.osahum.nestguard.ui.components.NestAvatar
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestScreen
import com.osahum.nestguard.ui.components.NestSecondaryButton
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestTagArtwork
import com.osahum.nestguard.ui.components.NestTagOnGuardArtwork
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome

@Composable
fun AddTagScreen(
    users: List<GuardUser>,
    existingTags: List<NfcTag>,
    scanBusy: Boolean,
    saving: Boolean,
    errorMessage: String?,
    scannedTag: NestTagScanResult?,
    savedTag: NfcTag?,
    onTagTapped: (Tag) -> Unit,
    onSaveTag: (label: String, userId: String) -> Unit,
    onScanAgain: () -> Unit,
    onDone: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val inPreview = LocalInspectionMode.current
    val activity = context as? Activity
    val adapter = remember(context, inPreview) {
        if (inPreview) null else runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull()
    }
    val latestOnTag by rememberUpdatedState(onTagTapped)
    val listeningForTag = scannedTag == null && savedTag == null

    DisposableEffect(activity, adapter, listeningForTag) {
        if (listeningForTag && activity != null && adapter != null && adapter.isEnabled) {
            adapter.enableReaderMode(
                activity,
                { tag -> latestOnTag(tag) },
                NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                null,
            )
        }
        onDispose {
            if (activity != null && adapter != null) {
                try {
                    adapter.disableReaderMode(activity)
                } catch (_: Exception) {
                }
            }
        }
    }

    val subtitle = when {
        savedTag != null -> "Synced to Nest Guard"
        scannedTag != null -> "Name your tag and pick who uses it"
        else -> "Hold it flat against the back of your phone"
    }

    NestScreen(
        title = "Add a Nest Tag",
        subtitle = subtitle,
        onBack = onDone,
        modifier = modifier,
    ) {
        when {
            savedTag != null -> SavedTagStep(
                tag = savedTag,
                onDone = onDone,
                onAddAnother = onScanAgain,
            )

            scannedTag != null -> ConfigureTagStep(
                scan = scannedTag,
                existingTag = existingTags.firstOrNull { it.tokenId.equals(scannedTag.deviceId, ignoreCase = true) },
                users = users,
                saving = saving,
                errorMessage = errorMessage,
                onSave = onSaveTag,
                onScanAgain = onScanAgain,
            )

            else -> WaitingForTagStep(
                hasNfc = inPreview || adapter != null,
                nfcEnabled = inPreview || adapter?.isEnabled == true,
                busy = scanBusy,
                errorMessage = errorMessage,
            )
        }
    }
}

@Composable
private fun WaitingForTagStep(
    hasNfc: Boolean,
    nfcEnabled: Boolean,
    busy: Boolean,
    errorMessage: String?,
) {
    NestGroupCard {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 32.dp, horizontal = 22.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            TapPulse(
                pulsing = hasNfc && nfcEnabled && !busy,
                tagActive = hasNfc && nfcEnabled,
            )
            Spacer(Modifier.height(20.dp))
            val headline = when {
                !hasNfc -> "This phone has no NFC"
                !nfcEnabled -> "Turn on NFC"
                busy -> "Reading your Nest Tag…"
                else -> "Hold your tag to your phone"
            }
            Text(
                text = headline,
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(6.dp))
            val body = when {
                !hasNfc -> "A phone with NFC is needed to pair a Nest Tag."
                !nfcEnabled -> "Switch NFC on in your phone's settings, then come back here."
                busy -> "Keep it still for a moment while we verify its security key."
                else -> "Hold the Nest Tag flat against the back of your phone for a second."
            }
            Text(
                text = body,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            if (errorMessage != null && !busy) {
                Spacer(Modifier.height(16.dp))
                Text(
                    text = errorMessage,
                    style = MaterialTheme.typography.bodyMedium,
                    color = NestCrimson,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(nestTint(NestCrimson))
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                )
            }
        }
    }
}

@Composable
private fun ConfigureTagStep(
    scan: NestTagScanResult,
    existingTag: NfcTag?,
    users: List<GuardUser>,
    saving: Boolean,
    errorMessage: String?,
    onSave: (label: String, userId: String) -> Unit,
    onScanAgain: () -> Unit,
) {
    val defaultUser = remember(users, existingTag) {
        users.firstOrNull { it.userId.equals(existingTag?.userId, ignoreCase = true) }
            ?: users.firstOrNull { it.dictKey == 1 }
            ?: users.firstOrNull()
    }
    var selectedUserId by remember(scan.deviceId, defaultUser?.userId) {
        mutableStateOf(defaultUser?.userId ?: "18b4300000000001")
    }
    var label by remember(scan.deviceId, existingTag?.label) {
        mutableStateOf(
            existingTag?.label?.takeIf { it.isNotBlank() }
                ?: defaultUser?.name?.let { "$it's Tag" }
                ?: "Nest Tag",
        )
    }

    NestGroupCard {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            NestTagArtwork(size = 108.dp, active = true)
            Spacer(Modifier.height(16.dp))
            Text(
                text = if (existingTag != null) "Nest Tag already paired" else "Nest Tag found",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            if (!scan.serial.isNullOrBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Serial ${scan.serial}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(12.dp))
            NestStatusPill(
                text = if (existingTag != null) "Update details below" else "Security key verified",
                tint = if (existingTag != null) NestAmber else NestHome,
            )
        }
    }

    if (errorMessage != null) {
        Text(
            text = errorMessage,
            style = MaterialTheme.typography.bodyMedium,
            color = NestCrimson,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(nestTint(NestCrimson))
                .padding(horizontal = 14.dp, vertical = 12.dp),
        )
    }

    NestSectionHeader("Tag name")
    NestGroupCard {
        Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
            OutlinedTextField(
                value = label,
                onValueChange = { if (it.length <= 32) label = it },
                label = { Text("Name") },
                placeholder = { Text("e.g. Front Keys") },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (users.isNotEmpty()) {
        NestSectionHeader("Who uses this tag?")
        NestGroupCard {
            users.forEachIndexed { index, user ->
                if (index > 0) NestInsetDivider(startInset = 70.dp)
                val picked = user.userId.equals(selectedUserId, ignoreCase = true)
                NestListRow(
                    title = user.name,
                    subtitle = user.role + if (!user.enabled) " · Paused" else "",
                    leading = { NestAvatar(name = user.name, size = 40.dp) },
                    showChevron = false,
                    trailing = {
                        if (picked) {
                            Box(
                                modifier = Modifier
                                    .size(28.dp)
                                    .clip(CircleShape)
                                    .background(nestTint(MaterialTheme.colorScheme.primary)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Check,
                                    contentDescription = "Selected",
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    },
                    onClick = {
                        selectedUserId = user.userId
                        if (existingTag == null && (label.isBlank() || label.endsWith("'s Tag") || label == "Nest Tag")) {
                            label = "${user.name}'s Tag"
                        }
                    },
                )
            }
        }
    }

    Spacer(Modifier.height(6.dp))
    NestPrimaryButton(
        text = if (existingTag != null) "Update Nest Tag" else "Add to Nest Guard",
        enabled = label.isNotBlank(),
        loading = saving,
        onClick = { onSave(label.trim(), selectedUserId) },
    )
    Column(modifier = Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        NestTextAction(text = "Scan a different tag", onClick = onScanAgain)
    }
}

@Composable
private fun SavedTagStep(
    tag: NfcTag,
    onDone: () -> Unit,
    onAddAnother: () -> Unit,
) {
    NestGroupCard {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 28.dp, horizontal = 22.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            NestTagOnGuardArtwork(size = 192.dp)
            Spacer(Modifier.height(16.dp))
            NestStatusPill(text = "Synced to Nest Guard", tint = NestHome)
            Spacer(Modifier.height(12.dp))
            Text(
                text = "${tag.label} is ready",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(6.dp))
            val ownerLine = if (tag.personName.isNotBlank()) "Assigned to ${tag.personName}. " else ""
            Text(
                text = "${ownerLine}Tap it on top of Nest Guard anytime to arm or disarm.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }
    Spacer(Modifier.height(8.dp))
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        NestPrimaryButton(text = "Done", onClick = onDone)
        NestSecondaryButton(text = "Add another tag", onClick = onAddAnother)
    }
}

@Composable
private fun TapPulse(
    pulsing: Boolean,
    tagActive: Boolean,
) {
    val ring = MaterialTheme.colorScheme.primary
    val transition = rememberInfiniteTransition(label = "tap")
    val t by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(2000, easing = LinearEasing), RepeatMode.Restart),
        label = "tapT",
    )
    Box(modifier = Modifier.size(168.dp), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(168.dp)) {
            val c = Offset(size.width / 2f, size.height / 2f)
            val baseRadius = 48.dp.toPx()
            val maxExtra = 32.dp.toPx()
            if (pulsing) {
                for (i in 0..1) {
                    val p = (t + i * 0.5f) % 1f
                    drawCircle(
                        color = ring.copy(alpha = (1f - p) * 0.36f),
                        radius = baseRadius + p * maxExtra,
                        center = c,
                        style = Stroke(width = 2.dp.toPx()),
                    )
                }
            }
            if (tagActive) {
                drawCircle(
                    color = ring.copy(alpha = 0.22f),
                    radius = baseRadius,
                    center = c,
                    style = Stroke(width = 1.5.dp.toPx()),
                )
            }
        }
        NestTagArtwork(
            size = 96.dp,
            active = tagActive,
        )
    }
}
