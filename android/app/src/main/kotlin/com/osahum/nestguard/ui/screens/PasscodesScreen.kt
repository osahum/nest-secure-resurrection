package com.osahum.nestguard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Remove
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.model.GuardUser
import com.osahum.nestguard.model.NfcTag
import com.osahum.nestguard.model.ScheduleFormatHelper
import com.osahum.nestguard.model.UserSchedule
import com.osahum.nestguard.ui.components.NestAvatar
import com.osahum.nestguard.ui.components.NestBottomSheet
import com.osahum.nestguard.ui.components.NestEmptyState
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestPrimaryButton
import com.osahum.nestguard.ui.components.NestSectionHeader
import com.osahum.nestguard.ui.components.NestSegmentedControl
import com.osahum.nestguard.ui.components.NestStatusPill
import com.osahum.nestguard.ui.components.NestTagArtwork
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.NestToggleRow
import com.osahum.nestguard.ui.components.NestTopBar
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestStone

private val DateShape = Regex("""\d{4}-\d{2}-\d{2}""")
private const val TimeStepMinutes = 30

/** The People tab: everyone who can turn the security on or off, plus their Nest Tags. */
@Composable
fun PasscodesScreen(
    users: List<GuardUser>,
    tags: List<NfcTag> = emptyList(),
    busy: Boolean,
    tagsBusy: Boolean = false,
    errorMessage: String?,
    tagsError: String? = null,
    onCreateUser: (name: String, role: String, pin: String, schedule: UserSchedule, authPin: String?) -> Unit,
    onUpdateUser: (id: String, name: String, role: String, pin: String?, enabled: Boolean, schedule: UserSchedule?, authPin: String?) -> Unit,
    onDeleteUser: (id: String, authPin: String?) -> Unit,
    onOpenAddTag: () -> Unit = {},
    onUpdateTag: (tokenId: String, label: String?, userId: String?, enabled: Boolean?) -> Unit = { _, _, _, _ -> },
    onDeleteTag: (tokenId: String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    var showAdd by remember { mutableStateOf(false) }
    var editingUser by remember { mutableStateOf<GuardUser?>(null) }
    var deletingUser by remember { mutableStateOf<GuardUser?>(null) }
    var editingTag by remember { mutableStateOf<NfcTag?>(null) }
    var deletingTag by remember { mutableStateOf<NfcTag?>(null) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        NestTopBar(
            title = "People",
            actions = { AddPersonButton(onClick = { showAdd = true }) },
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Everyone who can turn your security on or off.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp),
            )

            if (errorMessage != null) {
                GentleNotice(errorMessage)
            }
            if (tagsError != null) {
                GentleNotice(tagsError)
            }

            if (users.isEmpty()) {
                NestEmptyState(
                    icon = Icons.Rounded.Person,
                    title = "No one here yet",
                    message = "Add a family member or guest so they can use their own passcode.",
                )
            } else {
                NestGroupCard {
                    users.forEachIndexed { i, user ->
                        if (i > 0) NestInsetDivider(startInset = 76.dp)
                        PersonRow(user = user, onClick = { editingUser = user })
                    }
                }
            }

            NestSectionHeader("Nest Tags")
            NestGroupCard {
                tags.forEachIndexed { i, tag ->
                    if (i > 0) NestInsetDivider(startInset = 76.dp)
                    NestTagRow(tag = tag, onClick = { editingTag = tag })
                }
                if (tags.isNotEmpty()) {
                    NestInsetDivider(startInset = 76.dp)
                }
                NestListRow(
                    title = "Add a Nest Tag",
                    subtitle = "Tap on your phone to pair with Nest Guard",
                    leading = {
                        Box(
                            modifier = Modifier
                                .size(46.dp)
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
                    onClick = onOpenAddTag,
                )
            }
            Spacer(Modifier.height(28.dp))
        }
    }

    if (showAdd) {
        PersonEditorSheet(
            existing = null,
            requiresMasterPin = users.isNotEmpty(),
            canRemove = false,
            busy = busy,
            onDismiss = { showAdd = false },
            onRemove = {},
            onSave = { name, role, pin, _, schedule, authPin ->
                if (!pin.isNullOrBlank()) {
                    onCreateUser(name, role, pin, schedule, authPin)
                }
                showAdd = false
            },
        )
    }

    editingUser?.let { target ->
        PersonEditorSheet(
            existing = target,
            requiresMasterPin = true,
            canRemove = users.size > 1 && target.dictKey != 1,
            busy = busy,
            onDismiss = { editingUser = null },
            onRemove = {
                editingUser = null
                deletingUser = target
            },
            onSave = { name, role, pin, enabled, schedule, authPin ->
                onUpdateUser(target.id, name, role, pin, enabled, schedule, authPin)
                editingUser = null
            },
        )
    }

    deletingUser?.let { target ->
        var confirmMasterPin by remember(target.id) { mutableStateOf("") }
        val confirmPinOk = confirmMasterPin.length in 4..8 && confirmMasterPin.all { it.isDigit() }
        AlertDialog(
            onDismissRequest = { deletingUser = null },
            title = { Text("Remove ${target.name}?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Their passcode and any Nest Tags assigned to them will stop working on Nest Guard right away.")
                    OutlinedTextField(
                        value = confirmMasterPin,
                        onValueChange = { if (it.length <= 8 && it.all { ch -> ch.isDigit() }) confirmMasterPin = it },
                        label = { Text("Current master passcode") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                NestTextAction(
                    text = "Remove",
                    color = if (confirmPinOk) NestCrimson else MaterialTheme.colorScheme.onSurfaceVariant,
                    onClick = {
                        if (confirmPinOk) {
                            onDeleteUser(target.id, confirmMasterPin)
                            deletingUser = null
                        }
                    },
                )
            },
            dismissButton = {
                NestTextAction(text = "Cancel", onClick = { deletingUser = null })
            },
        )
    }

    editingTag?.let { target ->
        TagEditorSheet(
            tag = target,
            users = users,
            busy = tagsBusy,
            onDismiss = { editingTag = null },
            onRemove = {
                editingTag = null
                deletingTag = target
            },
            onSave = { label, userId, enabled ->
                onUpdateTag(target.tokenId, label, userId, enabled)
                editingTag = null
            },
        )
    }

    deletingTag?.let { target ->
        AlertDialog(
            onDismissRequest = { deletingTag = null },
            title = { Text("Remove ${target.label}?") },
            text = { Text("This Nest Tag will stop working on Nest Guard right away. You can always pair it again later.") },
            confirmButton = {
                NestTextAction(
                    text = "Remove",
                    color = NestCrimson,
                    onClick = {
                        onDeleteTag(target.tokenId)
                        deletingTag = null
                    },
                )
            },
            dismissButton = {
                NestTextAction(text = "Cancel", onClick = { deletingTag = null })
            },
        )
    }
}

@Composable
private fun NestTagRow(tag: NfcTag, onClick: () -> Unit) {
    val subtitle = buildString {
        if (tag.personName.isNotBlank()) append(tag.personName) else append("Assigned tag")
        if (!tag.enabled) {
            append(" · Paused")
        } else if (!tag.active) {
            append(" · Person paused")
        }
    }
    NestListRow(
        title = tag.label.ifBlank { "Nest Tag" },
        subtitle = subtitle,
        leading = {
            NestTagArtwork(
                size = 46.dp,
                active = tag.active,
            )
        },
        trailing = if (!tag.enabled) {
            { NestStatusPill(text = "Paused", tint = NestStone) }
        } else if (!tag.active) {
            { NestStatusPill(text = "Inactive", tint = NestAmber) }
        } else {
            null
        },
        onClick = onClick,
    )
}

@Composable
private fun TagEditorSheet(
    tag: NfcTag,
    users: List<GuardUser>,
    busy: Boolean,
    onDismiss: () -> Unit,
    onRemove: () -> Unit,
    onSave: (label: String, userId: String, enabled: Boolean) -> Unit,
) {
    var label by remember(tag.tokenId) { mutableStateOf(tag.label) }
    var userId by remember(tag.tokenId) { mutableStateOf(tag.userId) }
    var enabled by remember(tag.tokenId) { mutableStateOf(tag.enabled) }

    NestBottomSheet(
        onDismiss = onDismiss,
        title = tag.label.ifBlank { "Nest Tag" },
        subtitle = if (tag.serial.isNotBlank()) "Serial ${tag.serial}" else "Tap to arm or disarm Nest Guard",
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 18.dp),
            contentAlignment = Alignment.Center,
        ) {
            NestTagArtwork(
                size = 88.dp,
                active = enabled,
            )
        }

        OutlinedTextField(
            value = label,
            onValueChange = { if (it.length <= 32) label = it },
            label = { Text("Tag name") },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth(),
        )

        Spacer(Modifier.height(12.dp))
        NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
            NestToggleRow(
                title = "Tag active",
                subtitle = "Turn off to pause this tag on Nest Guard without removing it.",
                checked = enabled,
                onCheckedChange = { enabled = it },
            )
        }

        if (users.isNotEmpty()) {
            SheetLabel("Assigned to")
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                users.forEachIndexed { idx, user ->
                    if (idx > 0) NestInsetDivider(startInset = 68.dp)
                    val picked = user.userId.equals(userId, ignoreCase = true)
                    NestListRow(
                        title = user.name,
                        subtitle = roleLabel(user.role),
                        leading = { NestAvatar(name = user.name, size = 38.dp) },
                        showChevron = false,
                        trailing = {
                            if (picked) {
                                Box(
                                    modifier = Modifier
                                        .size(26.dp)
                                        .clip(CircleShape)
                                        .background(nestTint(MaterialTheme.colorScheme.primary)),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Check,
                                        contentDescription = "Selected",
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                        },
                        onClick = { userId = user.userId },
                    )
                }
            }
        }

        Spacer(Modifier.height(22.dp))
        NestPrimaryButton(
            text = "Save",
            enabled = label.isNotBlank(),
            loading = busy,
            onClick = { onSave(label.trim(), userId, enabled) },
        )
        Spacer(Modifier.height(4.dp))
        NestTextAction(
            text = "Remove tag",
            color = NestCrimson,
            onClick = onRemove,
            modifier = Modifier.align(Alignment.CenterHorizontally),
        )
    }
}

@Composable
private fun AddPersonButton(onClick: () -> Unit) {
    val primary = MaterialTheme.colorScheme.primary
    Button(
        onClick = onClick,
        modifier = Modifier.height(40.dp),
        shape = RoundedCornerShape(20.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = nestTint(primary),
            contentColor = primary,
        ),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
    ) {
        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(6.dp))
        Text("Add", style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
private fun GentleNotice(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodyMedium,
        color = NestCrimson,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(nestTint(NestCrimson))
            .padding(horizontal = 14.dp, vertical = 12.dp),
    )
}

@Composable
private fun PersonRow(user: GuardUser, onClick: () -> Unit) {
    val trailingPill: (@Composable () -> Unit)? = when {
        !user.enabled -> ({ NestStatusPill(text = "Paused", tint = NestStone) })
        !user.scheduleActive -> ({ NestStatusPill(text = "Outside hours", tint = NestAmber) })
        else -> null
    }
    NestListRow(
        title = user.name,
        subtitle = "${roleLabel(user.role)} · ${user.scheduleLabel}",
        leading = { NestAvatar(name = user.name, size = 46.dp) },
        trailing = trailingPill,
        onClick = onClick,
    )
}

private fun roleLabel(role: String): String {
    val trimmed = role.trim()
    return when (trimmed.lowercase()) {
        "owner" -> "Owner"
        "family" -> "Family"
        "guest" -> "Guest"
        "" -> "Family"
        else -> trimmed.replaceFirstChar { it.uppercase() }
    }
}

@Composable
private fun PersonEditorSheet(
    existing: GuardUser?,
    requiresMasterPin: Boolean,
    canRemove: Boolean,
    busy: Boolean,
    onDismiss: () -> Unit,
    onRemove: () -> Unit,
    onSave: (name: String, role: String, pin: String?, enabled: Boolean, schedule: UserSchedule, authPin: String?) -> Unit,
) {
    val isNew = existing == null
    val isOwner = existing != null && (existing.dictKey == 1 || existing.role.trim().equals("owner", ignoreCase = true))
    val allowSchedule = !isOwner
    val initialSchedule = existing?.schedule ?: UserSchedule()

    var name by remember { mutableStateOf(existing?.name ?: "") }
    var role by remember { mutableStateOf(existing?.role ?: "Guest") }
    var pin by remember { mutableStateOf("") }
    var masterPin by remember { mutableStateOf("") }
    var enabled by remember { mutableStateOf(existing?.enabled ?: true) }
    var scheduled by remember { mutableStateOf(allowSchedule && initialSchedule.mode == "scheduled") }
    var days by remember { mutableStateOf(initialSchedule.days.toSet().ifEmpty { setOf(1, 2, 3, 4, 5) }) }
    var startMin by remember { mutableIntStateOf(initialSchedule.startMin) }
    var endMin by remember { mutableIntStateOf(initialSchedule.endMin) }
    var startDate by remember { mutableStateOf(initialSchedule.startDate ?: "") }
    var endDate by remember { mutableStateOf(initialSchedule.endDate ?: "") }

    val pinDigitsOk = pin.length in 4..8 && pin.all { it.isDigit() }
    val pinValid = if (isNew) pinDigitsOk else (pin.isEmpty() || pinDigitsOk)
    val masterPinOk = !requiresMasterPin || (masterPin.length in 4..8 && masterPin.all { it.isDigit() })
    val datesValid = (startDate.isBlank() || DateShape.matches(startDate.trim())) &&
        (endDate.isBlank() || DateShape.matches(endDate.trim()))
    val canSubmit = name.isNotBlank() && pinValid && masterPinOk && (!scheduled || (days.isNotEmpty() && datesValid))

    val roleOptions = remember(existing?.id) {
        val base = listOf("Family", "Guest")
        val current = existing?.role?.trim().orEmpty()
        if (current.isEmpty() || base.any { it.equals(current, ignoreCase = true) }) base else base + current
    }
    val selectedRole = roleOptions.firstOrNull { it.equals(role.trim(), ignoreCase = true) } ?: role

    NestBottomSheet(
        onDismiss = onDismiss,
        title = if (existing == null) "Add person" else existing.name,
        subtitle = if (existing == null) "They'll get their own passcode." else roleLabel(existing.role),
    ) {
        OutlinedTextField(
            value = name,
            onValueChange = { name = it },
            label = { Text("Name") },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth(),
        )

        if (!isOwner) {
            SheetLabel("Role")
            NestSegmentedControl(
                options = roleOptions,
                selected = selectedRole,
                label = { roleLabel(it) },
                onSelect = { role = it },
                height = 40.dp,
            )
        }

        Spacer(Modifier.height(16.dp))
        OutlinedTextField(
            value = pin,
            onValueChange = { if (it.length <= 8 && it.all { ch -> ch.isDigit() }) pin = it },
            label = { Text(if (isNew) "Passcode" else "New passcode") },
            supportingText = {
                Text(
                    when {
                        pin.isNotEmpty() && !pinDigitsOk -> "Use 4 to 8 digits."
                        isNew -> "4 to 8 digits."
                        else -> "Leave blank to keep the current passcode."
                    },
                )
            },
            isError = pin.isNotEmpty() && !pinDigitsOk,
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth(),
        )

        if (!isNew) {
            Spacer(Modifier.height(8.dp))
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                NestToggleRow(
                    title = "Passcode active",
                    subtitle = "Turn off to pause access without removing them.",
                    checked = enabled,
                    onCheckedChange = { enabled = it },
                )
            }
        }

        if (allowSchedule) {
            SheetLabel("When can they use it?")
            NestSegmentedControl(
                options = listOf(false, true),
                selected = scheduled,
                label = { if (it) "Scheduled" else "Always active" },
                onSelect = { scheduled = it },
                height = 40.dp,
            )
            if (scheduled) {
                Spacer(Modifier.height(14.dp))
                DayChips(selected = days, onChange = { days = it })
                if (days.isEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Pick at least one day.",
                        style = MaterialTheme.typography.bodySmall,
                        color = NestCrimson,
                    )
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    TimeStepper(
                        label = "From",
                        minutes = startMin,
                        onChange = { startMin = it },
                        modifier = Modifier.weight(1f),
                    )
                    TimeStepper(
                        label = "Until",
                        minutes = endMin,
                        onChange = { endMin = it },
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedTextField(
                        value = startDate,
                        onValueChange = { startDate = it.take(10) },
                        label = { Text("Starts on") },
                        placeholder = { Text("YYYY-MM-DD") },
                        isError = startDate.isNotBlank() && !DateShape.matches(startDate.trim()),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = endDate,
                        onValueChange = { endDate = it.take(10) },
                        label = { Text("Ends on") },
                        placeholder = { Text("YYYY-MM-DD") },
                        isError = endDate.isNotBlank() && !DateShape.matches(endDate.trim()),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = "Dates are optional. Leave them blank to repeat every week.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, top = 6.dp),
                )
            }
        } else if (isOwner) {
            Spacer(Modifier.height(12.dp))
            Text(
                text = "The owner can always turn security on or off.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 4.dp),
            )
        }

        if (requiresMasterPin) {
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = masterPin,
                onValueChange = { if (it.length <= 8 && it.all { ch -> ch.isDigit() }) masterPin = it },
                label = { Text("Current master passcode") },
                supportingText = { Text("Required to confirm passcode changes.") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        Spacer(Modifier.height(24.dp))
        NestPrimaryButton(
            text = if (isNew) "Add person" else "Save",
            enabled = canSubmit,
            loading = busy,
            onClick = {
                val built = if (scheduled) {
                    UserSchedule(
                        mode = "scheduled",
                        days = days.sorted(),
                        startMin = startMin,
                        endMin = endMin,
                        startDate = startDate.trim().ifBlank { null },
                        endDate = endDate.trim().ifBlank { null },
                    )
                } else {
                    UserSchedule()
                }
                onSave(
                    name.trim(),
                    role.trim().ifEmpty { "Family" },
                    pin.ifBlank { null },
                    enabled,
                    built,
                    masterPin.ifBlank { null },
                )
            },
        )
        if (canRemove) {
            Spacer(Modifier.height(4.dp))
            NestTextAction(
                text = "Remove person",
                color = NestCrimson,
                onClick = onRemove,
                modifier = Modifier.align(Alignment.CenterHorizontally),
            )
        }
    }
}

@Composable
private fun SheetLabel(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(start = 4.dp, top = 18.dp, bottom = 8.dp),
    )
}

@Composable
private fun DayChips(selected: Set<Int>, onChange: (Set<Int>) -> Unit) {
    val dayPairs = listOf(1 to "Mon", 2 to "Tue", 3 to "Wed", 4 to "Thu", 5 to "Fri", 6 to "Sat", 7 to "Sun")
    val primary = MaterialTheme.colorScheme.primary
    val unselectedBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
        dayPairs.forEach { (num, lbl) ->
            val picked = num in selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (picked) nestTint(primary) else unselectedBg)
                    .clickable { onChange(if (picked) selected - num else selected + num) },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = lbl,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontWeight = if (picked) FontWeight.SemiBold else FontWeight.Medium,
                    ),
                    color = if (picked) primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                )
            }
        }
    }
}

@Composable
private fun TimeStepper(
    label: String,
    minutes: Int,
    onChange: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    val containerBg = if (nestIsDark()) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(containerBg)
            .padding(horizontal = 4.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(
                onClick = { onChange((minutes + 1440 - TimeStepMinutes) % 1440) },
                modifier = Modifier.size(36.dp),
            ) {
                Icon(Icons.Rounded.Remove, contentDescription = "Earlier")
            }
            Text(
                text = ScheduleFormatHelper.formatMinutes(minutes),
                style = MaterialTheme.typography.titleSmall.copy(fontFeatureSettings = "tnum"),
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
                maxLines = 1,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                onClick = { onChange((minutes + TimeStepMinutes) % 1440) },
                modifier = Modifier.size(36.dp),
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "Later")
            }
        }
    }
}
