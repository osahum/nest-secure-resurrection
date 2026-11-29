package com.osahum.nestguard.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.DirectionsWalk
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.DoorFront
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.PowerOff
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.SensorDoor
import androidx.compose.material.icons.rounded.Sensors
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiOff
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.model.CountdownHelper
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.HistoryTimelineHelper
import com.osahum.nestguard.model.TimelineSegmentState
import com.osahum.nestguard.ui.components.NestEmptyState
import com.osahum.nestguard.ui.components.NestGroupCard
import com.osahum.nestguard.ui.components.NestInsetDivider
import com.osahum.nestguard.ui.components.NestListRow
import com.osahum.nestguard.ui.components.NestSegmentedControl
import com.osahum.nestguard.ui.components.NestTextAction
import com.osahum.nestguard.ui.components.NestTopBar
import com.osahum.nestguard.ui.components.nestIsDark
import com.osahum.nestguard.ui.components.nestTint
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestStone
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

private enum class ActivityFilter(val label: String) {
    ALL("All"),
    SECURITY("Security"),
    DOORS("Doors"),
    MOTION("Motion"),
    ALARMS("Alarms"),
    DEVICE("Device"),
}

private data class DeviceFilterOption(
    val deviceId: String?,
    val label: String,
    val isGuard: Boolean,
)

private val AlarmKinds = setOf("ALARM", "PREALARM", "TAMPER", "PANIC", "GLASS_BREAK", "DEVICE_MOVED")
private val SecurityKinds = setOf("DISARMED", "ARMED_HOME", "ARMED_AWAY")
private val DoorKinds = setOf("DOOR_OPEN", "DOOR_CLOSED", "WINDOW_OPEN", "WINDOW_CLOSED", "QUIET_OPEN")
private val MotionKinds = setOf("MOTION")
private val DeviceKinds = setOf("ISSUE", "POWER_OUT", "POWER_RESTORED", "OFFLINE", "ONLINE", "TAMPER_CLEARED", "BATTERY_DEGRADED")

internal sealed class TimelineEntry {
    abstract val key: String
    abstract val latestTsMs: Long

    data class Single(val event: GuardEvent) : TimelineEntry() {
        override val key: String get() = "ev_${event.id}_${event.tsMs}_${event.kind}"
        override val latestTsMs: Long get() = event.tsMs
    }

    data class MotionBurst(val events: List<GuardEvent>) : TimelineEntry() {
        val newest: GuardEvent get() = events.first()
        val oldest: GuardEvent get() = events.last()
        override val key: String get() = "burst_${newest.deviceId}_${newest.tsMs}_${events.size}"
        override val latestTsMs: Long get() = newest.tsMs
    }
}

private data class DayGroup(
    val dayStartMs: Long,
    val label: String,
    val rawEvents: List<GuardEvent>,
    val entries: List<TimelineEntry>,
)

/** Coalesces consecutive MOTION events on the same device into a single expandable row. */
internal fun collapseMotionBursts(events: List<GuardEvent>): List<TimelineEntry> {
    if (events.isEmpty()) return emptyList()
    val result = mutableListOf<TimelineEntry>()
    var i = 0
    while (i < events.size) {
        val ev = events[i]
        if (ev.kind == "MOTION") {
            val burst = mutableListOf(ev)
            val devKey = ev.deviceId.lowercase(Locale.US).ifBlank { ev.deviceName.lowercase(Locale.US) }
            var j = i + 1
            while (j < events.size) {
                val next = events[j]
                val nextKey = next.deviceId.lowercase(Locale.US).ifBlank { next.deviceName.lowercase(Locale.US) }
                if (next.kind == "MOTION" && nextKey == devKey) {
                    burst.add(next)
                    j++
                } else {
                    break
                }
            }
            if (burst.size >= 2) {
                result.add(TimelineEntry.MotionBurst(burst))
            } else {
                result.add(TimelineEntry.Single(ev))
            }
            i = j
        } else {
            result.add(TimelineEntry.Single(ev))
            i++
        }
    }
    return result
}

/** Matches an event to a specific device node ID (case-insensitive, with Guard fallback for legacy empty IDs). */
fun eventMatchesDevice(
    ev: GuardEvent,
    targetDeviceId: String,
    guardNodeId: String,
): Boolean {
    val target = targetDeviceId.trim().lowercase(Locale.US)
    if (target.isEmpty()) return true
    val evId = ev.deviceId.trim().lowercase(Locale.US)
    if (evId == target) return true
    val guardNorm = guardNodeId.trim().lowercase(Locale.US)
    return evId.isEmpty() && guardNorm.isNotEmpty() && target == guardNorm
}

/** The Activity tab: a calm, day-by-day timeline across Nest Guard and every paired sensor. */
@Composable
fun HistoryScreen(
    events: List<GuardEvent>,
    lookbackDays: Int = 10,
    loading: Boolean = false,
    errorMessage: String? = null,
    guardNodeId: String = "",
    guardLabel: String = "Nest Guard",
    detects: List<DetectSensor> = emptyList(),
    selectedDeviceId: String? = null,
    onSelectDevice: (String?) -> Unit = {},
    onSelectLookback: (Int) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    var filter by remember { mutableStateOf(ActivityFilter.ALL) }

    val deviceOptions = remember(guardNodeId, guardLabel, detects, events) {
        buildList {
            add(DeviceFilterOption(deviceId = null, label = "All devices", isGuard = false))
            val normGuardId = guardNodeId.trim().lowercase(Locale.US)
            if (normGuardId.isNotEmpty() || events.any { it.deviceId.isBlank() || it.deviceId.equals(normGuardId, true) }) {
                add(
                    DeviceFilterOption(
                        deviceId = normGuardId.ifEmpty { "__guard__" },
                        label = guardLabel.ifBlank { "Nest Guard" },
                        isGuard = true,
                    ),
                )
            }
            val seen = mutableSetOf(normGuardId)
            detects.forEach { det ->
                val nid = det.nodeId.trim().lowercase(Locale.US)
                if (nid.isNotEmpty() && seen.add(nid)) {
                    add(
                        DeviceFilterOption(
                            deviceId = nid,
                            label = det.fixtureLabel.ifBlank { "Nest Detect" },
                            isGuard = false,
                        ),
                    )
                }
            }
            events.forEach { ev ->
                val nid = ev.deviceId.trim().lowercase(Locale.US)
                if (nid.isNotEmpty() && seen.add(nid)) {
                    add(
                        DeviceFilterOption(
                            deviceId = nid,
                            label = ev.deviceName.ifBlank { "Sensor" },
                            isGuard = false,
                        ),
                    )
                }
            }
        }
    }

    val activeDeviceFilter = remember(selectedDeviceId, deviceOptions) {
        val norm = selectedDeviceId?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }
        if (norm != null && deviceOptions.any { it.deviceId == norm }) norm else null
    }
    val showDeviceLabelOnRows = activeDeviceFilter == null

    val filtered = remember(events, filter, activeDeviceFilter, guardNodeId) {
        events.filter { ev ->
            val deviceOk = when (activeDeviceFilter) {
                null -> true
                "__guard__" -> ev.deviceId.isBlank() || ev.deviceId.equals(guardNodeId, ignoreCase = true)
                else -> eventMatchesDevice(ev, activeDeviceFilter, guardNodeId)
            }
            if (!deviceOk) return@filter false
            when (filter) {
                ActivityFilter.ALL -> true
                ActivityFilter.SECURITY -> ev.kind in SecurityKinds
                ActivityFilter.DOORS -> ev.kind in DoorKinds
                ActivityFilter.MOTION -> ev.kind in MotionKinds
                ActivityFilter.ALARMS -> ev.kind in AlarmKinds
                ActivityFilter.DEVICE -> ev.kind in DeviceKinds
            }
        }
    }
    val groups = remember(filtered) { groupByDay(filtered) }
    val lookbackOptions = remember(lookbackDays) {
        val base = listOf(10, 30, 0)
        if (lookbackDays in base) base else (listOf(10, 30, lookbackDays).distinct().sorted() + 0)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        NestTopBar(title = "Activity")

        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "lookback") {
                NestSegmentedControl(
                    options = lookbackOptions,
                    selected = lookbackDays,
                    label = { if (it <= 0) "All" else "$it days" },
                    onSelect = onSelectLookback,
                    height = 42.dp,
                )
            }
            if (deviceOptions.size > 2) {
                item(key = "device_filters") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        deviceOptions.forEach { opt ->
                            val icon = when {
                                opt.deviceId == null -> null
                                opt.isGuard -> Icons.Rounded.Shield
                                else -> Icons.Rounded.Sensors
                            }
                            FilterPill(
                                label = opt.label,
                                selected = activeDeviceFilter == opt.deviceId,
                                icon = icon,
                                onClick = { onSelectDevice(opt.deviceId) },
                            )
                        }
                    }
                }
            }
            item(key = "filters") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ActivityFilter.entries.forEach { f ->
                        FilterPill(label = f.label, selected = filter == f, onClick = { filter = f })
                    }
                }
            }

            if (loading && events.isEmpty()) {
                item(key = "loading") {
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(3.dp)
                            .clip(RoundedCornerShape(50)),
                        color = MaterialTheme.colorScheme.primary,
                        trackColor = MaterialTheme.colorScheme.surfaceContainer,
                    )
                }
            }

            if (events.isEmpty() && errorMessage != null) {
                item(key = "error") {
                    NestEmptyState(
                        icon = Icons.Rounded.WarningAmber,
                        title = "Can't load activity right now",
                        message = "We'll keep trying. Check your connection and that Nest Guard is online.",
                    )
                }
            } else if (groups.isEmpty()) {
                if (!(loading && events.isEmpty())) {
                    item(key = "empty") {
                        if (events.isEmpty()) {
                            NestEmptyState(
                                icon = Icons.Rounded.Lock,
                                title = "All quiet",
                                message = "When doors open, movement is noticed, or security changes, it shows up here.",
                            )
                        } else {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                NestEmptyState(
                                    icon = Icons.Rounded.Schedule,
                                    title = "Nothing here",
                                    message = "No activity matches this filter in the selected period.",
                                )
                                NestTextAction(
                                    text = "Show all activity",
                                    onClick = {
                                        filter = ActivityFilter.ALL
                                        onSelectDevice(null)
                                    },
                                )
                            }
                        }
                    }
                }
            } else {
                if (activeDeviceFilter == null || activeDeviceFilter == guardNodeId.trim().lowercase(Locale.US) || activeDeviceFilter == "__guard__") {
                    item(key = "legend") { DayBarLegend() }
                }
                items(groups, key = { it.dayStartMs }) { group ->
                    DayCard(
                        group = group,
                        showDeviceTag = showDeviceLabelOnRows,
                        showStatusBar = activeDeviceFilter == null ||
                            activeDeviceFilter == guardNodeId.trim().lowercase(Locale.US) ||
                            activeDeviceFilter == "__guard__",
                    )
                }
            }
        }
    }
}

/**
 * Compact, neat per-sensor activity card embedded directly on Nest Guard and Nest Detect screens.
 * Consecutive motion events collapse into expandable rows; tapping "See all activity" jumps to
 * the Activity tab pre-filtered to this sensor.
 */
@Composable
fun SensorRecentActivityCard(
    events: List<GuardEvent>,
    emptyMessage: String = "No recent activity yet",
    maxRows: Int = 5,
    onSeeAll: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val entries = remember(events, maxRows) {
        collapseMotionBursts(events.sortedByDescending { it.tsMs }).take(maxRows)
    }

    NestGroupCard(modifier = modifier) {
        if (entries.isEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 18.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Schedule,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(15.dp),
                    )
                }
                Text(
                    text = emptyMessage,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            Spacer(Modifier.height(4.dp))
            entries.forEachIndexed { idx, entry ->
                when (entry) {
                    is TimelineEntry.Single -> TimelineEventRow(
                        event = entry.event,
                        isFirst = idx == 0,
                        isLast = idx == entries.lastIndex,
                        showDeviceTag = false,
                        includeDayInTime = true,
                    )
                    is TimelineEntry.MotionBurst -> MotionBurstRow(
                        burst = entry,
                        isFirst = idx == 0,
                        isLast = idx == entries.lastIndex,
                        showDeviceTag = false,
                        includeDayInTime = true,
                    )
                }
                if (idx < entries.lastIndex) {
                    RowDivider()
                }
            }
            Spacer(Modifier.height(4.dp))
        }
        if (onSeeAll != null) {
            NestInsetDivider(startInset = 16.dp)
            NestListRow(
                title = "See all activity",
                subtitle = if (events.isNotEmpty()) {
                    if (events.size == 1) "1 event recorded" else "${events.size} events recorded"
                } else {
                    null
                },
                onClick = onSeeAll,
            )
        }
    }
}

@Composable
private fun FilterPill(
    label: String,
    selected: Boolean,
    icon: ImageVector? = null,
    onClick: () -> Unit,
) {
    val primary = MaterialTheme.colorScheme.primary
    val dark = nestIsDark()
    val shape = RoundedCornerShape(50)
    val borderColor = if (selected) {
        primary.copy(alpha = if (dark) 0.40f else 0.28f)
    } else {
        MaterialTheme.colorScheme.outlineVariant.copy(alpha = if (dark) 0.7f else 0.9f)
    }
    Row(
        modifier = Modifier
            .height(36.dp)
            .clip(shape)
            .background(if (selected) nestTint(primary) else MaterialTheme.colorScheme.surfaceContainer)
            .border(width = if (selected) 1.dp else 0.75.dp, color = borderColor, shape = shape)
            .clickable(onClick = onClick)
            .padding(horizontal = if (icon != null) 13.dp else 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (selected) primary else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(15.dp),
            )
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge.copy(
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            ),
            color = if (selected) primary else MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
    }
}

@Composable
private fun DayBarLegend() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = 2.dp),
        horizontalArrangement = Arrangement.spacedBy(18.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        LegendItem("Guarding", NestHome)
        LegendItem("Entry countdown", NestAmber)
        LegendItem("Alarm", NestCrimson)
    }
}

@Composable
private fun LegendItem(text: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(8.dp).clip(CircleShape).background(color))
        Spacer(Modifier.width(6.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
    }
}

@Composable
private fun DayCard(
    group: DayGroup,
    showDeviceTag: Boolean,
    showStatusBar: Boolean,
) {
    val segments = remember(group.rawEvents) { HistoryTimelineHelper.buildDaySegments(group.rawEvents) }
    val count = group.rawEvents.size
    NestGroupCard {
        Column(modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = group.label,
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = if (count == 1) "1 event" else "$count events",
                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (showStatusBar) {
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().height(7.dp),
                    horizontalArrangement = Arrangement.spacedBy(2.5.dp),
                ) {
                    segments.forEach { seg ->
                        val segColor = when (seg.state) {
                            TimelineSegmentState.ALARM -> NestCrimson
                            TimelineSegmentState.PREALARM -> NestAmber
                            TimelineSegmentState.GUARDING -> NestHome
                            TimelineSegmentState.OFF -> MaterialTheme.colorScheme.surfaceContainerHigh
                        }
                        Box(
                            modifier = Modifier
                                .weight(seg.weight.coerceAtLeast(0.5f))
                                .fillMaxHeight()
                                .clip(RoundedCornerShape(50))
                                .background(segColor),
                        )
                    }
                }
            }
        }
        NestInsetDivider(startInset = 16.dp)
        group.entries.forEachIndexed { i, entry ->
            when (entry) {
                is TimelineEntry.Single -> TimelineEventRow(
                    event = entry.event,
                    isFirst = i == 0,
                    isLast = i == group.entries.lastIndex,
                    showDeviceTag = showDeviceTag,
                    includeDayInTime = false,
                )
                is TimelineEntry.MotionBurst -> MotionBurstRow(
                    burst = entry,
                    isFirst = i == 0,
                    isLast = i == group.entries.lastIndex,
                    showDeviceTag = showDeviceTag,
                    includeDayInTime = false,
                )
            }
            if (i < group.entries.lastIndex) {
                RowDivider()
            }
        }
        Spacer(Modifier.height(4.dp))
    }
}

@Composable
private fun RowDivider() {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 56.dp, end = 16.dp)
            .height(0.5.dp)
            .background(MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.65f)),
    )
}

@Composable
private fun MotionBurstRow(
    burst: TimelineEntry.MotionBurst,
    isFirst: Boolean,
    isLast: Boolean,
    showDeviceTag: Boolean,
    includeDayInTime: Boolean,
) {
    var expanded by remember(burst.key) { mutableStateOf(false) }
    val color = NestAway
    val lineColor = MaterialTheme.colorScheme.outlineVariant
    val badgeBg = nestTint(color)
    val count = burst.events.size
    val devName = burst.newest.deviceName.trim()
    val room = burst.newest.subtitle.trim()
        .takeIf { it.isNotBlank() && !it.equals(devName, ignoreCase = true) }
    val startClock = CountdownHelper.formatEventClock(burst.oldest.tsMs)
    val endClock = CountdownHelper.formatEventClock(burst.newest.tsMs)
    val rangeLabel = if (startClock == endClock) endClock else "$startClock – $endClock"
    val timeLabel = if (includeDayInTime) formatShortDayAndClock(burst.newest.tsMs) else endClock

    val subtitleParts = buildList {
        if (showDeviceTag && devName.isNotBlank()) add(devName)
        if (!room.isNullOrBlank()) add(room)
        if (startClock != endClock) add(rangeLabel)
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { expanded = !expanded },
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Min)
                .padding(start = 12.dp, end = 14.dp),
        ) {
            TimelineTrackIcon(
                icon = Icons.AutoMirrored.Rounded.DirectionsWalk,
                color = color,
                badgeBg = badgeBg,
                lineColor = lineColor,
                isFirst = isFirst,
                isLast = isLast && !expanded,
            )
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(start = 10.dp, top = 12.dp, bottom = 12.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Movement noticed",
                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    CountPill(text = "$count×", color = color)
                }
                if (subtitleParts.isNotEmpty()) {
                    Text(
                        text = subtitleParts.joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            Row(
                modifier = Modifier.padding(top = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                if (timeLabel.isNotEmpty()) {
                    Text(
                        text = timeLabel,
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontWeight = FontWeight.Medium,
                            fontFeatureSettings = "tnum",
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown,
                    contentDescription = if (expanded) "Collapse" else "Expand",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            }
        }

        AnimatedVisibility(visible = expanded) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 56.dp, end = 16.dp, bottom = 10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                burst.events.forEach { ev ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.6f))
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(color.copy(alpha = 0.7f)),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Movement noticed",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = if (includeDayInTime) formatShortDayAndClock(ev.tsMs) else CountdownHelper.formatEventClock(ev.tsMs),
                            style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CountPill(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(nestTint(color))
            .padding(horizontal = 7.dp, vertical = 1.dp),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(
                fontWeight = FontWeight.SemiBold,
                fontFeatureSettings = "tnum",
            ),
            color = color,
            maxLines = 1,
        )
    }
}

@Composable
private fun TimelineTrackIcon(
    icon: ImageVector,
    color: Color,
    badgeBg: Color,
    lineColor: Color,
    isFirst: Boolean,
    isLast: Boolean,
) {
    Box(
        modifier = Modifier
            .width(34.dp)
            .fillMaxHeight()
            .drawBehind {
                val cx = size.width / 2f
                val dotY = 24.dp.toPx()
                val stroke = 1.75.dp.toPx()
                val gap = 13.dp.toPx()
                if (!isFirst) {
                    val endY = (dotY - gap).coerceAtLeast(0f)
                    if (endY > 0f) {
                        drawLine(lineColor, Offset(cx, 0f), Offset(cx, endY), strokeWidth = stroke)
                    }
                }
                if (!isLast) {
                    val startY = (dotY + gap).coerceAtMost(size.height)
                    if (startY < size.height) {
                        drawLine(lineColor, Offset(cx, startY), Offset(cx, size.height), strokeWidth = stroke)
                    }
                }
            },
        contentAlignment = Alignment.TopCenter,
    ) {
        Box(
            modifier = Modifier
                .padding(top = 11.dp)
                .size(26.dp)
                .clip(CircleShape)
                .background(badgeBg)
                .border(0.75.dp, color.copy(alpha = 0.28f), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(14.dp),
            )
        }
    }
}

@Composable
private fun TimelineEventRow(
    event: GuardEvent,
    isFirst: Boolean,
    isLast: Boolean,
    showDeviceTag: Boolean,
    includeDayInTime: Boolean,
) {
    val color = eventColor(event.kind, event.severity)
    val critical = color == NestCrimson
    val isTagEvent = isNestTagEvent(event)
    val lineColor = MaterialTheme.colorScheme.outlineVariant
    val badgeBg = nestTint(color)
    val icon = if (isTagEvent) Icons.Rounded.Nfc else eventIcon(event.kind)
    val title = friendlyTitle(event, compactForDevice = !showDeviceTag)
    val rawDetail = friendlyDetail(event, title, includeDeviceName = showDeviceTag)
    val detail = if (isTagEvent) stripTagPhrase(rawDetail) else rawDetail
    val time = if (includeDayInTime) formatShortDayAndClock(event.tsMs) else CountdownHelper.formatEventClock(event.tsMs)

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .padding(start = 12.dp, end = 16.dp),
    ) {
        TimelineTrackIcon(
            icon = icon,
            color = color,
            badgeBg = badgeBg,
            lineColor = lineColor,
            isFirst = isFirst,
            isLast = isLast,
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 10.dp, top = 12.dp, bottom = 12.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                color = if (critical) NestCrimson else MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (isTagEvent) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    NestTagInlineBadge(color = color)
                    if (!detail.isNullOrBlank()) {
                        Text(
                            text = detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                    }
                }
            } else if (detail != null) {
                Text(
                    text = detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (time.isNotEmpty()) {
            Spacer(Modifier.width(10.dp))
            Text(
                text = time,
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.Medium,
                    fontFeatureSettings = "tnum",
                ),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                modifier = Modifier.padding(top = 15.dp),
            )
        }
    }
}

@Composable
private fun NestTagInlineBadge(color: Color) {
    val shape = RoundedCornerShape(50)
    Row(
        modifier = Modifier
            .clip(shape)
            .background(nestTint(color))
            .border(0.75.dp, color.copy(alpha = 0.25f), shape)
            .padding(horizontal = 7.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Icon(
            imageVector = Icons.Rounded.Nfc,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(12.dp),
        )
        Text(
            text = "Nest Tag",
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
            color = color,
            maxLines = 1,
        )
    }
}

// ───────────────────────── helpers ─────────────────────────

private val TagPhraseRegex = Regex("""(?:\s*(?:via|with|using|·|-)\s*)?\bNest\s+Tag\b""", RegexOption.IGNORE_CASE)

private fun isNestTagEvent(ev: GuardEvent): Boolean =
    ev.subtitle.contains("Nest Tag", ignoreCase = true) ||
        ev.title.contains("Nest Tag", ignoreCase = true)

private fun stripTagPhrase(detail: String?): String? {
    if (detail.isNullOrBlank()) return null
    return detail
        .replace(TagPhraseRegex, "")
        .trim()
        .trim('·', '-', ',', ' ')
        .ifBlank { null }
}

private fun eventIcon(kind: String): ImageVector = when (kind) {
    "DOOR_OPEN", "WINDOW_OPEN" -> Icons.Rounded.SensorDoor
    "DOOR_CLOSED", "WINDOW_CLOSED" -> Icons.Rounded.DoorFront
    "QUIET_OPEN" -> Icons.Rounded.TouchApp
    "MOTION" -> Icons.AutoMirrored.Rounded.DirectionsWalk
    "ARMED_HOME", "ARMED_AWAY" -> Icons.Rounded.Shield
    "DISARMED" -> Icons.Rounded.LockOpen
    "OFFLINE" -> Icons.Rounded.WifiOff
    "ONLINE" -> Icons.Rounded.Wifi
    "POWER_OUT" -> Icons.Rounded.PowerOff
    "POWER_RESTORED" -> Icons.Rounded.Bolt
    "BATTERY_DEGRADED" -> Icons.Rounded.BatteryAlert
    "ALARM", "PREALARM", "TAMPER", "PANIC", "GLASS_BREAK", "DEVICE_MOVED", "ISSUE" -> Icons.Rounded.WarningAmber
    else -> Icons.Rounded.Schedule
}

private fun eventColor(kind: String, severity: String): Color = when {
    kind == "ALARM" || kind == "TAMPER" || kind == "PANIC" || kind == "GLASS_BREAK" || severity == "critical" -> NestCrimson
    kind == "PREALARM" || kind == "POWER_OUT" || kind == "BATTERY_DEGRADED" || kind == "ISSUE" || kind == "DOOR_OPEN" || kind == "WINDOW_OPEN" || kind == "DEVICE_MOVED" || severity == "warning" -> NestAmber
    kind == "ARMED_HOME" || kind == "POWER_RESTORED" || kind == "ONLINE" || kind == "DOOR_CLOSED" || kind == "WINDOW_CLOSED" || kind == "TAMPER_CLEARED" -> NestHome
    kind == "ARMED_AWAY" || kind == "MOTION" -> NestAway
    else -> NestStone
}

private fun kindTitle(kind: String): String? = when (kind) {
    "ALARM" -> "Alarm sounded"
    "PREALARM" -> "Entry countdown started"
    "TAMPER" -> "Tampering detected"
    "TAMPER_CLEARED" -> "Cover closed"
    "PANIC" -> "Emergency alarm"
    "GLASS_BREAK" -> "Glass break detected"
    "DEVICE_MOVED" -> "Device was moved"
    "ARMED_HOME" -> "Home & Guarding turned on"
    "ARMED_AWAY" -> "Away & Guarding turned on"
    "DISARMED" -> "Security turned off"
    "DOOR_OPEN" -> "Door opened"
    "DOOR_CLOSED" -> "Door closed"
    "WINDOW_OPEN" -> "Window opened"
    "WINDOW_CLOSED" -> "Window closed"
    "QUIET_OPEN" -> "Opened quietly"
    "MOTION" -> "Movement noticed"
    "ISSUE" -> "Needs your attention"
    "BATTERY_DEGRADED" -> "Battery aging"
    "POWER_OUT" -> "Power was lost"
    "POWER_RESTORED" -> "Power is back"
    "OFFLINE" -> "Went offline"
    "ONLINE" -> "Back online"
    else -> null
}

private val CodeSuffix = Regex("""\s*\((?:code\s*)?#?\d+\)""", RegexOption.IGNORE_CASE)
private val TechnicalHint = Regex("""\bcode\b|\bnotice\b|0x[0-9a-f]+|_""", RegexOption.IGNORE_CASE)

private fun looksTechnical(text: String): Boolean {
    if (text.isBlank()) return true
    if (TechnicalHint.containsMatchIn(text)) return true
    return text.length > 3 && text.any { it.isLetter() } && text.none { it.isLowerCase() }
}

private fun friendlyTitle(ev: GuardEvent, compactForDevice: Boolean = false): String {
    if (compactForDevice) {
        when (ev.kind) {
            "DOOR_OPEN", "WINDOW_OPEN" -> return "Opened"
            "DOOR_CLOSED", "WINDOW_CLOSED" -> return "Closed"
            "QUIET_OPEN" -> return if (ev.title.contains("pressed", ignoreCase = true)) "Quiet Open pressed" else "Opened quietly"
            "MOTION" -> return "Movement noticed"
            "TAMPER" -> return "Cover opened"
            "TAMPER_CLEARED" -> return "Cover closed"
            "OFFLINE" -> return "Went offline"
            "ONLINE" -> return "Back online"
        }
    }
    val cleaned = ev.title.replace(CodeSuffix, "").trim()
    if (!looksTechnical(cleaned)) return cleaned
    return kindTitle(ev.kind) ?: "Nest Guard update"
}

private fun friendlyDetail(ev: GuardEvent, title: String, includeDeviceName: Boolean): String? {
    val devName = ev.deviceName.trim()
    val isSensorEvent = ev.kind in DoorKinds || ev.kind in MotionKinds || ev.kind == "GLASS_BREAK" || ev.kind == "DEVICE_MOVED"
    val sub = ev.subtitle.replace(CodeSuffix, "").trim()
        .takeIf {
            !looksTechnical(it) &&
                !it.equals(title, ignoreCase = true) &&
                !(isSensorEvent && !includeDeviceName && it.equals(devName, ignoreCase = true))
        }

    if (isSensorEvent) {
        val parts = buildList {
            if (includeDeviceName && devName.isNotBlank() && !title.contains(devName, ignoreCase = true)) {
                add(devName)
            }
            if (!sub.isNullOrBlank() && !sub.equals(devName, ignoreCase = true)) {
                add(sub)
            }
        }
        return parts.joinToString(" · ").ifEmpty { null }
    }

    val actor = ev.actor.trim().takeIf { it.isNotBlank() && '_' !in it }
        ?.takeIf { sub == null || !sub.contains(it, ignoreCase = true) }
        ?.takeIf { !title.contains(it, ignoreCase = true) }
    val parts = listOfNotNull(sub, actor?.let { "by $it" })
    return parts.joinToString(" · ").ifEmpty { null }
}

private fun formatShortDayAndClock(tsMs: Long): String {
    if (tsMs <= 0L) return ""
    val clock = CountdownHelper.formatEventClock(tsMs)
    val todayStart = startOfDay(System.currentTimeMillis())
    val yesterdayStart = Calendar.getInstance().apply {
        timeInMillis = todayStart
        add(Calendar.DAY_OF_YEAR, -1)
    }.timeInMillis
    val dayStart = startOfDay(tsMs)
    return when (dayStart) {
        todayStart -> clock
        yesterdayStart -> "Yesterday · $clock"
        else -> {
            val dayStr = SimpleDateFormat("MMM d", Locale.US).format(Date(tsMs))
            "$dayStr · $clock"
        }
    }
}

private fun startOfDay(tsMs: Long): Long {
    val cal = Calendar.getInstance()
    cal.timeInMillis = tsMs
    cal.set(Calendar.HOUR_OF_DAY, 0)
    cal.set(Calendar.MINUTE, 0)
    cal.set(Calendar.SECOND, 0)
    cal.set(Calendar.MILLISECOND, 0)
    return cal.timeInMillis
}

/** Groups events into local-timezone days, newest day first and newest event first within a day. */
private fun groupByDay(events: List<GuardEvent>): List<DayGroup> {
    if (events.isEmpty()) return emptyList()
    val todayStart = startOfDay(System.currentTimeMillis())
    val yesterdayStart = Calendar.getInstance().apply {
        timeInMillis = todayStart
        add(Calendar.DAY_OF_YEAR, -1)
    }.timeInMillis
    val thisYear = Calendar.getInstance().get(Calendar.YEAR)
    val sameYearFmt = SimpleDateFormat("EEE, MMM d", Locale.US)
    val otherYearFmt = SimpleDateFormat("EEE, MMM d, yyyy", Locale.US)

    return events
        .sortedByDescending { it.tsMs }
        .groupBy { if (it.tsMs <= 0L) 0L else startOfDay(it.tsMs) }
        .map { (dayStart, dayEvents) ->
            val label = when {
                dayStart == 0L -> "Earlier"
                dayStart == todayStart -> "Today"
                dayStart == yesterdayStart -> "Yesterday"
                else -> {
                    val year = Calendar.getInstance().apply { timeInMillis = dayStart }.get(Calendar.YEAR)
                    (if (year == thisYear) sameYearFmt else otherYearFmt).format(Date(dayStart))
                }
            }
            DayGroup(dayStart, label, dayEvents, collapseMotionBursts(dayEvents))
        }
}
