package com.osahum.nestguard.model

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

enum class ArmMode(val wireName: String, val label: String) {
    DISARMED("DISARMED", "Off"),
    HOME_AND_GUARDING("HOME_AND_GUARDING", "Home & Guarding"),
    AWAY_AND_GUARDING("AWAY_AND_GUARDING", "Away & Guarding");

    companion object {
        fun fromWire(value: String?): ArmMode = entries.firstOrNull { it.wireName == value } ?: DISARMED
    }
}

enum class ArmState(val wireName: String) {
    DISARMED("DISARMED"),
    ARMING("ARMING"),
    ARMED("ARMED");

    companion object {
        fun fromWire(value: String?): ArmState = entries.firstOrNull { it.wireName == value } ?: DISARMED
    }
}

enum class AlarmState(val wireName: String, val urgency: Int) {
    NOT_ALARMING("NOT_ALARMING", 0),
    PREALARMING("PREALARMING", 1),
    ALARMING("ALARMING", 2);

    companion object {
        fun fromWire(value: String?): AlarmState = entries.firstOrNull { it.wireName == value } ?: NOT_ALARMING
    }
}

enum class HealthBadge(val wireName: String, val label: String) {
    OFFLINE("OFFLINE", "Offline"),
    ALARM("ALARM", "Alarm"),
    PREALARM("PREALARM", "Entry Countdown"),
    POWER_OUT("POWER_OUT", "Power Out"),
    ISSUE("ISSUE", "Issue");

    companion object {
        fun fromWire(value: String?): HealthBadge? = entries.firstOrNull { it.wireName == value }
    }
}

@Serializable
data class BlockingIssue(
    val code: Int? = null,
    val label: String = "",
    @SerialName("timestamp_ms") val timestampMs: Long? = null,
)

@Serializable
data class ActiveDisturbance(
    val code: Int? = null,
    val label: String = "",
    @SerialName("timestamp_ms") val timestampMs: Long? = null,
)

@Serializable
data class HealthAlert(
    val id: String = "",
    val kind: String = "",
    val severity: String = "warning",
    val title: String = "",
    val body: String = "",
)

@Serializable
data class GuardPower(
    @SerialName("ac_present") val acPresent: Boolean = true,
    @SerialName("battery_mv") val batteryMv: Int? = null,
    @SerialName("battery_pct") val batteryPct: Int? = null,
    @SerialName("battery_health") val batteryHealth: String = "OK",
    val charging: Boolean = false,
)

@Serializable
data class CellularInfo(
    val vendor: String? = null,
    val model: String? = null,
    val firmware: String? = null,
    @SerialName("sw_build") val swBuild: String? = null,
    val country: String? = null,
)

@Serializable
data class GuardDeviceInfo(
    @SerialName("node_id") val nodeId: String = "",
    val product: String = "Nest Guard (1st Generation)",
    @SerialName("model_label") val modelLabel: String = "Nest Guard-1",
    @SerialName("serial_number") val serialNumber: String? = null,
    @SerialName("sw_version") val swVersion: String? = null,
    @SerialName("hw_revision") val hwRevision: Int? = null,
    @SerialName("mfg_date") val mfgDate: String? = null,
    @SerialName("fabric_id") val fabricId: String? = null,
    @SerialName("guard_room") val guardRoom: String = "",
    @SerialName("guard_label") val guardLabel: String = "Nest Guard",
    @SerialName("where_id") val whereId: Int? = null,
    val cellular: CellularInfo? = null,
)

@Serializable
data class GuardHardwareOptions(
    @SerialName("exit_allowance_sec") val exitAllowanceSec: Int = 60,
    @SerialName("prealarm_home_sec") val prealarmHomeSec: Int = 30,
    @SerialName("prealarm_away_sec") val prealarmAwaySec: Int = 30,
    @SerialName("arming_requires_auth") val armingRequiresAuth: Boolean = false,
    @SerialName("motion_detection_enabled") val motionDetectionEnabled: Boolean = true,
    @SerialName("pet_rejection_enabled") val petRejectionEnabled: Boolean = false,
    @SerialName("bypass_feature_enabled") val bypassFeatureEnabled: Boolean = true,
    @SerialName("home_motion_enabled") val homeMotionEnabled: Boolean = false,
    @SerialName("away_motion_enabled") val awayMotionEnabled: Boolean = true,
    @SerialName("home_glass_break_enabled") val homeGlassBreakEnabled: Boolean = false,
    @SerialName("away_glass_break_enabled") val awayGlassBreakEnabled: Boolean = true,
    @SerialName("microphone_enabled") val microphoneEnabled: Boolean = true,
    @SerialName("where_id") val whereId: Int? = null,
    @SerialName("guard_room") val guardRoom: String = "",
    @SerialName("guard_label") val guardLabel: String = "Nest Guard",
) {
    companion object {
        val EXIT_DELAY_OPTIONS = listOf(0, 10, 15, 30, 45, 60, 120, 180, 300)
        val PREALARM_DELAY_OPTIONS = listOf(0, 15, 30, 45, 60, 120, 180, 300)

        fun formatDelayLabel(seconds: Int): String = when {
            seconds <= 0 -> "No delay"
            seconds < 60 -> "$seconds seconds"
            seconds == 60 -> "1 minute"
            seconds % 60 == 0 -> "${seconds / 60} minutes"
            else -> "$seconds seconds"
        }
    }
}

data class PredefinedRoom(val id: Int, val name: String)

object PredefinedRooms {
    val all: List<PredefinedRoom> = listOf(
        PredefinedRoom(0, "Entryway"),
        PredefinedRoom(1, "Basement"),
        PredefinedRoom(2, "Hallway"),
        PredefinedRoom(3, "Den"),
        PredefinedRoom(4, "Attic"),
        PredefinedRoom(5, "Master Bedroom"),
        PredefinedRoom(6, "Downstairs"),
        PredefinedRoom(7, "Garage"),
        PredefinedRoom(8, "Kids Room"),
        PredefinedRoom(9, "Bathroom"),
        PredefinedRoom(10, "Kitchen"),
        PredefinedRoom(11, "Family Room"),
        PredefinedRoom(12, "Living Room"),
        PredefinedRoom(13, "Bedroom"),
        PredefinedRoom(14, "Office"),
        PredefinedRoom(15, "Upstairs"),
        PredefinedRoom(16, "Dining Room"),
        PredefinedRoom(22, "Shed"),
    )

    fun nameForId(id: Int?): String? = all.firstOrNull { it.id == id }?.name
}

@Serializable
data class SubscriptionInfo(
    val fresh: Boolean = false,
    @SerialName("age_seconds") val ageSeconds: Double? = null,
    @SerialName("counter_sub_confirmed") val counterSubConfirmed: Boolean = false,
    @SerialName("notify_count") val notifyCount: Int = 0,
    @SerialName("keepalive_count") val keepaliveCount: Int = 0,
    @SerialName("last_notify_utc") val lastNotifyUtc: String? = null,
    @SerialName("last_keepalive_utc") val lastKeepaliveUtc: String? = null,
    @SerialName("timeout_sec") val timeoutSec: Int? = null,
    @SerialName("key_id") val keyId: String? = null,
    @SerialName("service_endpoint_id") val serviceEndpointId: String? = null,
)

@Serializable
data class GuardSettingsSummary(
    @SerialName("timezone_name") val timezoneName: String = "UTC",
    @SerialName("utc_offset_minutes") val utcOffsetMinutes: Int = 180,
    @SerialName("guard_room") val guardRoom: String = "",
    @SerialName("guard_label") val guardLabel: String = "Nest Guard",
    @SerialName("user_count") val userCount: Int = 1,
)

enum class DetectPlacement(val wireName: String, val label: String, val majorType: Int, val defaultMinor: Int) {
    DOOR("DOOR", "Door", 1, 2),
    WINDOW("WINDOW", "Window", 2, 1),
    WALL("WALL", "Wall (Motion Only)", 3, 1);

    companion object {
        fun fromWire(value: String?): DetectPlacement =
            entries.firstOrNull { it.wireName == value?.uppercase() } ?: DOOR
    }
}

enum class DetectPathlight(val wireName: String, val label: String, val wireVal: Int) {
    OFF("OFF", "Off", 1),
    LOW("LOW", "Low", 2),
    MEDIUM("MEDIUM", "Medium", 3),
    HIGH("HIGH", "High", 4);

    companion object {
        fun fromWire(value: String?): DetectPathlight =
            entries.firstOrNull { it.wireName == value?.uppercase() } ?: LOW
    }
}

enum class DetectChime(val wireName: String, val label: String, val wireVal: Int) {
    OFF("OFF", "Off", 0),
    SINGLE("SINGLE", "Single", 1),
    DOUBLE("DOUBLE", "Double", 2);

    companion object {
        fun fromWire(value: String?): DetectChime =
            entries.firstOrNull { it.wireName == value?.uppercase() } ?: SINGLE
    }
}

@Serializable
data class DetectSensor(
    @SerialName("node_id") val nodeId: String = "",
    val placement: String = "DOOR",
    @SerialName("major_fixture_type") val majorFixtureType: Int = 1,
    @SerialName("minor_fixture_type") val minorFixtureType: Int = 2,
    @SerialName("where_id") val whereId: Int = 0,
    @SerialName("where_label") val whereLabel: String = "Entryway",
    @SerialName("fixture_label") val fixtureLabel: String = "Door Sensor",
    @SerialName("quiet_open_enabled") val quietOpenEnabled: Boolean = true,
    @SerialName("pathlight_brightness") val pathlightBrightness: Int = 2,
    @SerialName("pathlight_mode") val pathlightMode: String = "LOW",
    @SerialName("chime_sound") val chimeSound: Int = 1,
    @SerialName("chime_mode") val chimeMode: String = "SINGLE",
    @SerialName("motion_enabled") val motionEnabled: Boolean = true,
    @SerialName("home_enabled") val homeEnabled: Boolean = true,
    @SerialName("away_enabled") val awayEnabled: Boolean = true,
    val online: Boolean = false,
    val paired: Boolean = true,
    @SerialName("open_close_state") val openCloseState: String = "UNKNOWN",
    @SerialName("tamper_state") val tamperState: String = "CLEAR",
    @SerialName("motion_detected") val motionDetected: Boolean = false,
    @SerialName("last_motion_utc") val lastMotionUtc: String? = null,
    @SerialName("battery_status") val batteryStatus: String = "OK",
    @SerialName("battery_health") val batteryHealth: String = "OK",
    @SerialName("battery_degraded") val batteryDegraded: Boolean = false,
    @SerialName("battery_health_reason") val batteryHealthReason: String? = null,
    @SerialName("battery_voltage_v") val batteryVoltageV: Double? = null,
    @SerialName("battery_temp_comp_v") val batteryTempCompV: Double? = null,
    @SerialName("battery_resistance_ohm") val batteryResistanceOhm: Double? = null,
    @SerialName("battery_temperature_c") val batteryTemperatureC: Double? = null,
    @SerialName("battery_measured_utc") val batteryMeasuredUtc: String? = null,
    @SerialName("button_state") val buttonState: String = "UP",
    @SerialName("button_presses") val buttonPresses: Int = 0,
    @SerialName("serial_number") val serialNumber: String? = null,
    @SerialName("sw_version") val swVersion: String? = null,
    @SerialName("hw_revision") val hwRevision: Int? = null,
    @SerialName("last_seen_utc") val lastSeenUtc: String? = null,
    @SerialName("counter_sub_confirmed") val counterSubConfirmed: Boolean = false,
    @SerialName("settings_ack_code") val settingsAckCode: String? = null,
) {
    val placementEnum: DetectPlacement get() = DetectPlacement.fromWire(placement)
    val pathlightEnum: DetectPathlight get() = DetectPathlight.fromWire(pathlightMode)
    val chimeEnum: DetectChime get() = DetectChime.fromWire(chimeMode)
    val effectiveBatteryHealth: String
        get() = when {
            batteryHealth.isNotBlank() && !batteryHealth.equals("OK", ignoreCase = true) ->
                batteryHealth.uppercase()
            batteryDegraded -> "DEGRADED"
            batteryStatus.isNotBlank() && !batteryStatus.equals("OK", ignoreCase = true) ->
                batteryStatus.uppercase()
            else -> "OK"
        }
    val hasBatteryIssue: Boolean get() = effectiveBatteryHealth != "OK"
    val isBatteryDegraded: Boolean get() = effectiveBatteryHealth == "DEGRADED"
    val isBatteryCritical: Boolean get() = effectiveBatteryHealth == "CRITICAL"
}

@Serializable
data class DetectsResponse(
    val detects: List<DetectSensor> = emptyList(),
)

@Serializable
data class DetectSettingsUpdate(
    val placement: String? = null,
    @SerialName("major_fixture_type") val majorFixtureType: Int? = null,
    @SerialName("minor_fixture_type") val minorFixtureType: Int? = null,
    @SerialName("where_id") val whereId: Int? = null,
    @SerialName("where_label") val whereLabel: String? = null,
    @SerialName("fixture_label") val fixtureLabel: String? = null,
    @SerialName("quiet_open_enabled") val quietOpenEnabled: Boolean? = null,
    @SerialName("pathlight_mode") val pathlightMode: String? = null,
    @SerialName("chime_mode") val chimeMode: String? = null,
    @SerialName("motion_enabled") val motionEnabled: Boolean? = null,
    @SerialName("home_enabled") val homeEnabled: Boolean? = null,
    @SerialName("away_enabled") val awayEnabled: Boolean? = null,
)

@Serializable
data class DetectPairResult(
    val ok: Boolean = false,
    val paired: Boolean = false,
    val detect: DetectSensor? = null,
    val error: String? = null,
)

@Serializable
data class GuardStatus(
    val online: Boolean = false,
    @SerialName("arm_mode") val armModeRaw: String = "DISARMED",
    @SerialName("arm_state") val armStateRaw: String = "DISARMED",
    @SerialName("alarm_state") val alarmStateRaw: String = "NOT_ALARMING",
    @SerialName("panic_state") val panicStateRaw: String = "NOT_ALARMING",
    @SerialName("installation_mode") val installationMode: String = "IDLE",
    @SerialName("combined_alarm_state") val combinedAlarmStateRaw: String = "",
    @SerialName("active_disturbances") val activeDisturbances: List<ActiveDisturbance> = emptyList(),
    @SerialName("exit_allowance_sec") val exitAllowanceSec: Int = 60,
    @SerialName("expected_arm_time_ms") val expectedArmTimeMs: Long? = null,
    @SerialName("prealarm_duration_sec") val prealarmDurationSec: Int = 30,
    @SerialName("prealarm_end_time_ms") val prealarmEndTimeMs: Long? = null,
    @SerialName("trigger_summary") val triggerSummary: String? = null,
    @SerialName("tamper_state") val tamperState: String = "CLEAR",
    @SerialName("ambient_motion_detected") val ambientMotionDetected: Boolean = false,
    @SerialName("blocking_issues") val blockingIssues: List<BlockingIssue> = emptyList(),
    @SerialName("health_alerts") val healthAlerts: List<HealthAlert> = emptyList(),
    @SerialName("health_badge") val healthBadgeRaw: String = "",
    @SerialName("remote_control_supported") val remoteControlSupported: Boolean = true,
    val power: GuardPower = GuardPower(),
    val device: GuardDeviceInfo = GuardDeviceInfo(),
    val subscription: SubscriptionInfo = SubscriptionInfo(),
    val settings: GuardSettingsSummary = GuardSettingsSummary(),
    @SerialName("guard_options") val guardOptions: GuardHardwareOptions = GuardHardwareOptions(),
    val detects: List<DetectSensor> = emptyList(),
    @SerialName("server_ts_utc") val serverTsUtc: String = "",
) {
    val armMode: ArmMode get() = ArmMode.fromWire(armModeRaw)
    val armState: ArmState get() = ArmState.fromWire(armStateRaw)
    val alarmState: AlarmState get() = AlarmState.fromWire(alarmStateRaw)
    val panicState: AlarmState get() = AlarmState.fromWire(panicStateRaw)
    val effectiveAlarmState: AlarmState
        get() {
            if (combinedAlarmStateRaw.isNotBlank()) {
                return AlarmState.fromWire(combinedAlarmStateRaw)
            }
            return if (panicState.urgency > alarmState.urgency) panicState else alarmState
        }
    val healthBadge: HealthBadge?
        get() = HealthBadge.fromWire(healthBadgeRaw) ?: HealthPriorityHelper.resolveBadge(this)
}

@Serializable
data class GuardEvent(
    val id: Long = 0,
    @SerialName("ts_ms") val tsMs: Long = 0,
    @SerialName("ts_utc") val tsUtc: String = "",
    @SerialName("profile_id") val profileId: String = "",
    val kind: String = "",
    val title: String = "",
    val subtitle: String = "",
    val actor: String = "",
    val severity: String = "info",
    @SerialName("device_id") val deviceId: String = "",
    @SerialName("device_name") val deviceName: String = "",
)

@Serializable
data class HistoryResponse(
    val events: List<GuardEvent> = emptyList(),
)

@Serializable
data class UserSchedule(
    val mode: String = "always",
    val days: List<Int> = listOf(1, 2, 3, 4, 5, 6, 7),
    @SerialName("start_min") val startMin: Int = 540,
    @SerialName("end_min") val endMin: Int = 1020,
    @SerialName("start_date") val startDate: String? = null,
    @SerialName("end_date") val endDate: String? = null,
)

@Serializable
data class GuardUser(
    val id: String,
    @SerialName("dict_key") val dictKey: Int,
    @SerialName("user_id") val userId: String,
    val name: String,
    val role: String,
    val enabled: Boolean,
    @SerialName("pin_length") val pinLength: Int,
    @SerialName("schedule_label") val scheduleLabel: String = "Always active",
    @SerialName("schedule_active") val scheduleActive: Boolean = true,
    val schedule: UserSchedule = UserSchedule(),
)

@Serializable
data class UsersResponse(
    val users: List<GuardUser> = emptyList(),
)

@Serializable
data class NfcTag(
    val id: String,
    @SerialName("token_id") val tokenId: String,
    val serial: String = "",
    val label: String = "Nest Tag",
    @SerialName("user_id") val userId: String = "",
    @SerialName("person_name") val personName: String = "",
    val enabled: Boolean = true,
    val active: Boolean = true,
    @SerialName("added_utc") val addedUtc: String = "",
)

@Serializable
data class NfcTagsResponse(
    val tags: List<NfcTag> = emptyList(),
)

@Serializable
data class EmergencyContact(
    val id: String,
    val name: String,
    val phone: String,
)

@Serializable
data class AlarmPayload(
    val level: String = "ALARMING",
    val source: String = "Motion detected at Nest Guard",
    @SerialName("prealarm_duration_sec") val prealarmDurationSec: Int = 30,
    @SerialName("arm_mode") val armMode: String = "AWAY_AND_GUARDING",
    val test: Boolean = false,
)

@Serializable
data class HealthResponse(
    val ok: Boolean = false,
    @SerialName("guard_connected") val guardConnected: Boolean = false,
    val product: String = "Nest Guard (1st Generation)",
)

@Serializable
data class CommandResult(
    val id: String = "",
    val ok: Boolean = false,
    val outcome: String = "",
    val detail: String = "",
    val actor: String? = null,
    @SerialName("status_code") val statusCode: String? = null,
    @SerialName("blocking_issues") val blockingIssues: List<BlockingIssue> = emptyList(),
    val error: String? = null,
)

enum class DiagnosticStatus { PASS, WARN, FAIL }

data class DiagnosticCheck(
    val label: String,
    val detail: String,
    val status: DiagnosticStatus,
)

enum class TimelineSegmentState { OFF, GUARDING, PREALARM, ALARM }

data class TimelineSegment(
    val weight: Float,
    val state: TimelineSegmentState,
)

object HealthPriorityHelper {
    fun resolveBadge(status: GuardStatus): HealthBadge? {
        return when {
            !status.online -> HealthBadge.OFFLINE
            status.effectiveAlarmState == AlarmState.ALARMING -> HealthBadge.ALARM
            status.effectiveAlarmState == AlarmState.PREALARMING -> HealthBadge.PREALARM
            !status.power.acPresent -> HealthBadge.POWER_OUT
            status.blockingIssues.isNotEmpty() ||
                status.tamperState == "TAMPERED" ||
                status.power.batteryHealth in listOf("LOW", "VERY_LOW") -> HealthBadge.ISSUE
            else -> null
        }
    }
}

object ScheduleFormatHelper {
    private val dayNames = mapOf(
        1 to "Mon",
        2 to "Tue",
        3 to "Wed",
        4 to "Thu",
        5 to "Fri",
        6 to "Sat",
        7 to "Sun",
    )

    fun formatMinutes(minutes: Int): String {
        val m = minutes.coerceIn(0, 1439)
        val h24 = m / 60
        val min = m % 60
        val amPm = if (h24 < 12) "AM" else "PM"
        val h12 = if (h24 % 12 == 0) 12 else h24 % 12
        return "%d:%02d %s".format(Locale.US, h12, min, amPm)
    }

    fun formatSummary(schedule: UserSchedule): String {
        if (schedule.mode != "scheduled") return "Always active"
        val sortedDays = schedule.days.distinct().sorted()
        val dayStr = when (sortedDays) {
            listOf(1, 2, 3, 4, 5, 6, 7) -> "Daily"
            listOf(1, 2, 3, 4, 5) -> "Mon–Fri"
            listOf(6, 7) -> "Weekends"
            else -> sortedDays.mapNotNull { dayNames[it] }.joinToString(", ").ifEmpty { "Daily" }
        }
        val window = "${formatMinutes(schedule.startMin)} – ${formatMinutes(schedule.endMin)}"
        return if (!schedule.startDate.isNullOrBlank() || !schedule.endDate.isNullOrBlank()) {
            "$dayStr • $window (${schedule.startDate ?: "…"} to ${schedule.endDate ?: "…"})"
        } else {
            "$dayStr • $window"
        }
    }
}

object HistoryTimelineHelper {
    fun buildDaySegments(dayEvents: List<GuardEvent>): List<TimelineSegment> {
        if (dayEvents.isEmpty()) return listOf(TimelineSegment(1f, TimelineSegmentState.OFF))
        val chronological = dayEvents.sortedBy { it.tsMs }
        val segments = mutableListOf<TimelineSegment>()
        for (ev in chronological) {
            val state = when (ev.kind) {
                "ALARM", "TAMPER", "PANIC" -> TimelineSegmentState.ALARM
                "PREALARM" -> TimelineSegmentState.PREALARM
                "ARMED_HOME", "ARMED_AWAY" -> TimelineSegmentState.GUARDING
                else -> TimelineSegmentState.OFF
            }
            if (segments.isNotEmpty() && segments.last().state == state) {
                val last = segments.removeAt(segments.lastIndex)
                segments.add(last.copy(weight = last.weight + 1f))
            } else {
                segments.add(TimelineSegment(1f, state))
            }
        }
        return segments
    }
}

object LastContactHelper {
    fun formatLastContact(sub: SubscriptionInfo, online: Boolean): String {
        val age = sub.ageSeconds
        if (online && (age == null || age < 60.0)) {
            return "Less than a minute ago"
        }
        if (age != null) {
            val sec = age.toInt().coerceAtLeast(0)
            return when {
                sec < 60 -> "Less than a minute ago"
                sec < 3600 -> "${sec / 60}m ago"
                else -> "${sec / 3600}h ago"
            }
        }
        return sub.lastNotifyUtc ?: sub.lastKeepaliveUtc ?: "Unknown"
    }
}

object CountdownHelper {
    fun remainingSeconds(targetEpochOrSeconds: Long?, nowMs: Long, fallbackTotalSec: Int): Int {
        if (targetEpochOrSeconds == null || targetEpochOrSeconds <= 0L) {
            return fallbackTotalSec.coerceAtLeast(0)
        }
        val targetMs = if (targetEpochOrSeconds < 10_000_000_000L) {
            targetEpochOrSeconds * 1000L
        } else {
            targetEpochOrSeconds
        }
        val diff = ((targetMs - nowMs) + 999L) / 1000L
        return diff.toInt().coerceIn(0, 600)
    }

    fun formatMmSs(seconds: Int): String {
        val s = seconds.coerceAtLeast(0)
        return "%d:%02d".format(Locale.US, s / 60, s % 60)
    }

    fun formatEventClock(tsMs: Long?): String {
        if (tsMs == null || tsMs <= 0L) return ""
        val fmt = SimpleDateFormat("h:mm a", Locale.US).apply {
            timeZone = TimeZone.getDefault()
        }
        return fmt.format(Date(tsMs))
    }
}
