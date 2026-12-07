package com.osahum.nestguard

import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.ArmState
import com.osahum.nestguard.model.CountdownHelper
import com.osahum.nestguard.model.DetectChime
import com.osahum.nestguard.model.DetectPathlight
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardHardwareOptions
import com.osahum.nestguard.model.GuardPower
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.HealthBadge
import com.osahum.nestguard.model.HealthPriorityHelper
import com.osahum.nestguard.model.HistoryTimelineHelper
import com.osahum.nestguard.model.LastContactHelper
import com.osahum.nestguard.model.PredefinedRooms
import com.osahum.nestguard.model.ScheduleFormatHelper
import com.osahum.nestguard.model.SubscriptionInfo
import com.osahum.nestguard.model.TimelineSegmentState
import com.osahum.nestguard.model.UserSchedule
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardModelsTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun parsesGuardStatusAndEnums() {
        val raw = """
            {
              "online": true,
              "arm_mode": "AWAY_AND_GUARDING",
              "arm_state": "ARMED",
              "alarm_state": "PREALARMING",
              "panic_state": "ALARMING",
              "combined_alarm_state": "ALARMING",
              "exit_allowance_sec": 60,
              "prealarm_duration_sec": 30,
              "prealarm_end_time_ms": 1700000030000,
              "trigger_summary": "Motion detected at Nest Guard",
              "tamper_state": "CLEAR",
              "health_badge": "ALARM",
              "remote_control_supported": true,
              "power": {
                "ac_present": true,
                "battery_mv": 4178,
                "battery_pct": 100,
                "battery_health": "OK",
                "charging": true
              }
            }
        """.trimIndent()
        val parsed = json.decodeFromString(GuardStatus.serializer(), raw)
        assertTrue(parsed.online)
        assertEquals(ArmMode.AWAY_AND_GUARDING, parsed.armMode)
        assertEquals(ArmState.ARMED, parsed.armState)
        assertEquals(AlarmState.PREALARMING, parsed.alarmState)
        assertEquals(AlarmState.ALARMING, parsed.effectiveAlarmState)
        assertEquals(HealthBadge.ALARM, parsed.healthBadge)
        assertEquals("OK", parsed.power.batteryHealth)
        assertEquals(100, parsed.power.batteryPct)
    }

    @Test
    fun formatsCountdownSecondsCorrectly() {
        val targetMs = 1_700_000_025_000L
        val nowMs = 1_700_000_000_000L
        val remaining = CountdownHelper.remainingSeconds(targetMs, nowMs, 30)
        assertEquals(25, remaining)
        assertEquals("0:25", CountdownHelper.formatMmSs(remaining))
        assertEquals("1:05", CountdownHelper.formatMmSs(65))
    }

    @Test
    fun enforcesNestHealthPriorityHierarchy() {
        val offlineStatus = GuardStatus(online = false, alarmStateRaw = "ALARMING", power = GuardPower(acPresent = false))
        assertEquals(HealthBadge.OFFLINE, HealthPriorityHelper.resolveBadge(offlineStatus))

        val alarmStatus = GuardStatus(online = true, alarmStateRaw = "ALARMING", power = GuardPower(acPresent = false))
        assertEquals(HealthBadge.ALARM, HealthPriorityHelper.resolveBadge(alarmStatus))

        val powerOutStatus = GuardStatus(online = true, alarmStateRaw = "NOT_ALARMING", power = GuardPower(acPresent = false))
        assertEquals(HealthBadge.POWER_OUT, HealthPriorityHelper.resolveBadge(powerOutStatus))

        val healthy = GuardStatus(online = true, alarmStateRaw = "NOT_ALARMING", power = GuardPower(acPresent = true, batteryHealth = "OK"))
        assertNull(HealthPriorityHelper.resolveBadge(healthy))
    }

    @Test
    fun formatsUserSchedulesAndTimelineSegments() {
        val weekday = UserSchedule(mode = "scheduled", days = listOf(1, 2, 3, 4, 5), startMin = 9 * 60, endMin = 17 * 60)
        assertEquals("Mon–Fri • 9:00 AM – 5:00 PM", ScheduleFormatHelper.formatSummary(weekday))
        assertEquals("Always active", ScheduleFormatHelper.formatSummary(UserSchedule()))

        val events = listOf(
            GuardEvent(id = 3, tsMs = 3000L, kind = "DISARMED"),
            GuardEvent(id = 2, tsMs = 2000L, kind = "ALARM"),
            GuardEvent(id = 1, tsMs = 1000L, kind = "ARMED_AWAY"),
        )
        val segs = HistoryTimelineHelper.buildDaySegments(events)
        assertEquals(3, segs.size)
        assertEquals(TimelineSegmentState.GUARDING, segs[0].state)
        assertEquals(TimelineSegmentState.ALARM, segs[1].state)
        assertEquals(TimelineSegmentState.OFF, segs[2].state)

        assertEquals(
            "Less than a minute ago",
            LastContactHelper.formatLastContact(SubscriptionInfo(fresh = true, ageSeconds = 12.0), online = true),
        )
    }

    @Test
    fun parsesGuardHardwareOptionsAndPredefinedRooms() {
        val raw = """
            {
              "online": true,
              "arm_mode": "DISARMED",
              "installation_mode": "PIR_TEST",
              "ambient_motion_detected": true,
              "guard_options": {
                "exit_allowance_sec": 120,
                "prealarm_home_sec": 15,
                "prealarm_away_sec": 45,
                "arming_requires_auth": true,
                "motion_detection_enabled": true,
                "pet_rejection_enabled": true,
                "bypass_feature_enabled": false,
                "home_motion_enabled": false,
                "away_motion_enabled": true,
                "home_glass_break_enabled": false,
                "away_glass_break_enabled": true,
                "microphone_enabled": true,
                "where_id": 12,
                "guard_room": "Living Room",
                "guard_label": "Front Hall Guard"
              }
            }
        """.trimIndent()
        val status = json.decodeFromString(GuardStatus.serializer(), raw)
        assertEquals("PIR_TEST", status.installationMode)
        assertTrue(status.ambientMotionDetected)
        assertEquals(120, status.guardOptions.exitAllowanceSec)
        assertEquals(15, status.guardOptions.prealarmHomeSec)
        assertEquals(45, status.guardOptions.prealarmAwaySec)
        assertTrue(status.guardOptions.armingRequiresAuth)
        assertTrue(status.guardOptions.petRejectionEnabled)
        assertEquals(12, status.guardOptions.whereId)
        assertEquals("Living Room", PredefinedRooms.nameForId(12))
        assertEquals("No delay", GuardHardwareOptions.formatDelayLabel(0))
        assertEquals("30 seconds", GuardHardwareOptions.formatDelayLabel(30))
        assertEquals("2 minutes", GuardHardwareOptions.formatDelayLabel(120))
    }

    @Test
    fun parsesDetectsInsideGuardStatus() {
        val raw = """
            {
              "online": true,
              "arm_mode": "DISARMED",
              "detects": [
                {
                  "node_id": "18b4300000000002",
                  "placement": "WINDOW",
                  "major_fixture_type": 2,
                  "minor_fixture_type": 1,
                  "where_id": 10,
                  "where_label": "Kitchen",
                  "fixture_label": "Kitchen Window",
                  "quiet_open_enabled": false,
                  "pathlight_brightness": 4,
                  "pathlight_mode": "HIGH",
                  "chime_sound": 2,
                  "chime_mode": "DOUBLE",
                  "motion_enabled": true,
                  "home_enabled": true,
                  "away_enabled": false,
                  "online": true,
                  "open_close_state": "OPEN",
                  "tamper_state": "CLEAR",
                  "battery_status": "OK",
                  "serial_number": "00AA00AA00000002",
                  "sw_version": "1.3-2"
                }
              ]
            }
        """.trimIndent()
        val parsed = json.decodeFromString(GuardStatus.serializer(), raw)
        assertEquals(1, parsed.detects.size)
        val det = parsed.detects.first()
        assertEquals("18b4300000000002", det.nodeId)
        assertEquals(DetectPlacement.WINDOW, det.placementEnum)
        assertEquals(DetectPathlight.HIGH, det.pathlightEnum)
        assertEquals(DetectChime.DOUBLE, det.chimeEnum)
        assertEquals("Kitchen Window", det.fixtureLabel)
        assertEquals("OPEN", det.openCloseState)
    }

    @Test
    fun parsesDetectBatteryDegradationTelemetry() {
        val raw = """
            {
              "arm_mode": "DISARMED",
              "detects": [
                {
                  "node_id": "18b4300000000002",
                  "fixture_label": "Front Door",
                  "online": true,
                  "battery_status": "OK",
                  "battery_health": "DEGRADED",
                  "battery_degraded": true,
                  "battery_health_reason": "Aging CR123A cell (2.74 V, 1.16 Ω resistance).",
                  "battery_voltage_v": 2.74,
                  "battery_temp_comp_v": 2.76,
                  "battery_resistance_ohm": 1.16,
                  "battery_temperature_c": 27.6,
                  "battery_measured_utc": "2026-01-01T13:01:28Z"
                },
                {
                  "node_id": "18b4300000000003",
                  "fixture_label": "Master Bedroom",
                  "online": true,
                  "battery_status": "OK",
                  "battery_health": "OK",
                  "battery_degraded": false,
                  "battery_voltage_v": 3.19,
                  "battery_resistance_ohm": 0.26,
                  "battery_temperature_c": 24.3
                }
              ]
            }
        """.trimIndent()
        val parsed = json.decodeFromString(GuardStatus.serializer(), raw)
        assertEquals(2, parsed.detects.size)

        val front = parsed.detects[0]
        assertEquals("DEGRADED", front.effectiveBatteryHealth)
        assertTrue(front.hasBatteryIssue)
        assertTrue(front.isBatteryDegraded)
        assertFalse(front.isBatteryCritical)
        assertEquals(2.74, front.batteryVoltageV!!, 0.001)
        assertEquals(1.16, front.batteryResistanceOhm!!, 0.001)
        assertEquals(27.6, front.batteryTemperatureC!!, 0.001)

        val master = parsed.detects[1]
        assertEquals("OK", master.effectiveBatteryHealth)
        assertFalse(master.hasBatteryIssue)
        assertFalse(master.isBatteryDegraded)
        assertEquals(3.19, master.batteryVoltageV!!, 0.001)
        assertEquals(0.26, master.batteryResistanceOhm!!, 0.001)
    }

    @Test
    fun `cleartext HTTP is allowed only for private LAN and loopback hosts`() {
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://192.168.1.50:8420"))
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://10.0.0.5:8420"))
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://172.16.0.10:8420"))
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://100.64.1.2:8420"))
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://localhost:8420"))
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://guard.local:8420"))
        assertTrue(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("https://guard.example.com"))
        assertFalse(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://guard.example.com"))
        assertFalse(com.osahum.nestguard.data.SettingsPrefs.isCleartextAllowed("http://203.0.113.10:8420"))
    }

    @Test
    fun `parses valid pairing QR URIs and JSON and rejects unsafe or invalid payloads`() {
        val uriRes = com.osahum.nestguard.data.PairingQrParser.parse(
            "nsr://connect?url=http%3A%2F%2F192.168.1.50%3A8420&token=abc123def456&name=My%20Home",
        )
        assertTrue(uriRes is com.osahum.nestguard.data.PairingQrResult.Success)
        val uriPayload = (uriRes as com.osahum.nestguard.data.PairingQrResult.Success).payload
        assertEquals("http://192.168.1.50:8420", uriPayload.baseUrl)
        assertEquals("abc123def456", uriPayload.apiToken)
        assertEquals("My Home", uriPayload.homeName)

        val jsonRes = com.osahum.nestguard.data.PairingQrParser.parse(
            """{"url":"https://guard.example.com","token":"secret-tok","name":"Cabin"}""",
        )
        assertTrue(jsonRes is com.osahum.nestguard.data.PairingQrResult.Success)
        val jsonPayload = (jsonRes as com.osahum.nestguard.data.PairingQrResult.Success).payload
        assertEquals("https://guard.example.com", jsonPayload.baseUrl)
        assertEquals("secret-tok", jsonPayload.apiToken)
        assertEquals("Cabin", jsonPayload.homeName)

        val unsafeRes = com.osahum.nestguard.data.PairingQrParser.parse(
            "nsr://connect?url=http%3A%2F%2Fguard.example.com&token=abc123",
        )
        assertTrue(unsafeRes is com.osahum.nestguard.data.PairingQrResult.Error)

        val missingToken = com.osahum.nestguard.data.PairingQrParser.parse(
            "nsr://connect?url=http%3A%2F%2F192.168.1.50%3A8420",
        )
        assertTrue(missingToken is com.osahum.nestguard.data.PairingQrResult.Error)

        val garbage = com.osahum.nestguard.data.PairingQrParser.parse("https://example.com/not-nsr")
        assertTrue(garbage is com.osahum.nestguard.data.PairingQrResult.Error)
    }

    @Test
    fun `encodes default GuardHardwareOptions fields explicitly for PUT guard-options`() {
        val encoded = com.osahum.nestguard.data.GuardApiClient().encodeGuardOptions(GuardHardwareOptions())
        val obj = json.parseToJsonElement(encoded) as kotlinx.serialization.json.JsonObject

        assertEquals("60", obj["exit_allowance_sec"]?.toString())
        assertEquals("30", obj["prealarm_home_sec"]?.toString())
        assertEquals("30", obj["prealarm_away_sec"]?.toString())
        assertEquals("false", obj["arming_requires_auth"]?.toString())
        assertEquals("true", obj["motion_detection_enabled"]?.toString())
        assertEquals("false", obj["pet_rejection_enabled"]?.toString())
        assertEquals("true", obj["bypass_feature_enabled"]?.toString())
        assertEquals("false", obj["home_motion_enabled"]?.toString())
        assertEquals("true", obj["away_motion_enabled"]?.toString())
        assertEquals("false", obj["home_glass_break_enabled"]?.toString())
        assertEquals("true", obj["away_glass_break_enabled"]?.toString())
        assertEquals("true", obj["microphone_enabled"]?.toString())
        assertTrue(obj.containsKey("where_id"))
        assertTrue(obj.containsKey("guard_room"))
        assertTrue(obj.containsKey("guard_label"))
    }
}
