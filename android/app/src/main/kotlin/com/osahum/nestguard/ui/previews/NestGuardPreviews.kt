package com.osahum.nestguard.ui.previews

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.data.NestTagScanResult
import com.osahum.nestguard.data.ServerConfig
import com.osahum.nestguard.model.CellularInfo
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.EmergencyContact
import com.osahum.nestguard.model.GuardDeviceInfo
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardHardwareOptions
import com.osahum.nestguard.model.GuardPower
import com.osahum.nestguard.model.GuardSettingsSummary
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.GuardUser
import com.osahum.nestguard.model.HealthAlert
import com.osahum.nestguard.model.NfcTag
import com.osahum.nestguard.model.SubscriptionInfo
import com.osahum.nestguard.model.UserSchedule
import com.osahum.nestguard.ui.alarm.AlarmAlertContent
import com.osahum.nestguard.ui.components.HealthAlertsContent
import com.osahum.nestguard.ui.components.PinPadContent
import com.osahum.nestguard.ui.components.TechnicalInfoContent
import com.osahum.nestguard.ui.screens.AddDetectScreen
import com.osahum.nestguard.ui.screens.AddTagScreen
import com.osahum.nestguard.ui.screens.AlarmOptionsScreen
import com.osahum.nestguard.ui.screens.DetectDeviceScreen
import com.osahum.nestguard.ui.screens.GuardDeviceScreen
import com.osahum.nestguard.ui.screens.GuardHomeScreen
import com.osahum.nestguard.ui.screens.HistoryScreen
import com.osahum.nestguard.ui.screens.PasscodesScreen
import com.osahum.nestguard.ui.screens.SettingsScreen
import com.osahum.nestguard.ui.theme.NestGuardTheme

private val sampleNow = 1_795_685_000_000L

private fun sampleStatus(
    armMode: String = "DISARMED",
    armState: String = "DISARMED",
    alarmState: String = "NOT_ALARMING",
    acPresent: Boolean = true,
): GuardStatus {
    return GuardStatus(
        online = true,
        armModeRaw = armMode,
        armStateRaw = armState,
        alarmStateRaw = alarmState,
        exitAllowanceSec = 60,
        expectedArmTimeMs = sampleNow + 42_000L,
        prealarmDurationSec = 30,
        prealarmEndTimeMs = sampleNow + 22_000L,
        triggerSummary = if (alarmState != "NOT_ALARMING") "Motion detected at Nest Guard" else null,
        tamperState = "CLEAR",
        healthAlerts = if (!acPresent) {
            listOf(
                HealthAlert(
                    id = "power_out",
                    kind = "POWER_OUT",
                    severity = "warning",
                    title = "Mains power disconnected",
                    body = "Nest Guard is running on its backup battery.",
                ),
            )
        } else {
            emptyList()
        },
        power = GuardPower(
            acPresent = acPresent,
            batteryMv = 4178,
            batteryPct = 100,
            batteryHealth = "OK",
            charging = acPresent,
        ),
        device = GuardDeviceInfo(
            nodeId = "18b4300000000001",
            modelLabel = "Nest Guard-1 (Rev 19)",
            serialNumber = "00AA00AA00000001",
            swVersion = "1.4-7",
            mfgDate = "2017-11",
            fabricId = "0011223344556677",
            guardRoom = "Entryway",
            guardLabel = "Nest Guard",
            cellular = CellularInfo(vendor = "Telit", model = "LE910-NA1", firmware = "20.00.522-B118", country = "US"),
        ),
        subscription = SubscriptionInfo(fresh = true, ageSeconds = 8.0, counterSubConfirmed = true, notifyCount = 3, keepaliveCount = 12, keyId = "0x2e2f"),
        settings = GuardSettingsSummary(timezoneName = "UTC", utcOffsetMinutes = 0, guardRoom = "Entryway", userCount = 2),
        guardOptions = GuardHardwareOptions(guardRoom = "Entryway", guardLabel = "Nest Guard"),
        detects = listOf(
            sampleDetect(),
            sampleDetect().copy(
                nodeId = "18b4300000000003",
                placement = "WINDOW",
                whereLabel = "Living Room",
                fixtureLabel = "Patio Window",
                openCloseState = "CLOSED",
            ),
        ),
    )
}

private fun sampleDetect() = DetectSensor(
    nodeId = "18b4300000000002",
    placement = "DOOR",
    majorFixtureType = 1,
    minorFixtureType = 2,
    whereId = 0,
    whereLabel = "Entryway",
    fixtureLabel = "Front Door",
    quietOpenEnabled = true,
    pathlightBrightness = 2,
    pathlightMode = "LOW",
    chimeSound = 1,
    chimeMode = "SINGLE",
    motionEnabled = true,
    homeEnabled = true,
    awayEnabled = true,
    online = true,
    paired = true,
    openCloseState = "CLOSED",
    tamperState = "CLEAR",
    batteryStatus = "OK",
    serialNumber = "00AA00AA00000002",
    swVersion = "1.3-2",
    hwRevision = 16,
)

private val sampleEvents = listOf(
    GuardEvent(1, sampleNow - 120_000L, "", "0x235a0303", "DISARMED", "Security set to Off", "Disarmed by Alex via Nest Tag", "Alex", "info"),
    GuardEvent(2, sampleNow - 480_000L, "", "0x235a0301", "PREALARM", "Entry countdown started", "Motion detected at Nest Guard", "Nest Guard", "warning"),
    GuardEvent(3, sampleNow - 900_000L, "", "0x235a0303", "ARMED_AWAY", "Armed: Away and Guarding", "Alex via Guard keypad", "Alex", "info"),
    GuardEvent(4, sampleNow - 3_600_000L, "", "0x235a0303", "ARMED_HOME", "Armed: Home and Guarding", "Armed by Alex via Nest Tag", "Alex", "info"),
)

private val sampleTag = NfcTag(
    id = "18b43004000577bf",
    tokenId = "18b43004000577bf",
    serial = "16AA01AD491709KJ",
    label = "Alex's Tag",
    userId = "18b4300000000001",
    personName = "Alex",
    enabled = true,
    active = true,
)

private val sampleTagScan = NestTagScanResult(
    deviceId = "18b43004000577bf",
    serial = "16AA01AD491709KJ",
    publicKeyHex = "04" + "a1".repeat(64),
    challengeHex = "b2".repeat(16),
    signatureHex = "30" + "c3".repeat(32),
    vendor = "Nest",
    product = "Nest Tag",
    revision = "1",
)

private val sampleUsers = listOf(
    GuardUser("user_1", 1, "18b4300000000001", "Alex", "Owner", true, 4, "Always active", scheduleActive = true),
    GuardUser(
        id = "user_2",
        dictKey = 2,
        userId = "18b4300000000002",
        name = "Housekeeper",
        role = "Guest",
        enabled = true,
        pinLength = 6,
        scheduleLabel = "Mon–Fri • 9:00 AM – 5:00 PM",
        scheduleActive = false,
        schedule = UserSchedule(mode = "scheduled", days = listOf(1, 2, 3, 4, 5), startMin = 540, endMin = 1020),
    ),
)

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeOffPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(),
                latestEvent = sampleEvents.first(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeGuardingPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(armMode = "AWAY_AND_GUARDING", armState = "ARMED"),
                latestEvent = sampleEvents.last(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeCountdownPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(armMode = "AWAY_AND_GUARDING", armState = "ARMED", alarmState = "PREALARMING"),
                latestEvent = sampleEvents[1],
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AlarmAlertPreview() {
    NestGuardTheme(darkTheme = true) {
        AlarmAlertContent(
            level = "ALARMING",
            source = "Motion detected at Nest Guard",
            initialCountdownSec = 30,
            isTest = false,
            onSilencePhone = {},
            onTapDisarm = {},
        )
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun HistoryPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            HistoryScreen(events = sampleEvents, lookbackDays = 10)
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun PasscodesPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            PasscodesScreen(
                users = sampleUsers,
                tags = listOf(
                    com.osahum.nestguard.model.NfcTag(
                        id = "18b43004000577bf",
                        tokenId = "18b43004000577bf",
                        serial = "16AA01AD491709KJ",
                        label = "Alex's Tag",
                        userId = "18b4300000000001",
                        personName = "Alex",
                        enabled = true,
                        active = true,
                    ),
                ),
                busy = false,
                errorMessage = null,
                onCreateUser = { _, _, _, _, _ -> },
                onUpdateUser = { _, _, _, _, _, _, _ -> },
                onDeleteUser = { _, _ -> },
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun SettingsPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            SettingsScreen(
                config = ServerConfig(
                    apiToken = "configured",
                    passcodeToArm = true,
                    remindMeEnabled = true,
                    emergencyContacts = listOf(EmergencyContact("1", "Alex Mobile", "+1 555 010 0000")),
                ),
                status = sampleStatus(),
                connectionTestResult = "Connected • Guard online (14 ms)",
                onSaveConnection = {},
                onTestConnection = {},
                onTestAlarmAlert = {},
                onSaveTimezone = { _, _ -> },
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun TechnicalInfoPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            TechnicalInfoContent(
                homeName = "Home",
                status = sampleStatus(),
                modifier = Modifier.padding(20.dp),
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 420)
@Composable
fun HealthAlertsPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            HealthAlertsContent(
                alerts = sampleStatus(acPresent = false).healthAlerts,
                modifier = Modifier.padding(20.dp),
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AlarmOptionsPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            AlarmOptionsScreen(
                options = sampleStatus().guardOptions,
                passcodeToArmLocal = false,
                onBack = {},
                onUpdateOptions = { _, _ -> },
                onResetDefaults = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardDevicePreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardDeviceScreen(
                homeName = "Home",
                status = sampleStatus(),
                diagnostics = emptyList(),
                diagnosticsRunning = false,
                motionTestActive = false,
                motionTestBusy = false,
                onBack = {},
                onUpdateOptions = {},
                onSetMotionWalkTest = {},
                onRunDiagnostics = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun DetectDevicePreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            DetectDeviceScreen(
                detect = sampleDetect(),
                guardStatus = sampleStatus(),
                onBack = {},
                onUpdateSettings = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddDetectPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddDetectScreen(
                pairing = false,
                pairError = null,
                pairedSensor = null,
                liveSensors = emptyList(),
                saving = false,
                onBack = {},
                onPair = { _, _, _, _, _ -> },
                onSaveConfig = { _, _ -> },
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeHomeModePreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(armMode = "HOME_AND_GUARDING", armState = "ARMED"),
                latestEvent = sampleEvents.last(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeAwayDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(armMode = "AWAY_AND_GUARDING", armState = "ARMED"),
                latestEvent = sampleEvents.last(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeOffDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(acPresent = false),
                latestEvent = sampleEvents.first(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun DetectOpenPreview() {
    NestGuardTheme {
        Surface(color = MaterialTheme.colorScheme.background) {
            DetectDeviceScreen(
                detect = sampleDetect().copy(openCloseState = "OPEN"),
                guardStatus = sampleStatus(),
                onBack = {},
                onUpdateSettings = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun DetectDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            DetectDeviceScreen(
                detect = sampleDetect(),
                guardStatus = sampleStatus(),
                onBack = {},
                onUpdateSettings = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun HistoryDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            HistoryScreen(events = sampleEvents, lookbackDays = 10)
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun SettingsDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            SettingsScreen(
                config = ServerConfig(apiToken = "configured"),
                status = sampleStatus(),
                connectionTestResult = "Connected to your Nest Guard",
                onSaveConnection = {},
                onTestConnection = {},
                onTestAlarmAlert = {},
                onSaveTimezone = { _, _ -> },
            )
        }
    }
}

@Composable
private fun PinPadBottomSheetFrame(
    darkTheme: Boolean,
    errorMessage: String? = null,
) {
    NestGuardTheme(darkTheme = darkTheme) {
        Box(modifier = Modifier.fillMaxSize()) {
            Surface(color = MaterialTheme.colorScheme.background) {
                GuardHomeScreen(
                    homeName = "Home",
                    status = sampleStatus(armMode = "AWAY_AND_GUARDING", armState = "ARMED"),
                    latestEvent = sampleEvents.last(),
                    nowMs = sampleNow,
                    sseConnected = true,
                    isConfigured = true,
                    commandBusy = false,
                    bannerMessage = null,
                    onSelectMode = {},
                    onOpenHistory = {},
                    onOpenSettings = {},
                    onOpenAlarmScreen = {},
                    recentEvents = sampleEvents,
                )
            }
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.42f)),
            )
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth(),
                shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
                color = MaterialTheme.colorScheme.surface,
                tonalElevation = 2.dp,
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Spacer(Modifier.height(10.dp))
                    Box(
                        modifier = Modifier
                            .width(36.dp)
                            .height(4.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.28f)),
                    )
                    Spacer(Modifier.height(6.dp))
                    PinPadContent(
                        title = "Disarm Nest Guard",
                        subtitle = "Enter your passcode",
                        errorMessage = errorMessage,
                        submitting = false,
                        onSubmitPin = {},
                        modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 4.dp, bottom = 16.dp),
                    )
                    // Simulate gesture navigation bar inset (24dp)
                    Spacer(Modifier.height(24.dp))
                }
            }
        }
    }
}

@Preview(name = "Compact 360x780 Light", showBackground = true, widthDp = 360, heightDp = 780)
@Preview(name = "Standard 390x820 Light", showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun PinPadCompactLightPreview() {
    PinPadBottomSheetFrame(darkTheme = false, errorMessage = null)
}

@Preview(name = "Compact 360x780 Dark Error", showBackground = true, widthDp = 360, heightDp = 780)
@Preview(name = "Standard 390x820 Dark Error", showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun PinPadCompactDarkPreview() {
    PinPadBottomSheetFrame(darkTheme = true, errorMessage = "Incorrect passcode. Try again.")
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeLightPreview() {
    NestGuardTheme(darkTheme = false) {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(armMode = "HOME_AND_GUARDING", armState = "ARMED"),
                latestEvent = sampleEvents.first(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardHomeDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardHomeScreen(
                homeName = "Home",
                status = sampleStatus(armMode = "AWAY_AND_GUARDING", armState = "ARMED"),
                latestEvent = sampleEvents.first(),
                nowMs = sampleNow,
                sseConnected = true,
                isConfigured = true,
                commandBusy = false,
                bannerMessage = null,
                onSelectMode = {},
                onOpenHistory = {},
                onOpenSettings = {},
                onOpenAlarmScreen = {},
                recentEvents = sampleEvents,
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun GuardDeviceDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            GuardDeviceScreen(
                homeName = "Home",
                status = sampleStatus(),
                diagnostics = emptyList(),
                diagnosticsRunning = false,
                motionTestActive = false,
                motionTestBusy = false,
                onBack = {},
                onUpdateOptions = {},
                onSetMotionWalkTest = {},
                onRunDiagnostics = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddDetectDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddDetectScreen(
                pairing = false,
                pairError = null,
                pairedSensor = null,
                liveSensors = emptyList(),
                saving = false,
                onBack = {},
                onPair = { _, _, _, _, _ -> },
                onSaveConfig = { _, _ -> },
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddTagWaitingPreview() {
    NestGuardTheme(darkTheme = false) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddTagScreen(
                users = sampleUsers,
                existingTags = listOf(sampleTag),
                scanBusy = false,
                saving = false,
                errorMessage = null,
                scannedTag = null,
                savedTag = null,
                onTagTapped = {},
                onSaveTag = { _, _ -> },
                onScanAgain = {},
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddTagWaitingDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddTagScreen(
                users = sampleUsers,
                existingTags = listOf(sampleTag),
                scanBusy = false,
                saving = false,
                errorMessage = null,
                scannedTag = null,
                savedTag = null,
                onTagTapped = {},
                onSaveTag = { _, _ -> },
                onScanAgain = {},
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddTagFoundPreview() {
    NestGuardTheme(darkTheme = false) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddTagScreen(
                users = sampleUsers,
                existingTags = emptyList(),
                scanBusy = false,
                saving = false,
                errorMessage = null,
                scannedTag = sampleTagScan,
                savedTag = null,
                onTagTapped = {},
                onSaveTag = { _, _ -> },
                onScanAgain = {},
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddTagFoundDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddTagScreen(
                users = sampleUsers,
                existingTags = emptyList(),
                scanBusy = false,
                saving = false,
                errorMessage = null,
                scannedTag = sampleTagScan,
                savedTag = null,
                onTagTapped = {},
                onSaveTag = { _, _ -> },
                onScanAgain = {},
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddTagSavedPreview() {
    NestGuardTheme(darkTheme = false) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddTagScreen(
                users = sampleUsers,
                existingTags = listOf(sampleTag),
                scanBusy = false,
                saving = false,
                errorMessage = null,
                scannedTag = null,
                savedTag = sampleTag,
                onTagTapped = {},
                onSaveTag = { _, _ -> },
                onScanAgain = {},
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AddTagSavedDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AddTagScreen(
                users = sampleUsers,
                existingTags = listOf(sampleTag),
                scanBusy = false,
                saving = false,
                errorMessage = null,
                scannedTag = null,
                savedTag = sampleTag,
                onTagTapped = {},
                onSaveTag = { _, _ -> },
                onScanAgain = {},
                onDone = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun PasscodesDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            PasscodesScreen(
                users = sampleUsers,
                tags = listOf(sampleTag),
                busy = false,
                errorMessage = null,
                onCreateUser = { _, _, _, _, _ -> },
                onUpdateUser = { _, _, _, _, _, _, _ -> },
                onDeleteUser = { _, _ -> },
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 820)
@Composable
fun AlarmOptionsDarkPreview() {
    NestGuardTheme(darkTheme = true) {
        Surface(color = MaterialTheme.colorScheme.background) {
            AlarmOptionsScreen(
                options = sampleStatus().guardOptions,
                passcodeToArmLocal = false,
                onBack = {},
                onUpdateOptions = { _, _ -> },
                onResetDefaults = {},
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 360, heightDp = 780)
@Composable
fun AlarmAlertCompactPreview() {
    NestGuardTheme(darkTheme = true) {
        AlarmAlertContent(
            level = "PREALARMING",
            source = "Front Door opened",
            initialCountdownSec = 30,
            isTest = false,
            onSilencePhone = {},
            onTapDisarm = {},
        )
    }
}
