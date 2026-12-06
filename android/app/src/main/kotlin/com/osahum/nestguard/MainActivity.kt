package com.osahum.nestguard

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.Icons
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.People
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.People
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.osahum.nestguard.alarm.AlarmNotificationManager
import com.osahum.nestguard.model.AlarmPayload
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.DetectSettingsUpdate
import com.osahum.nestguard.ui.GuardViewModel
import com.osahum.nestguard.ui.components.HealthAlertsModalSheet
import com.osahum.nestguard.ui.components.PinPadModalSheet
import com.osahum.nestguard.ui.screens.AddDetectScreen
import com.osahum.nestguard.ui.screens.AddTagScreen
import com.osahum.nestguard.ui.screens.AlarmOptionsScreen
import com.osahum.nestguard.ui.screens.DetectDeviceScreen
import com.osahum.nestguard.ui.screens.GuardDeviceScreen
import com.osahum.nestguard.ui.screens.GuardHomeScreen
import com.osahum.nestguard.ui.screens.GuardWifiSetupScreen
import com.osahum.nestguard.ui.screens.HistoryScreen
import com.osahum.nestguard.ui.screens.PasscodesScreen
import com.osahum.nestguard.ui.screens.SettingsScreen
import com.osahum.nestguard.ui.screens.eventMatchesDevice
import com.osahum.nestguard.ui.theme.NestGuardTheme

enum class GuardTab(val label: String, val icon: ImageVector, val selectedIcon: ImageVector) {
    GUARD("Home", Icons.Outlined.Shield, Icons.Rounded.Shield),
    HISTORY("Activity", Icons.Outlined.History, Icons.Rounded.History),
    PASSCODES("People", Icons.Outlined.People, Icons.Rounded.People),
    SETTINGS("Settings", Icons.Outlined.Settings, Icons.Rounded.Settings),
}

enum class GuardSubScreen { NONE, ALARM_OPTIONS, GUARD_DEVICE, DETECT_DEVICE, ADD_DETECT, ADD_TAG, GUARD_WIFI_SETUP }

private data class Destination(val tab: GuardTab, val sub: GuardSubScreen)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AlarmNotificationManager.ensureChannels(this)
        enableEdgeToEdge()
        setContent {
            NestGuardTheme {
                NestGuardRootApp()
            }
        }
    }
}

@Composable
fun NestGuardRootApp(vm: GuardViewModel = viewModel()) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    var currentTab by rememberSaveable { mutableStateOf(GuardTab.GUARD) }
    var subScreen by rememberSaveable { mutableStateOf(GuardSubScreen.NONE) }
    var selectedDetectId by rememberSaveable { mutableStateOf<String?>(null) }
    var historyDeviceFilter by rememberSaveable { mutableStateOf<String?>(null) }
    var showHealthAlertsSheet by remember { mutableStateOf(false) }
    val context = LocalContext.current

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.onAppForegrounded() }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { vm.onAppBackgrounded() }

    BackHandler(enabled = subScreen != GuardSubScreen.NONE) {
        when (subScreen) {
            GuardSubScreen.ADD_DETECT -> vm.clearDetectPairState()
            GuardSubScreen.DETECT_DEVICE -> vm.cancelDetectCalibration()
            else -> Unit
        }
        subScreen = GuardSubScreen.NONE
    }

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        val permLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.RequestPermission(),
        ) { }
        LaunchedEffect(Unit) {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                permLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            if (subScreen == GuardSubScreen.NONE) {
                Column {
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .height(0.75.dp)
                            .background(MaterialTheme.colorScheme.outlineVariant),
                    )
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp,
                    ) {
                        GuardTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = {
                                    subScreen = GuardSubScreen.NONE
                                    currentTab = tab
                                    vm.onTabSelected(tab.label)
                                },
                                icon = {
                                    Icon(
                                        if (selected) tab.selectedIcon else tab.icon,
                                        contentDescription = tab.label,
                                    )
                                },
                                label = { Text(tab.label, style = MaterialTheme.typography.labelMedium) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.onSurface,
                                    selectedTextColor = MaterialTheme.colorScheme.onSurface,
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    indicatorColor = MaterialTheme.colorScheme.surfaceContainer,
                                ),
                            )
                        }
                    }
                }
            }
        },
    ) { innerPadding ->
        val contentModifier = Modifier.padding(bottom = innerPadding.calculateBottomPadding())
        AnimatedContent(
            targetState = Destination(currentTab, subScreen),
            transitionSpec = { fadeIn(tween(220, delayMillis = 60)) togetherWith fadeOut(tween(120)) },
            label = "destination",
        ) { dest ->
        when (dest.sub) {
            GuardSubScreen.ALARM_OPTIONS -> AlarmOptionsScreen(
                options = state.status.guardOptions,
                passcodeToArmLocal = state.config.passcodeToArm,
                detects = state.status.detects,
                saving = state.optionsSaving || state.detectSaving,
                onBack = { subScreen = GuardSubScreen.NONE },
                onUpdateOptions = vm::updateGuardOptions,
                onToggleDetectMode = { nid, mode, enabled ->
                    val upd = if (mode == ArmMode.HOME_AND_GUARDING) {
                        DetectSettingsUpdate(homeEnabled = enabled)
                    } else {
                        DetectSettingsUpdate(awayEnabled = enabled)
                    }
                    vm.updateDetectSettings(nid, upd)
                },
                onResetDefaults = vm::resetAlarmOptions,
                modifier = contentModifier,
            )

            GuardSubScreen.GUARD_DEVICE -> {
                val guardNid = state.status.device.nodeId
                val guardEvents = remember(state.history, guardNid) {
                    state.history.filter { eventMatchesDevice(it, guardNid, guardNid) }
                }
                GuardDeviceScreen(
                    homeName = state.config.homeName,
                    status = state.status,
                    events = guardEvents,
                    diagnostics = state.diagnostics,
                    diagnosticsRunning = state.diagnosticsRunning,
                    motionTestActive = state.motionTestActive,
                    motionTestBusy = state.motionTestBusy,
                    saving = state.optionsSaving,
                    onBack = { subScreen = GuardSubScreen.NONE },
                    onUpdateOptions = { transform -> vm.updateGuardOptions(transform, syncPasscodeToArm = null) },
                    onSetMotionWalkTest = vm::setMotionWalkTest,
                    onRunDiagnostics = vm::runDiagnostics,
                    onSeeAllActivity = {
                        historyDeviceFilter = guardNid.ifBlank { "__guard__" }
                        subScreen = GuardSubScreen.NONE
                        currentTab = GuardTab.HISTORY
                        vm.onTabSelected(GuardTab.HISTORY.label)
                    },
                    modifier = contentModifier,
                )
            }

            GuardSubScreen.DETECT_DEVICE -> {
                val activeDetect = state.status.detects.firstOrNull { it.nodeId == selectedDetectId }
                    ?: state.status.detects.firstOrNull()
                if (activeDetect == null) {
                    LaunchedEffect(Unit) { subScreen = GuardSubScreen.NONE }
                } else {
                    val guardNid = state.status.device.nodeId
                    val detectEvents = remember(state.history, activeDetect.nodeId, guardNid) {
                        state.history.filter { eventMatchesDevice(it, activeDetect.nodeId, guardNid) }
                    }
                    DetectDeviceScreen(
                        detect = activeDetect,
                        guardStatus = state.status,
                        events = detectEvents,
                        saving = state.detectSaving,
                        testBusy = state.detectTestModeBusy,
                        onBack = {
                            vm.cancelDetectCalibration()
                            subScreen = GuardSubScreen.NONE
                        },
                        onUpdateSettings = { upd -> vm.updateDetectSettings(activeDetect.nodeId, upd) },
                        onSetTestMode = { mode -> vm.setDetectTestMode(activeDetect.nodeId, mode) },
                        onDelete = {
                            vm.cancelDetectCalibration()
                            vm.deleteDetect(activeDetect.nodeId) { subScreen = GuardSubScreen.NONE }
                        },
                        onSeeAllActivity = {
                            vm.cancelDetectCalibration()
                            historyDeviceFilter = activeDetect.nodeId
                            subScreen = GuardSubScreen.NONE
                            currentTab = GuardTab.HISTORY
                            vm.onTabSelected(GuardTab.HISTORY.label)
                        },
                        calibrationState = state.detectCalibration,
                        onStartCalibration = {
                            vm.startDetectCalibration(
                                nodeId = activeDetect.nodeId,
                                placement = activeDetect.placementEnum,
                                fixtureLabel = activeDetect.fixtureLabel.ifBlank { "Nest Detect" },
                                initialOpenCloseState = activeDetect.openCloseState,
                                fromPairing = false,
                            )
                        },
                        onBeginPlacementGuidance = vm::beginDetectPlacementGuidance,
                        onProceedOpenCloseTest = vm::proceedDetectOpenCloseTest,
                        onRetryCalibrationStep = vm::retryDetectCalibrationStep,
                        onContinueAfterOpenCloseTimeout = vm::continueDetectCalibrationAfterTimeout,
                        onFinishCalibration = vm::finishDetectCalibration,
                        onRestartCalibration = vm::restartDetectCalibration,
                        onCancelCalibration = vm::cancelDetectCalibration,
                        modifier = contentModifier,
                    )
                }
            }

            GuardSubScreen.ADD_TAG -> AddTagScreen(
                users = state.users,
                existingTags = state.nfcTags,
                scanBusy = state.tagScanBusy,
                saving = state.tagSaving,
                errorMessage = state.tagScanError,
                scannedTag = state.scannedTag,
                savedTag = state.savedTag,
                onTagTapped = vm::onNestTagTapped,
                onSaveTag = vm::saveScannedTag,
                onScanAgain = vm::clearTagScan,
                onDone = {
                    vm.clearTagScan()
                    subScreen = GuardSubScreen.NONE
                },
                modifier = contentModifier,
            )

            GuardSubScreen.ADD_DETECT -> AddDetectScreen(
                pairing = state.detectPairing,
                pairError = state.detectPairError,
                pairedSensor = state.detectPairResult,
                liveSensors = state.status.detects,
                saving = state.detectSaving,
                onBack = {
                    vm.clearDetectPairState()
                    subScreen = GuardSubScreen.NONE
                },
                onPair = vm::pairDetect,
                onSaveConfig = vm::updateDetectSettings,
                onDone = {
                    vm.clearDetectPairState()
                    subScreen = GuardSubScreen.NONE
                },
                calibrationState = state.detectCalibration,
                onStartCalibration = { nodeId, placement, label, initialState ->
                    vm.startDetectCalibration(
                        nodeId = nodeId,
                        placement = placement,
                        fixtureLabel = label,
                        initialOpenCloseState = initialState,
                        fromPairing = true,
                    )
                },
                onBeginPlacementGuidance = vm::beginDetectPlacementGuidance,
                onProceedOpenCloseTest = vm::proceedDetectOpenCloseTest,
                onRetryCalibrationStep = vm::retryDetectCalibrationStep,
                onContinueAfterOpenCloseTimeout = vm::continueDetectCalibrationAfterTimeout,
                onFinishCalibration = vm::finishDetectCalibration,
                onRestartCalibration = vm::restartDetectCalibration,
                onCancelCalibration = vm::cancelDetectCalibration,
                modifier = contentModifier,
            )

            GuardSubScreen.GUARD_WIFI_SETUP -> GuardWifiSetupScreen(
                onBack = { subScreen = GuardSubScreen.NONE },
                onScanPairingQr = { payload ->
                    vm.saveConnection(
                        state.config.copy(
                            baseUrl = payload.baseUrl,
                            apiToken = payload.apiToken,
                            homeName = payload.homeName.ifBlank { state.config.homeName },
                        ),
                    )
                },
                modifier = contentModifier,
            )

            GuardSubScreen.NONE -> when (dest.tab) {
                GuardTab.GUARD -> {
                    val homeRecentEvents = remember(state.history) {
                        val notable = state.history.filter { it.kind != "MOTION" }
                        (if (notable.isNotEmpty()) notable else state.history).take(3)
                    }
                    GuardHomeScreen(
                        homeName = state.config.homeName,
                        status = state.status,
                        pendingArmMode = state.pendingArmMode,
                        latestEvent = homeRecentEvents.firstOrNull(),
                        nowMs = state.nowMs,
                        sseConnected = state.sseConnected,
                        isConfigured = state.config.isConfigured,
                        commandBusy = state.commandBusy,
                        bannerMessage = state.homeBannerMessage,
                        onSelectMode = vm::selectMode,
                        emergencyContacts = state.config.emergencyContacts,
                        recentEvents = homeRecentEvents,
                        onOpenHistory = {
                            historyDeviceFilter = null
                            currentTab = GuardTab.HISTORY
                            vm.onTabSelected(GuardTab.HISTORY.label)
                        },
                    onOpenSettings = { currentTab = GuardTab.SETTINGS },
                    onOpenGuardWifiSetup = { subScreen = GuardSubScreen.GUARD_WIFI_SETUP },
                    onScanPairingQr = { payload ->
                        vm.saveConnection(
                            state.config.copy(
                                baseUrl = payload.baseUrl,
                                apiToken = payload.apiToken,
                                homeName = payload.homeName.ifBlank { state.config.homeName },
                            ),
                        )
                    },
                    onOpenAlarmScreen = {
                        vm.launchTestAlarmUi(
                            AlarmPayload(
                                level = state.status.effectiveAlarmState.wireName,
                                source = state.status.triggerSummary ?: "Intrusion detected at Nest Guard",
                                prealarmDurationSec = state.status.prealarmDurationSec,
                                armMode = state.status.armMode.wireName,
                                test = false,
                            ),
                        )
                    },
                    onOpenHealthAlerts = { showHealthAlertsSheet = true },
                    onOpenAlarmOptions = { subScreen = GuardSubScreen.ALARM_OPTIONS },
                    onOpenGuardDevice = { subScreen = GuardSubScreen.GUARD_DEVICE },
                    onOpenDetectDevice = { nid ->
                        selectedDetectId = nid
                        subScreen = GuardSubScreen.DETECT_DEVICE
                    },
                    onOpenAddDetect = {
                        vm.clearDetectPairState()
                        subScreen = GuardSubScreen.ADD_DETECT
                    },
                        onTriggerPanic = vm::triggerPanicAlarm,
                        onEndPanic = vm::requestEndPanicAlarm,
                        modifier = contentModifier,
                    )
                }
                GuardTab.HISTORY -> HistoryScreen(
                    events = state.history,
                    lookbackDays = state.historyLookbackDays,
                    loading = state.historyLoading,
                    errorMessage = state.historyError,
                    guardNodeId = state.status.device.nodeId,
                    guardLabel = state.status.guardOptions.guardLabel.ifBlank { "Nest Guard" },
                    detects = state.status.detects,
                    selectedDeviceId = historyDeviceFilter,
                    onSelectDevice = { historyDeviceFilter = it },
                    onSelectLookback = vm::setHistoryLookbackDays,
                    modifier = contentModifier,
                )
                GuardTab.PASSCODES -> PasscodesScreen(
                    users = state.users,
                    tags = state.nfcTags,
                    busy = state.usersBusy,
                    tagsBusy = state.tagsBusy,
                    errorMessage = state.usersError,
                    tagsError = state.tagsError,
                    onCreateUser = vm::createUser,
                    onUpdateUser = vm::updateUser,
                    onDeleteUser = vm::deleteUser,
                    onOpenAddTag = {
                        vm.clearTagScan()
                        subScreen = GuardSubScreen.ADD_TAG
                    },
                    onUpdateTag = vm::updateNfcTag,
                    onDeleteTag = vm::deleteNfcTag,
                    modifier = contentModifier,
                )
                GuardTab.SETTINGS -> SettingsScreen(
                    config = state.config,
                    status = state.status,
                    connectionTestResult = state.connectionTestResult,
                    diagnostics = state.diagnostics,
                    diagnosticsRunning = state.diagnosticsRunning,
                    onSaveConnection = vm::saveConnection,
                    onSavePreferencesOnly = { cfg -> vm.saveConfig(cfg, reconnect = false) },
                    onResetAlarmOptions = vm::resetAlarmOptions,
                    onSaveEmergencyContacts = vm::saveEmergencyContacts,
                    onTestConnection = vm::testConnection,
                    onTestAlarmAlert = vm::triggerLocalAlarmPreview,
                    onSaveTimezone = vm::updateTimezone,
                    onSaveGuardPlacement = vm::updateGuardPlacement,
                    onRunDiagnostics = vm::runDiagnostics,
                    onOpenAlarmOptions = { subScreen = GuardSubScreen.ALARM_OPTIONS },
                    onOpenGuardDevice = { subScreen = GuardSubScreen.GUARD_DEVICE },
                    onOpenDetectDevice = { nid ->
                        selectedDetectId = nid
                        subScreen = GuardSubScreen.DETECT_DEVICE
                    },
                    onOpenAddDetect = {
                        vm.clearDetectPairState()
                        subScreen = GuardSubScreen.ADD_DETECT
                    },
                    onOpenAddTag = {
                        vm.clearTagScan()
                        subScreen = GuardSubScreen.ADD_TAG
                    },
                    onOpenGuardWifiSetup = { subScreen = GuardSubScreen.GUARD_WIFI_SETUP },
                    modifier = contentModifier,
                )
            }
        }
        }
    }

    if (state.pinSheetEndPanic) {
        PinPadModalSheet(
            title = "End panic alarm",
            subtitle = "Enter your passcode",
            errorMessage = state.pinSheetError,
            submitting = state.commandBusy,
            onDismiss = vm::dismissPinSheet,
            onSubmitPin = { pin -> vm.endPanicAlarm(pin) },
        )
    } else state.pinSheetMode?.let { targetMode ->
        val pinTitle = when (targetMode) {
            ArmMode.DISARMED -> "Turn security off"
            ArmMode.HOME_AND_GUARDING -> "Turn on Home"
            ArmMode.AWAY_AND_GUARDING -> "Turn on Away"
        }
        val pinSubtitle = if (targetMode == ArmMode.DISARMED) {
            "Enter your passcode"
        } else {
            "Your passcode is needed to turn security on"
        }
        PinPadModalSheet(
            title = pinTitle,
            subtitle = pinSubtitle,
            errorMessage = state.pinSheetError,
            submitting = state.commandBusy,
            onDismiss = vm::dismissPinSheet,
            onSubmitPin = vm::submitPinForMode,
        )
    }

    if (showHealthAlertsSheet) {
        HealthAlertsModalSheet(
            alerts = state.status.healthAlerts,
            onDismiss = { showHealthAlertsSheet = false },
        )
    }
}
