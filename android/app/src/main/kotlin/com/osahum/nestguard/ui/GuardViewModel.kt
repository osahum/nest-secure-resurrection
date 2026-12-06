package com.osahum.nestguard.ui

import android.Manifest
import android.app.Application
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.osahum.nestguard.data.GuardApiClient
import com.osahum.nestguard.data.NestTagReader
import com.osahum.nestguard.data.NestTagScanResult
import com.osahum.nestguard.data.ServerConfig
import com.osahum.nestguard.data.SettingsPrefs
import com.osahum.nestguard.model.AlarmPayload
import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.ArmState
import com.osahum.nestguard.model.CommandResult
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.DetectSettingsUpdate
import com.osahum.nestguard.model.DiagnosticCheck
import com.osahum.nestguard.model.DiagnosticStatus
import com.osahum.nestguard.model.EmergencyContact
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardHardwareOptions
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.GuardUser
import com.osahum.nestguard.model.NfcTag
import com.osahum.nestguard.model.UserSchedule
import com.osahum.nestguard.service.GuardMonitorService
import com.osahum.nestguard.ui.alarm.AlarmAlertActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.sse.EventSource

data class GuardUiState(
    val config: ServerConfig = ServerConfig(),
    val status: GuardStatus = GuardStatus(),
    val pendingArmMode: ArmMode? = null,
    val history: List<GuardEvent> = emptyList(),
    val historyLookbackDays: Int = 10,
    val historyLoading: Boolean = false,
    val historyError: String? = null,
    val users: List<GuardUser> = emptyList(),
    val nfcTags: List<NfcTag> = emptyList(),
    val sseConnected: Boolean = false,
    val commandBusy: Boolean = false,
    val usersBusy: Boolean = false,
    val tagsBusy: Boolean = false,
    val pinSheetMode: ArmMode? = null,
    val pinSheetEndPanic: Boolean = false,
    val pinSheetError: String? = null,
    val usersError: String? = null,
    val tagsError: String? = null,
    val homeBannerMessage: String? = null,
    val connectionTestResult: String? = null,
    val diagnostics: List<DiagnosticCheck> = emptyList(),
    val diagnosticsRunning: Boolean = false,
    val optionsSaving: Boolean = false,
    val motionTestActive: Boolean = false,
    val motionTestBusy: Boolean = false,
    val detectSaving: Boolean = false,
    val detectPairing: Boolean = false,
    val detectPairError: String? = null,
    val detectPairResult: DetectSensor? = null,
    val detectTestModeBusy: Boolean = false,
    val detectCalibration: DetectCalibrationState = DetectCalibrationState(),
    val tagScanBusy: Boolean = false,
    val tagScanError: String? = null,
    val scannedTag: NestTagScanResult? = null,
    val tagSaving: Boolean = false,
    val savedTag: NfcTag? = null,
    val nowMs: Long = System.currentTimeMillis(),
)

class GuardViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = SettingsPrefs(application)
    private val api = GuardApiClient()

    private val _uiState = MutableStateFlow(GuardUiState(config = prefs.load()))
    val uiState: StateFlow<GuardUiState> = _uiState.asStateFlow()

    private val calibrationController = DetectCalibrationController(
        scope = viewModelScope,
        gateway = object : DetectCalibrationGateway {
            override suspend fun setTestMode(nodeId: String, mode: String): CommandResult {
                val cfg = _uiState.value.config
                if (!cfg.isConfigured) {
                    return CommandResult(ok = false, error = "Home Hub is not configured")
                }
                return api.setDetectTestMode(cfg, nodeId, mode)
            }

            override suspend fun fetchDetects(): List<DetectSensor> {
                val cfg = _uiState.value.config
                if (!cfg.isConfigured) return emptyList()
                return api.fetchDetects(cfg)
            }

            override fun onDetectsPolled(detects: List<DetectSensor>) {
                if (detects.isEmpty()) return
                _uiState.update { cur ->
                    cur.copy(status = cur.status.copy(detects = detects))
                }
            }

            override fun onCalibrationEnded() {
                refreshAll()
            }
        },
    )

    private var eventSource: EventSource? = null
    private var sseReconnectJob: Job? = null
    private var clockJob: Job? = null
    private var safetyNetJob: Job? = null
    private var isForeground: Boolean = true
    private var sseBackoffMs = 2000L
    private var lastStateSignature: String? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    init {
        viewModelScope.launch {
            calibrationController.state.collect { cal ->
                _uiState.update { it.copy(detectCalibration = cal) }
            }
        }
        val cfg = _uiState.value.config
        if (cfg.isConfigured) {
            refreshAll()
            reconnectSse()
            GuardMonitorService.syncServiceState(getApplication())
        }
        startSafetyNetSync()
        registerNetworkCallback()
    }

    /** Called when the app returns to the foreground: reality first, no waiting. */
    fun onAppForegrounded() {
        isForeground = true
        syncClockTicker(_uiState.value.status)
        if (!_uiState.value.config.isConfigured) return
        sseBackoffMs = 2000L
        startSafetyNetSync()
        if (!_uiState.value.sseConnected) reconnectSse()
        refreshAll()
    }

    /**
     * Called when the app leaves the foreground (ON_STOP): close the duplicate UI SSE stream,
     * pause the fallback poller and countdown clock so standby battery drain stays minimal.
     * GuardMonitorService remains the single lean background listener for alerts.
     */
    fun onAppBackgrounded() {
        isForeground = false
        clockJob?.cancel()
        clockJob = null
        safetyNetJob?.cancel()
        safetyNetJob = null
        sseReconnectJob?.cancel()
        sseReconnectJob = null
        eventSource?.cancel()
        eventSource = null
        _uiState.update { it.copy(sseConnected = false) }
    }

    /** Opening a tab quietly makes sure its data is fresh; cached content stays on screen. */
    fun onTabSelected(tab: String) {
        if (!_uiState.value.config.isConfigured) return
        when (tab) {
            "Activity" -> refreshHistoryOnly()
            "People" -> viewModelScope.launch {
                val cfg = _uiState.value.config
                try {
                    val usr = api.fetchUsers(cfg)
                    val tags = runCatching { api.fetchNfcTags(cfg) }.getOrElse { _uiState.value.nfcTags }
                    _uiState.update { it.copy(users = usr, nfcTags = tags) }
                } catch (_: Exception) {
                }
            }
        }
    }

    /** Fallback only: while foregrounded and the live stream is down, poll quietly until it is back. */
    private fun startSafetyNetSync() {
        if (!isForeground) return
        if (safetyNetJob?.isActive == true) return
        safetyNetJob = viewModelScope.launch {
            while (isForeground) {
                delay(20_000L)
                val cur = _uiState.value
                if (isForeground && cur.config.isConfigured && !cur.sseConnected) refreshAll()
            }
        }
    }

    private fun registerNetworkCallback() {
        val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!isForeground || !_uiState.value.config.isConfigured) return
                // Wi-Fi <-> mobile handoff while foregrounded: reconnect the UI stream right away.
                viewModelScope.launch {
                    sseBackoffMs = 2000L
                    reconnectSse()
                    refreshAll()
                }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun scheduleSseReconnect() {
        if (!isForeground || !_uiState.value.config.isConfigured) return
        sseReconnectJob?.cancel()
        val wait = sseBackoffMs
        sseBackoffMs = (sseBackoffMs * 2).coerceAtMost(30_000L)
        sseReconnectJob = viewModelScope.launch {
            delay(wait)
            if (isForeground) {
                reconnectSse()
                refreshAll()
            }
        }
    }

    private fun stateSignature(st: GuardStatus): String = buildString {
        append(st.armModeRaw).append('|').append(st.armStateRaw).append('|').append(st.effectiveAlarmState.name)
        append('|').append(st.tamperState).append('|').append(st.power.acPresent).append('|').append(st.online)
        append('|').append(st.ambientMotionDetected).append('|').append(st.healthAlerts.size)
        st.detects.forEach {
            append('|').append(it.nodeId).append(':').append(it.openCloseState).append(':').append(it.motionDetected)
                .append(':').append(it.online).append(':').append(it.effectiveBatteryHealth)
                .append(':').append(it.batteryVoltageV)
        }
    }

    /** Run the 1 Hz UI clock ONLY while foregrounded and an exit/entry countdown is active. */
    private fun syncClockTicker(status: GuardStatus) {
        val needsTick = isForeground && (
            status.armState == ArmState.ARMING ||
                status.effectiveAlarmState == AlarmState.PREALARMING
            )
        if (!needsTick) {
            clockJob?.cancel()
            clockJob = null
            return
        }
        if (clockJob?.isActive == true) return
        clockJob = viewModelScope.launch {
            while (isForeground) {
                _uiState.update { it.copy(nowMs = System.currentTimeMillis()) }
                delay(1000L)
            }
        }
    }

    fun saveConfig(newConfig: ServerConfig, reconnect: Boolean = false) {
        val normalized = newConfig.copy(baseUrl = SettingsPrefs.normalizeUrl(newConfig.baseUrl))
        prefs.save(normalized)
        _uiState.update {
            it.copy(
                config = normalized,
                connectionTestResult = if (reconnect) {
                    if (normalized.isConfigured) "Saved. Connecting..." else "Saved."
                } else {
                    it.connectionTestResult
                },
                homeBannerMessage = if (reconnect) null else it.homeBannerMessage,
            )
        }
        GuardMonitorService.syncServiceState(getApplication())
        if (reconnect) {
            if (normalized.isConfigured) {
                refreshAll()
                reconnectSse()
            } else {
                eventSource?.cancel()
                _uiState.update { it.copy(sseConnected = false) }
            }
        }
    }

    fun saveConnection(newConfig: ServerConfig) {
        saveConfig(newConfig, reconnect = true)
    }

    fun resetAlarmOptions() {
        val updated = _uiState.value.config.resetAlarmOptionsToDefaults().copy(passcodeToArm = false)
        saveConfig(updated, reconnect = false)
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) {
            _uiState.update { it.copy(homeBannerMessage = "Alarm options restored to defaults") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(optionsSaving = true) }
            try {
                val opts = api.resetGuardOptions(cfg)
                _uiState.update { cur ->
                    cur.copy(
                        optionsSaving = false,
                        status = cur.status.copy(guardOptions = opts),
                        homeBannerMessage = "Alarm options restored to defaults",
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        optionsSaving = false,
                        homeBannerMessage = e.message ?: "Failed to reset Guard options",
                    )
                }
            }
        }
    }

    fun updateGuardOptions(
        transform: (GuardHardwareOptions) -> GuardHardwareOptions,
        syncPasscodeToArm: Boolean? = null,
    ) {
        val cur = _uiState.value
        val nextOpts = transform(cur.status.guardOptions)
        if (syncPasscodeToArm != null) {
            val nextCfg = cur.config.copy(passcodeToArm = syncPasscodeToArm)
            saveConfig(nextCfg, reconnect = false)
        }
        _uiState.update { it.copy(status = it.status.copy(guardOptions = nextOpts)) }
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(optionsSaving = true) }
            try {
                val saved = api.updateGuardOptions(cfg, nextOpts)
                _uiState.update { state ->
                    state.copy(
                        optionsSaving = false,
                        status = state.status.copy(guardOptions = saved),
                        connectionTestResult = "Guard options synced",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        optionsSaving = false,
                        homeBannerMessage = e.message ?: "Failed to update Guard options",
                    )
                }
            }
        }
    }

    fun triggerPanicAlarm() {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(commandBusy = true, homeBannerMessage = null) }
            try {
                val res = api.sendPanicCommand(cfg, trigger = true)
                _uiState.update {
                    it.copy(
                        homeBannerMessage = if (res.ok) "Panic alarm triggered on Nest Guard" else (res.error ?: "Panic command rejected"),
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _uiState.update { it.copy(homeBannerMessage = e.message ?: "Failed to trigger panic alarm") }
            } finally {
                _uiState.update { it.copy(commandBusy = false) }
            }
        }
    }

    fun requestEndPanicAlarm() {
        _uiState.update { it.copy(pinSheetEndPanic = true, pinSheetMode = null, pinSheetError = null) }
    }

    fun endPanicAlarm(pin: String? = null) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(commandBusy = true, homeBannerMessage = null, pinSheetError = null) }
            try {
                val res = api.sendPanicCommand(cfg, trigger = false, pin = pin)
                _uiState.update {
                    it.copy(
                        pinSheetEndPanic = !res.ok,
                        pinSheetError = if (res.ok) null else (res.error ?: "Unable to end panic alarm"),
                        homeBannerMessage = if (res.ok) "Panic alarm ended" else null,
                    )
                }
                if (res.ok) refreshAll()
            } catch (e: Exception) {
                val msg = e.message ?: "Failed to end panic alarm"
                _uiState.update {
                    it.copy(
                        pinSheetError = if (it.pinSheetEndPanic) msg else null,
                        homeBannerMessage = if (it.pinSheetEndPanic) null else msg,
                    )
                }
            } finally {
                _uiState.update { it.copy(commandBusy = false) }
            }
        }
    }

    fun setMotionWalkTest(enabled: Boolean) {
        val cfg = _uiState.value.config
        _uiState.update { it.copy(motionTestActive = enabled) }
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(motionTestBusy = true) }
            try {
                val res = api.setMotionTestMode(cfg, enabled)
                _uiState.update {
                    it.copy(
                        motionTestBusy = false,
                        motionTestActive = if (res.ok) enabled else (it.status.installationMode == "PIR_TEST"),
                        homeBannerMessage = if (res.ok) null else (res.error ?: "Motion test mode command rejected"),
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        motionTestBusy = false,
                        homeBannerMessage = e.message ?: "Failed to toggle Motion Walk Test",
                    )
                }
            }
        }
    }

    fun updateDetectSettings(nodeId: String, update: DetectSettingsUpdate) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(detectSaving = true, homeBannerMessage = null) }
            try {
                val updated = api.updateDetectSettings(cfg, nodeId, update)
                _uiState.update { cur ->
                    val nextList = cur.status.detects.map { if (it.nodeId == nodeId) updated else it }
                        .let { list -> if (list.any { it.nodeId == nodeId }) list else list + updated }
                    cur.copy(
                        detectSaving = false,
                        status = cur.status.copy(detects = nextList),
                        detectPairResult = if (cur.detectPairResult?.nodeId == nodeId) updated else cur.detectPairResult,
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        detectSaving = false,
                        homeBannerMessage = e.message ?: "Failed to update Detect settings",
                    )
                }
            }
        }
    }

    fun setDetectTestMode(nodeId: String, mode: String) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(detectTestModeBusy = true, homeBannerMessage = null) }
            try {
                val res = api.setDetectTestMode(cfg, nodeId, mode)
                _uiState.update {
                    it.copy(
                        detectTestModeBusy = false,
                        homeBannerMessage = if (res.ok) null else (res.error ?: "Detect test mode command rejected"),
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        detectTestModeBusy = false,
                        homeBannerMessage = e.message ?: "Failed to switch Detect test mode",
                    )
                }
            }
        }
    }

    fun pairDetect(
        setupCode: String,
        placement: String = "DOOR",
        whereId: Int = 0,
        whereLabel: String = "Entryway",
        fixtureLabel: String = "Front Door",
    ) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(detectPairing = true, detectPairError = null, detectPairResult = null)
            }
            try {
                val res = api.pairDetect(cfg, setupCode, placement, whereId, whereLabel, fixtureLabel)
                if (res.paired && res.detect != null) {
                    _uiState.update {
                        it.copy(detectPairing = false, detectPairError = null, detectPairResult = res.detect)
                    }
                    refreshAll()
                } else {
                    _uiState.update {
                        it.copy(detectPairing = false, detectPairError = res.error ?: "Pairing did not complete")
                    }
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(detectPairing = false, detectPairError = e.message ?: "Detect pairing failed")
                }
            }
        }
    }

    fun deleteDetect(nodeId: String, onDeleted: () -> Unit) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(detectSaving = true, homeBannerMessage = null) }
            try {
                api.deleteDetect(cfg, nodeId)
                _uiState.update { cur ->
                    cur.copy(
                        detectSaving = false,
                        status = cur.status.copy(detects = cur.status.detects.filterNot { it.nodeId == nodeId }),
                        homeBannerMessage = "Nest Detect removed",
                    )
                }
                refreshAll()
                onDeleted()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        detectSaving = false,
                        homeBannerMessage = e.message ?: "Unable to remove Nest Detect",
                    )
                }
            }
        }
    }

    fun onNestTagTapped(tag: android.nfc.Tag) {
        if (_uiState.value.tagScanBusy || _uiState.value.tagSaving) return
        viewModelScope.launch {
            _uiState.update { it.copy(tagScanBusy = true, tagScanError = null) }
            val result = withContext(Dispatchers.IO) { NestTagReader.read(tag) }
            if (result.ready) {
                _uiState.update {
                    it.copy(
                        tagScanBusy = false,
                        tagScanError = null,
                        scannedTag = result,
                        savedTag = null,
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        tagScanBusy = false,
                        tagScanError = result.error
                            ?: "Couldn't read the tag. Hold it flat against the back of your phone and try again.",
                    )
                }
            }
        }
    }

    fun saveScannedTag(label: String, userId: String) {
        val cfg = _uiState.value.config
        val scan = _uiState.value.scannedTag ?: return
        if (!cfg.isConfigured || !scan.ready) return
        viewModelScope.launch {
            _uiState.update { it.copy(tagSaving = true, tagScanError = null) }
            try {
                val (tag, allTags) = api.registerNfcTag(
                    cfg = cfg,
                    tokenId = scan.deviceId!!,
                    publicKeyHex = scan.publicKeyHex!!,
                    serial = scan.serial.orEmpty(),
                    label = label.trim().ifEmpty { "Nest Tag" },
                    userId = userId,
                    challengeHex = scan.challengeHex!!,
                    signatureHex = scan.signatureHex!!,
                )
                _uiState.update {
                    it.copy(
                        tagSaving = false,
                        tagScanError = null,
                        nfcTags = allTags,
                        savedTag = tag ?: allTags.firstOrNull { t -> t.tokenId == scan.deviceId },
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        tagSaving = false,
                        tagScanError = e.message ?: "Couldn't save your Nest Tag right now.",
                    )
                }
            }
        }
    }

    fun updateNfcTag(tokenId: String, label: String?, userId: String?, enabled: Boolean?) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(tagsBusy = true, tagsError = null) }
            try {
                val updated = api.updateNfcTag(cfg, tokenId, label = label, userId = userId, enabled = enabled)
                _uiState.update { it.copy(nfcTags = updated) }
            } catch (e: Exception) {
                _uiState.update { it.copy(tagsError = e.message ?: "Couldn't update Nest Tag") }
            } finally {
                _uiState.update { it.copy(tagsBusy = false) }
            }
        }
    }

    fun deleteNfcTag(tokenId: String) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(tagsBusy = true, tagsError = null) }
            try {
                val updated = api.deleteNfcTag(cfg, tokenId)
                _uiState.update { it.copy(nfcTags = updated) }
            } catch (e: Exception) {
                _uiState.update { it.copy(tagsError = e.message ?: "Couldn't remove Nest Tag") }
            } finally {
                _uiState.update { it.copy(tagsBusy = false) }
            }
        }
    }

    fun clearTagScan() {
        _uiState.update {
            it.copy(
                tagScanBusy = false,
                tagScanError = null,
                scannedTag = null,
                tagSaving = false,
                savedTag = null,
            )
        }
    }

    fun clearDetectPairState() {
        calibrationController.cancel()
        _uiState.update { it.copy(detectPairing = false, detectPairError = null, detectPairResult = null) }
    }

    fun startDetectCalibration(
        nodeId: String,
        placement: DetectPlacement,
        fixtureLabel: String,
        initialOpenCloseState: String = "UNKNOWN",
        fromPairing: Boolean = false,
    ): Boolean = calibrationController.start(
        nodeId = nodeId,
        placement = placement,
        fixtureLabel = fixtureLabel,
        initialOpenCloseState = initialOpenCloseState,
        fromPairing = fromPairing,
    )

    fun beginDetectPlacementGuidance() {
        calibrationController.beginPlacementGuidance()
    }

    fun proceedDetectOpenCloseTest() {
        calibrationController.proceedToOpenCloseTest()
    }

    fun retryDetectCalibrationStep() {
        calibrationController.retryCurrentStep()
    }

    fun continueDetectCalibrationAfterTimeout() {
        calibrationController.continueAfterOpenCloseTimeout()
    }

    fun finishDetectCalibration() {
        calibrationController.finishAndVerify()
    }

    fun restartDetectCalibration() {
        calibrationController.restart()
    }

    fun cancelDetectCalibration() {
        calibrationController.cancel()
    }

    fun saveEmergencyContacts(contacts: List<EmergencyContact>) {
        val updated = _uiState.value.config.copy(emergencyContacts = contacts)
        saveConfig(updated, reconnect = false)
    }

    fun testConnection(candidate: ServerConfig) {
        viewModelScope.launch {
            val t0 = SystemClock.elapsedRealtime()
            try {
                val health = api.fetchHealth(candidate.baseUrl)
                val status = if (candidate.apiToken.isNotBlank()) api.fetchStatus(candidate) else null
                val elapsed = SystemClock.elapsedRealtime() - t0
                val guardLabel = when {
                    status?.online == true -> "Guard online (${elapsed} ms)"
                    health.guardConnected -> "Home Hub and Nest Guard connected (${elapsed} ms)"
                    health.ok -> "Home Hub reachable, Nest Guard offline (${elapsed} ms)"
                    else -> "Home Hub reported a problem"
                }
                _uiState.update { it.copy(connectionTestResult = "Connected • $guardLabel") }
            } catch (e: Exception) {
                _uiState.update { it.copy(connectionTestResult = "Failed: ${e.message ?: "unreachable"}") }
            }
        }
    }

    fun refreshAll() {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        val days = _uiState.value.historyLookbackDays
        viewModelScope.launch {
            _uiState.update { it.copy(historyLoading = it.history.isEmpty(), historyError = null) }
            try {
                val st = api.fetchStatus(cfg)
                val hist = api.fetchHistory(cfg, limit = 300, days = days)
                val usr = api.fetchUsers(cfg)
                val tags = runCatching { api.fetchNfcTags(cfg) }.getOrElse { _uiState.value.nfcTags }
                _uiState.update { cur ->
                    val resolvedPending = reconcilePending(cur.pendingArmMode, st)
                    val connResult = if (cur.connectionTestResult?.startsWith("Saved") == true) {
                        if (st.online) "Connected to your Nest Guard" else "Connected • Nest Guard is offline"
                    } else {
                        cur.connectionTestResult
                    }
                    cur.copy(
                        status = st,
                        pendingArmMode = resolvedPending,
                        motionTestActive = if (!cur.motionTestBusy) st.installationMode == "PIR_TEST" else cur.motionTestActive,
                        history = hist,
                        historyLoading = false,
                        historyError = null,
                        users = usr,
                        nfcTags = tags,
                        homeBannerMessage = null,
                        connectionTestResult = connResult,
                    )
                }
            } catch (e: Exception) {
                val errMsg = "Can't reach your Home Hub right now"
                _uiState.update { cur ->
                    val connResult = if (cur.connectionTestResult?.startsWith("Saved") == true) {
                        "Failed: $errMsg"
                    } else {
                        cur.connectionTestResult
                    }
                    cur.copy(
                        historyLoading = false,
                        historyError = e.message ?: "Failed to load history",
                        homeBannerMessage = if (cur.sseConnected) cur.homeBannerMessage else errMsg,
                        connectionTestResult = connResult,
                    )
                }
            }
        }
    }

    fun setHistoryLookbackDays(days: Int) {
        _uiState.update { it.copy(historyLookbackDays = days) }
        refreshHistoryOnly()
    }

    private fun refreshHistoryOnly() {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        val days = _uiState.value.historyLookbackDays
        viewModelScope.launch {
            _uiState.update { it.copy(historyLoading = it.history.isEmpty(), historyError = null) }
            try {
                val hist = api.fetchHistory(cfg, limit = 300, days = days)
                _uiState.update { it.copy(history = hist, historyLoading = false, historyError = null) }
            } catch (e: Exception) {
                _uiState.update { it.copy(historyLoading = false, historyError = e.message ?: "Unable to load history") }
            }
        }
    }

    private fun reconcilePending(pending: ArmMode?, status: GuardStatus): ArmMode? {
        if (pending == null) return null
        return if (status.armMode == pending && (pending != ArmMode.DISARMED || status.armState == ArmState.DISARMED)) {
            null
        } else {
            pending
        }
    }

    private fun reconnectSse() {
        val cfg = _uiState.value.config
        sseReconnectJob?.cancel()
        eventSource?.cancel()
        if (!isForeground || !cfg.isConfigured) return

        eventSource = api.openEventStream(
            cfg = cfg,
            onState = { st ->
                sseBackoffMs = 2000L
                sseReconnectJob?.cancel()
                val sig = stateSignature(st)
                val changed = lastStateSignature != null && lastStateSignature != sig
                lastStateSignature = sig
                if (changed) refreshHistoryOnly()
                syncClockTicker(st)
                val activeCalNode = _uiState.value.detectCalibration.nodeId
                if (activeCalNode.isNotBlank()) {
                    st.detects.firstOrNull { it.nodeId.equals(activeCalNode, ignoreCase = true) }?.let { det ->
                        calibrationController.syncExternalSensorState(det.nodeId, det.openCloseState)
                    }
                }
                _uiState.update { cur ->
                    val connResult = if (cur.connectionTestResult?.startsWith("Saved") == true) {
                        if (st.online) "Connected to your Nest Guard" else "Connected • Nest Guard is offline"
                    } else {
                        cur.connectionTestResult
                    }
                    cur.copy(
                        status = st,
                        pendingArmMode = reconcilePending(cur.pendingArmMode, st),
                        motionTestActive = if (!cur.motionTestBusy) st.installationMode == "PIR_TEST" else cur.motionTestActive,
                        sseConnected = true,
                        homeBannerMessage = null,
                        connectionTestResult = connResult,
                    )
                }
            },
            onAlarm = { alarm ->
                if (alarm.test) {
                    launchTestAlarmUi(alarm)
                }
                refreshHistoryOnly()
            },
            onArmChange = { st ->
                _uiState.update { cur ->
                    cur.copy(
                        status = st,
                        pendingArmMode = reconcilePending(cur.pendingArmMode, st),
                    )
                }
                refreshHistoryOnly()
            },
            onConnectionChanged = { connected, _ ->
                _uiState.update { it.copy(sseConnected = connected) }
                if (!connected) scheduleSseReconnect() else sseReconnectJob?.cancel()
            },
        )
    }

    fun selectMode(mode: ArmMode) {
        val curState = _uiState.value
        val passcodeToArm = curState.config.passcodeToArm || curState.status.guardOptions.armingRequiresAuth
        val needPin = mode == ArmMode.DISARMED ||
            (passcodeToArm && curState.status.armMode != mode)
        if (needPin) {
            _uiState.update { it.copy(pinSheetMode = mode, pinSheetError = null) }
            return
        }
        sendArmRequest(mode, pin = null)
    }

    fun dismissPinSheet() {
        _uiState.update { it.copy(pinSheetMode = null, pinSheetEndPanic = false, pinSheetError = null) }
    }

    fun submitPinForMode(pin: String) {
        val mode = _uiState.value.pinSheetMode ?: ArmMode.DISARMED
        if (mode == ArmMode.DISARMED) {
            sendDisarmRequest(pin)
        } else {
            sendArmRequest(mode, pin)
        }
    }

    private fun sendArmRequest(mode: ArmMode, pin: String?) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    commandBusy = true,
                    pendingArmMode = mode,
                    homeBannerMessage = null,
                    pinSheetError = null,
                )
            }
            try {
                val res = api.armGuard(cfg, mode, pin)
                if (res.ok) {
                    val outcomeMsg = when (res.outcome) {
                        "ALREADY_APPLIED" -> res.detail.ifBlank { "Already set to ${mode.label}" }
                        else -> null
                    }
                    _uiState.update {
                        it.copy(
                            pinSheetMode = null,
                            pinSheetError = null,
                            homeBannerMessage = outcomeMsg,
                        )
                    }
                    refreshAll()
                } else {
                    val msg = res.error ?: res.detail.ifBlank { "Arm command rejected" }
                    _uiState.update {
                        it.copy(
                            pendingArmMode = null,
                            pinSheetError = if (pin != null) msg else null,
                            homeBannerMessage = if (pin == null) msg else null,
                        )
                    }
                }
            } catch (e: Exception) {
                val msg = e.message ?: "Failed to arm Nest Guard"
                _uiState.update {
                    it.copy(
                        pendingArmMode = null,
                        pinSheetError = if (pin != null) msg else null,
                        homeBannerMessage = if (pin == null) msg else null,
                    )
                }
            } finally {
                _uiState.update { it.copy(commandBusy = false) }
            }
        }
    }

    private fun sendDisarmRequest(pin: String) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(commandBusy = true, pendingArmMode = ArmMode.DISARMED, pinSheetError = null) }
            try {
                val res = api.disarmGuard(cfg, pin)
                if (res.ok) {
                    _uiState.update {
                        it.copy(
                            pinSheetMode = null,
                            pinSheetError = null,
                            homeBannerMessage = if (res.outcome == "ALREADY_APPLIED") "Security is already Off" else null,
                        )
                    }
                    refreshAll()
                } else {
                    _uiState.update {
                        it.copy(
                            pendingArmMode = null,
                            pinSheetError = res.error ?: res.detail.ifBlank { "Disarm failed" },
                        )
                    }
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        pendingArmMode = null,
                        pinSheetError = e.message ?: "Incorrect passcode",
                    )
                }
            } finally {
                _uiState.update { it.copy(commandBusy = false) }
            }
        }
    }

    fun createUser(name: String, role: String, pin: String, schedule: UserSchedule, authPin: String? = null) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(usersBusy = true, usersError = null) }
            try {
                api.createUser(cfg, name, role, pin, schedule, authPin = authPin)
                val updated = api.fetchUsers(cfg)
                _uiState.update { it.copy(users = updated) }
            } catch (e: Exception) {
                _uiState.update { it.copy(usersError = e.message ?: "Failed to create user") }
            } finally {
                _uiState.update { it.copy(usersBusy = false) }
            }
        }
    }

    fun updateUser(
        id: String,
        name: String,
        role: String,
        pin: String?,
        enabled: Boolean,
        schedule: UserSchedule?,
        authPin: String? = null,
    ) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(usersBusy = true, usersError = null) }
            try {
                api.updateUser(cfg, id, name = name, role = role, pin = pin, enabled = enabled, schedule = schedule, authPin = authPin)
                val updated = api.fetchUsers(cfg)
                val tags = runCatching { api.fetchNfcTags(cfg) }.getOrElse { _uiState.value.nfcTags }
                _uiState.update { it.copy(users = updated, nfcTags = tags) }
            } catch (e: Exception) {
                _uiState.update { it.copy(usersError = e.message ?: "Failed to update user") }
            } finally {
                _uiState.update { it.copy(usersBusy = false) }
            }
        }
    }

    fun deleteUser(id: String, authPin: String? = null) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(usersBusy = true, usersError = null) }
            try {
                api.deleteUser(cfg, id, authPin = authPin)
                val updated = api.fetchUsers(cfg)
                val tags = runCatching { api.fetchNfcTags(cfg) }.getOrElse { _uiState.value.nfcTags }
                _uiState.update { it.copy(users = updated, nfcTags = tags) }
            } catch (e: Exception) {
                _uiState.update { it.copy(usersError = e.message ?: "Failed to delete user") }
            } finally {
                _uiState.update { it.copy(usersBusy = false) }
            }
        }
    }

    fun updateTimezone(timezoneName: String, offsetMinutes: Int) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            try {
                api.updateSettings(cfg, timezoneName = timezoneName, utcOffsetMinutes = offsetMinutes)
                refreshAll()
            } catch (e: Exception) {
                _uiState.update { it.copy(connectionTestResult = "Timezone error: ${e.message}") }
            }
        }
    }

    fun updateGuardPlacement(room: String, label: String) {
        val cfg = _uiState.value.config
        if (!cfg.isConfigured) return
        viewModelScope.launch {
            try {
                api.updateSettings(cfg, guardRoom = room.trim(), guardLabel = label.trim().ifEmpty { "Nest Guard" })
                refreshAll()
                _uiState.update { it.copy(connectionTestResult = "Connected • Guard placement saved") }
            } catch (e: Exception) {
                _uiState.update { it.copy(connectionTestResult = "Save failed: ${e.message}") }
            }
        }
    }

    fun runDiagnostics() {
        val ctx = getApplication<Application>()
        val state = _uiState.value
        val cfg = state.config
        viewModelScope.launch {
            _uiState.update { it.copy(diagnosticsRunning = true) }
            val results = mutableListOf<DiagnosticCheck>()

            if (!cfg.isConfigured) {
                results.add(DiagnosticCheck("Home Hub Connection", "Add your Home Hub address and access key in Settings", DiagnosticStatus.FAIL))
            } else {
                val t0 = SystemClock.elapsedRealtime()
                try {
                    val health = api.fetchHealth(cfg.baseUrl)
                    val st = api.fetchStatus(cfg)
                    val ms = SystemClock.elapsedRealtime() - t0
                    results.add(DiagnosticCheck("Home Hub Connection", "Reachable in ${ms} ms", DiagnosticStatus.PASS))
                    results.add(
                        DiagnosticCheck(
                            "Nest Guard Link",
                            if (st.online && health.guardConnected) "Connected and responding" else "Not responding right now",
                            if (st.online && health.guardConnected) DiagnosticStatus.PASS else DiagnosticStatus.FAIL,
                        ),
                    )
                    results.add(
                        DiagnosticCheck(
                            "Power & Battery",
                            "AC ${if (st.power.acPresent) "connected" else "disconnected"} • ${st.power.batteryPct ?: 0}% (${st.power.batteryHealth})",
                            if (st.power.acPresent && st.power.batteryHealth == "OK") DiagnosticStatus.PASS else DiagnosticStatus.WARN,
                        ),
                    )
                } catch (e: Exception) {
                    results.add(DiagnosticCheck("Home Hub Connection", e.message ?: "Unreachable", DiagnosticStatus.FAIL))
                }
            }

            results.add(
                DiagnosticCheck(
                    "Real-Time Updates",
                    if (state.sseConnected) "Live and up to date" else "Reconnecting…",
                    if (state.sseConnected) DiagnosticStatus.PASS else DiagnosticStatus.WARN,
                ),
            )

            val notifPerm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            } else {
                true
            }
            results.add(
                DiagnosticCheck(
                    "Notifications",
                    if (notifPerm) "Notification permission granted" else "Grant notification permission in Android Settings",
                    if (notifPerm) DiagnosticStatus.PASS else DiagnosticStatus.FAIL,
                ),
            )

            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            val fullScreenOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                nm?.canUseFullScreenIntent() ?: true
            } else {
                true
            }
            results.add(
                DiagnosticCheck(
                    "Lock-screen alerts",
                    if (fullScreenOk) "Full-screen alarm popup allowed" else "Allow full-screen alarms in Settings",
                    if (fullScreenOk) DiagnosticStatus.PASS else DiagnosticStatus.WARN,
                ),
            )

            _uiState.update { it.copy(diagnostics = results, diagnosticsRunning = false) }
        }
    }

    fun triggerLocalAlarmPreview() {
        val cfg = _uiState.value.config
        if (cfg.isConfigured) {
            viewModelScope.launch {
                try {
                    api.triggerTestAlarm(cfg, "ALARMING")
                    return@launch
                } catch (_: Exception) {
                }
                launchTestAlarmUi(
                    AlarmPayload(
                        level = "ALARMING",
                        source = "Test Intrusion Alert — Nest Guard",
                        prealarmDurationSec = 30,
                        test = true,
                    ),
                )
            }
        } else {
            launchTestAlarmUi(
                AlarmPayload(
                    level = "ALARMING",
                    source = "Test Intrusion Alert — Nest Guard",
                    prealarmDurationSec = 30,
                    test = true,
                ),
            )
        }
    }

    fun launchTestAlarmUi(alarm: AlarmPayload) {
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, AlarmAlertActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(AlarmAlertActivity.EXTRA_LEVEL, alarm.level)
            putExtra(AlarmAlertActivity.EXTRA_SOURCE, alarm.source)
            putExtra(AlarmAlertActivity.EXTRA_PREALARM_SEC, alarm.prealarmDurationSec)
            putExtra(AlarmAlertActivity.EXTRA_ARM_MODE, alarm.armMode)
            putExtra(AlarmAlertActivity.EXTRA_IS_TEST, alarm.test)
        }
        ctx.startActivity(intent)
    }

    override fun onCleared() {
        calibrationController.cancel()
        eventSource?.cancel()
        sseReconnectJob?.cancel()
        networkCallback?.let {
            try {
                (getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager)
                    ?.unregisterNetworkCallback(it)
            } catch (_: Exception) {
            }
        }
        super.onCleared()
    }
}
