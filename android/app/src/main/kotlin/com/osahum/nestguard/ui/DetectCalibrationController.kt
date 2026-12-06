package com.osahum.nestguard.ui

import com.osahum.nestguard.model.CommandResult
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DetectSensor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class DetectCalibrationStage(val stepNumber: Int, val label: String) {
    MAGNET_PLACEMENT(1, "Magnet"),
    OPEN_CLOSE_TEST(2, "Open & close"),
    FINALIZE(3, "Verify"),
}

enum class DetectTestMode(val wireName: String) {
    PLACEMENT_GUIDANCE("PLACEMENT_GUIDANCE"),
    OPEN_CLOSE_TEST("OPEN_CLOSE_TEST"),
    IDLE("IDLE"),
}

object DetectCalibrationPolicy {
    fun requiresCalibration(placement: DetectPlacement): Boolean =
        placement == DetectPlacement.DOOR || placement == DetectPlacement.WINDOW

    fun requiresCalibration(placementWire: String?): Boolean =
        requiresCalibration(DetectPlacement.fromWire(placementWire))

    fun needsAttention(detect: DetectSensor): Boolean =
        requiresCalibration(detect.placementEnum) &&
            (
                detect.openCloseState.equals("OPEN", ignoreCase = true) ||
                    detect.openCloseState.equals("UNKNOWN", ignoreCase = true) ||
                    detect.openCloseState.isBlank()
                )
}

data class DetectCalibrationConfig(
    val maxModeRetries: Int = 5,
    val retryDelayMs: Long = 3_000L,
    val placementSettleSeconds: Int = 25,
    val tickIntervalMs: Long = 1_000L,
    val openCloseRounds: Int = 2,
    val pollIntervalMs: Long = 2_000L,
    val openClosePollTimeoutSec: Int = 30,
    val stepConfirmDelayMs: Long = 1_200L,
    val idleVerifyTimeoutSec: Int = 10,
)

sealed interface DetectCalibrationPhase {
    val stage: DetectCalibrationStage

    data object Inactive : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.MAGNET_PLACEMENT
    }

    data object ReadyForPlacement : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.MAGNET_PLACEMENT
    }

    data class SendingPlacementGuidance(
        val attempt: Int,
        val maxAttempts: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.MAGNET_PLACEMENT
    }

    data class PlacementSettling(
        val secondsRemaining: Int,
        val totalSeconds: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.MAGNET_PLACEMENT
    }

    data object PlacementSettled : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.MAGNET_PLACEMENT
    }

    data class SendingOpenCloseTest(
        val attempt: Int,
        val maxAttempts: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.OPEN_CLOSE_TEST
    }

    data class OpenClosePrompt(
        val round: Int,
        val totalRounds: Int,
        val expectingOpen: Boolean,
        val detected: Boolean = false,
        val timedOut: Boolean = false,
        val elapsedSec: Int = 0,
        val timeoutSec: Int = 30,
        val confirmedChecks: Int = 0,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.OPEN_CLOSE_TEST
    }

    data class ReadyForIdle(
        val confirmedChecks: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.FINALIZE
    }

    data class SendingIdle(
        val attempt: Int,
        val maxAttempts: Int,
        val confirmedChecks: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.FINALIZE
    }

    data class VerifyingClosed(
        val elapsedSec: Int,
        val timeoutSec: Int,
        val confirmedChecks: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.FINALIZE
    }

    data class Completed(
        val finalState: String,
        val confirmedChecks: Int,
        val totalChecks: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.FINALIZE
        val allChecksSmooth: Boolean get() = confirmedChecks >= (totalChecks - 1).coerceAtLeast(1)
    }

    data class VerificationFailed(
        val finalState: String,
        val confirmedChecks: Int,
    ) : DetectCalibrationPhase {
        override val stage: DetectCalibrationStage = DetectCalibrationStage.FINALIZE
    }

    data class Error(
        override val stage: DetectCalibrationStage,
        val message: String,
        val confirmedChecks: Int = 0,
    ) : DetectCalibrationPhase
}

data class DetectCalibrationState(
    val nodeId: String = "",
    val placement: DetectPlacement = DetectPlacement.DOOR,
    val fixtureLabel: String = "Nest Detect",
    val fromPairing: Boolean = false,
    val liveOpenCloseState: String = "UNKNOWN",
    val activeTestMode: DetectTestMode? = null,
    val phase: DetectCalibrationPhase = DetectCalibrationPhase.Inactive,
) {
    val active: Boolean get() = phase !is DetectCalibrationPhase.Inactive
    val stage: DetectCalibrationStage get() = phase.stage
    val needsIdleCleanup: Boolean
        get() = activeTestMode == DetectTestMode.PLACEMENT_GUIDANCE ||
            activeTestMode == DetectTestMode.OPEN_CLOSE_TEST
    val fixtureWord: String
        get() = if (placement == DetectPlacement.WINDOW) "window" else "door"
}

interface DetectCalibrationGateway {
    suspend fun setTestMode(nodeId: String, mode: String): CommandResult
    suspend fun fetchDetects(): List<DetectSensor>
    fun onDetectsPolled(detects: List<DetectSensor>) {}
    fun onCalibrationEnded() {}
}

class DetectCalibrationController(
    private val scope: CoroutineScope,
    private val gateway: DetectCalibrationGateway,
    private val config: DetectCalibrationConfig = DetectCalibrationConfig(),
) {
    private val _state = MutableStateFlow(DetectCalibrationState())
    val state: StateFlow<DetectCalibrationState> = _state.asStateFlow()

    private var activeJob: Job? = null

    /**
     * Begins the guided calibration flow for a DOOR or WINDOW Detect.
     * Returns false and stays inactive for WALL placement (motion-only sensors skip calibration).
     */
    fun start(
        nodeId: String,
        placement: DetectPlacement,
        fixtureLabel: String,
        initialOpenCloseState: String = "UNKNOWN",
        fromPairing: Boolean = false,
    ): Boolean {
        if (!DetectCalibrationPolicy.requiresCalibration(placement) || nodeId.isBlank()) {
            return false
        }
        cancelInternal(sendIdleIfNeeded = true)
        _state.value = DetectCalibrationState(
            nodeId = nodeId,
            placement = placement,
            fixtureLabel = fixtureLabel.ifBlank { "Nest Detect" },
            fromPairing = fromPairing,
            liveOpenCloseState = initialOpenCloseState.ifBlank { "UNKNOWN" },
            activeTestMode = null,
            phase = DetectCalibrationPhase.ReadyForPlacement,
        )
        return true
    }

    fun syncExternalSensorState(nodeId: String, openCloseState: String) {
        val cur = _state.value
        if (cur.active && cur.nodeId.equals(nodeId, ignoreCase = true) && openCloseState.isNotBlank()) {
            _state.update { it.copy(liveOpenCloseState = openCloseState) }
        }
    }

    fun beginPlacementGuidance() {
        val cur = _state.value
        if (!cur.active) return
        activeJob?.cancel()
        activeJob = scope.launch {
            _state.update {
                it.copy(
                    activeTestMode = DetectTestMode.PLACEMENT_GUIDANCE,
                    phase = DetectCalibrationPhase.SendingPlacementGuidance(1, config.maxModeRetries),
                )
            }
            val result = sendModeWithRetry(cur.nodeId, DetectTestMode.PLACEMENT_GUIDANCE) { attempt ->
                _state.update {
                    it.copy(phase = DetectCalibrationPhase.SendingPlacementGuidance(attempt, config.maxModeRetries))
                }
            }
            if (result.isFailure) {
                _state.update {
                    it.copy(
                        phase = DetectCalibrationPhase.Error(
                            stage = DetectCalibrationStage.MAGNET_PLACEMENT,
                            message = result.exceptionOrNull()?.message
                                ?: "Detect didn't respond to placement mode.",
                        ),
                    )
                }
                return@launch
            }

            val total = config.placementSettleSeconds.coerceAtLeast(0)
            for (remaining in total downTo 1) {
                _state.update {
                    it.copy(phase = DetectCalibrationPhase.PlacementSettling(remaining, total))
                }
                delay(config.tickIntervalMs)
            }
            _state.update { it.copy(phase = DetectCalibrationPhase.PlacementSettled) }
        }
    }

    fun proceedToOpenCloseTest() {
        val cur = _state.value
        if (!cur.active) return
        activeJob?.cancel()
        activeJob = scope.launch {
            _state.update {
                it.copy(
                    activeTestMode = DetectTestMode.OPEN_CLOSE_TEST,
                    phase = DetectCalibrationPhase.SendingOpenCloseTest(1, config.maxModeRetries),
                )
            }
            val result = sendModeWithRetry(cur.nodeId, DetectTestMode.OPEN_CLOSE_TEST) { attempt ->
                _state.update {
                    it.copy(phase = DetectCalibrationPhase.SendingOpenCloseTest(attempt, config.maxModeRetries))
                }
            }
            if (result.isFailure) {
                _state.update {
                    it.copy(
                        phase = DetectCalibrationPhase.Error(
                            stage = DetectCalibrationStage.OPEN_CLOSE_TEST,
                            message = result.exceptionOrNull()?.message
                                ?: "Detect didn't enter open & close test mode.",
                        ),
                    )
                }
                return@launch
            }

            runOpenCloseSteps(
                nodeId = cur.nodeId,
                startRound = 1,
                startExpectingOpen = true,
                initialConfirmed = 0,
            )
        }
    }

    fun retryCurrentStep() {
        val cur = _state.value
        if (!cur.active) return
        when (val phase = cur.phase) {
            is DetectCalibrationPhase.Error -> when (phase.stage) {
                DetectCalibrationStage.MAGNET_PLACEMENT -> beginPlacementGuidance()
                DetectCalibrationStage.OPEN_CLOSE_TEST -> proceedToOpenCloseTest()
                DetectCalibrationStage.FINALIZE -> finishAndVerify()
            }

            is DetectCalibrationPhase.OpenClosePrompt -> {
                if (phase.timedOut) {
                    activeJob?.cancel()
                    activeJob = scope.launch {
                        runOpenCloseSteps(
                            nodeId = cur.nodeId,
                            startRound = phase.round,
                            startExpectingOpen = phase.expectingOpen,
                            initialConfirmed = phase.confirmedChecks,
                        )
                    }
                }
            }

            else -> Unit
        }
    }

    fun continueAfterOpenCloseTimeout() {
        val cur = _state.value
        val phase = cur.phase as? DetectCalibrationPhase.OpenClosePrompt ?: return
        if (!phase.timedOut) return
        activeJob?.cancel()
        val nextRound: Int
        val nextExpectingOpen: Boolean
        if (phase.expectingOpen) {
            nextRound = phase.round
            nextExpectingOpen = false
        } else {
            nextRound = phase.round + 1
            nextExpectingOpen = true
        }
        if (nextRound > config.openCloseRounds) {
            _state.update { it.copy(phase = DetectCalibrationPhase.ReadyForIdle(phase.confirmedChecks)) }
        } else {
            activeJob = scope.launch {
                runOpenCloseSteps(
                    nodeId = cur.nodeId,
                    startRound = nextRound,
                    startExpectingOpen = nextExpectingOpen,
                    initialConfirmed = phase.confirmedChecks,
                )
            }
        }
    }

    fun finishAndVerify() {
        val cur = _state.value
        if (!cur.active) return
        val confirmed = when (val p = cur.phase) {
            is DetectCalibrationPhase.ReadyForIdle -> p.confirmedChecks
            is DetectCalibrationPhase.Error -> p.confirmedChecks
            else -> 0
        }
        activeJob?.cancel()
        activeJob = scope.launch {
            _state.update {
                it.copy(
                    phase = DetectCalibrationPhase.SendingIdle(
                        attempt = 1,
                        maxAttempts = config.maxModeRetries,
                        confirmedChecks = confirmed,
                    ),
                )
            }
            val result = sendModeWithRetry(cur.nodeId, DetectTestMode.IDLE) { attempt ->
                _state.update {
                    it.copy(
                        phase = DetectCalibrationPhase.SendingIdle(
                            attempt = attempt,
                            maxAttempts = config.maxModeRetries,
                            confirmedChecks = confirmed,
                        ),
                    )
                }
            }
            if (result.isFailure) {
                _state.update {
                    it.copy(
                        phase = DetectCalibrationPhase.Error(
                            stage = DetectCalibrationStage.FINALIZE,
                            message = result.exceptionOrNull()?.message
                                ?: "Couldn't confirm normal mode yet.",
                            confirmedChecks = confirmed,
                        ),
                    )
                }
                return@launch
            }

            // Detect is now back in IDLE mode — cleanup is no longer needed on cancel.
            _state.update {
                it.copy(
                    activeTestMode = null,
                    phase = DetectCalibrationPhase.VerifyingClosed(
                        elapsedSec = 0,
                        timeoutSec = config.idleVerifyTimeoutSec,
                        confirmedChecks = confirmed,
                    ),
                )
            }

            val finalState = pollUntilState(
                nodeId = cur.nodeId,
                expectedState = "CLOSED",
                timeoutSec = config.idleVerifyTimeoutSec,
            ) { elapsedSec ->
                _state.update {
                    it.copy(
                        phase = DetectCalibrationPhase.VerifyingClosed(
                            elapsedSec = elapsedSec,
                            timeoutSec = config.idleVerifyTimeoutSec,
                            confirmedChecks = confirmed,
                        ),
                    )
                }
            }

            val totalChecks = config.openCloseRounds * 2
            if (finalState.equals("CLOSED", ignoreCase = true)) {
                _state.update {
                    it.copy(
                        liveOpenCloseState = "CLOSED",
                        phase = DetectCalibrationPhase.Completed(
                            finalState = "CLOSED",
                            confirmedChecks = confirmed,
                            totalChecks = totalChecks,
                        ),
                    )
                }
            } else {
                _state.update {
                    it.copy(
                        liveOpenCloseState = finalState,
                        phase = DetectCalibrationPhase.VerificationFailed(
                            finalState = finalState,
                            confirmedChecks = confirmed,
                        ),
                    )
                }
            }
            gateway.onCalibrationEnded()
        }
    }

    fun restart() {
        val cur = _state.value
        if (!cur.active) return
        val nodeId = cur.nodeId
        val placement = cur.placement
        val label = cur.fixtureLabel
        val liveState = cur.liveOpenCloseState
        val fromPairing = cur.fromPairing
        cancelInternal(sendIdleIfNeeded = true)
        _state.value = DetectCalibrationState(
            nodeId = nodeId,
            placement = placement,
            fixtureLabel = label,
            fromPairing = fromPairing,
            liveOpenCloseState = liveState,
            activeTestMode = null,
            phase = DetectCalibrationPhase.ReadyForPlacement,
        )
    }

    fun cancel() {
        cancelInternal(sendIdleIfNeeded = true)
    }

    private fun cancelInternal(sendIdleIfNeeded: Boolean) {
        val cur = _state.value
        activeJob?.cancel()
        activeJob = null
        val shouldSendIdle = sendIdleIfNeeded && cur.active && cur.needsIdleCleanup && cur.nodeId.isNotBlank()
        val nodeId = cur.nodeId
        _state.value = DetectCalibrationState()
        if (shouldSendIdle) {
            scope.launch {
                withContext(NonCancellable) {
                    runCatching { gateway.setTestMode(nodeId, DetectTestMode.IDLE.wireName) }
                    gateway.onCalibrationEnded()
                }
            }
        }
    }

    private suspend fun runOpenCloseSteps(
        nodeId: String,
        startRound: Int,
        startExpectingOpen: Boolean,
        initialConfirmed: Int,
    ) {
        var confirmed = initialConfirmed
        val totalRounds = config.openCloseRounds.coerceAtLeast(1)
        for (round in startRound..totalRounds) {
            val phasesForRound = if (round == startRound && !startExpectingOpen) {
                listOf(false)
            } else {
                listOf(true, false)
            }
            for (expectingOpen in phasesForRound) {
                val want = if (expectingOpen) "OPEN" else "CLOSED"
                _state.update {
                    it.copy(
                        phase = DetectCalibrationPhase.OpenClosePrompt(
                            round = round,
                            totalRounds = totalRounds,
                            expectingOpen = expectingOpen,
                            detected = false,
                            timedOut = false,
                            elapsedSec = 0,
                            timeoutSec = config.openClosePollTimeoutSec,
                            confirmedChecks = confirmed,
                        ),
                    )
                }

                val observed = pollUntilState(
                    nodeId = nodeId,
                    expectedState = want,
                    timeoutSec = config.openClosePollTimeoutSec,
                ) { elapsedSec ->
                    _state.update {
                        it.copy(
                            phase = DetectCalibrationPhase.OpenClosePrompt(
                                round = round,
                                totalRounds = totalRounds,
                                expectingOpen = expectingOpen,
                                detected = false,
                                timedOut = false,
                                elapsedSec = elapsedSec,
                                timeoutSec = config.openClosePollTimeoutSec,
                                confirmedChecks = confirmed,
                            ),
                        )
                    }
                }

                if (observed.equals(want, ignoreCase = true)) {
                    confirmed += 1
                    _state.update {
                        it.copy(
                            liveOpenCloseState = want,
                            phase = DetectCalibrationPhase.OpenClosePrompt(
                                round = round,
                                totalRounds = totalRounds,
                                expectingOpen = expectingOpen,
                                detected = true,
                                timedOut = false,
                                elapsedSec = 0,
                                timeoutSec = config.openClosePollTimeoutSec,
                                confirmedChecks = confirmed,
                            ),
                        )
                    }
                    delay(config.stepConfirmDelayMs)
                } else {
                    _state.update {
                        it.copy(
                            liveOpenCloseState = observed,
                            phase = DetectCalibrationPhase.OpenClosePrompt(
                                round = round,
                                totalRounds = totalRounds,
                                expectingOpen = expectingOpen,
                                detected = false,
                                timedOut = true,
                                elapsedSec = config.openClosePollTimeoutSec,
                                timeoutSec = config.openClosePollTimeoutSec,
                                confirmedChecks = confirmed,
                            ),
                        )
                    }
                    return
                }
            }
        }
        _state.update { it.copy(phase = DetectCalibrationPhase.ReadyForIdle(confirmedChecks = confirmed)) }
    }

    private suspend fun sendModeWithRetry(
        nodeId: String,
        mode: DetectTestMode,
        onAttempt: (Int) -> Unit,
    ): Result<Unit> {
        val maxAttempts = config.maxModeRetries.coerceAtLeast(1)
        var lastError = "Detect didn't respond"
        for (attempt in 1..maxAttempts) {
            onAttempt(attempt)
            try {
                val res = gateway.setTestMode(nodeId, mode.wireName)
                if (res.ok) return Result.success(Unit)
                lastError = res.error?.takeIf { it.isNotBlank() }
                    ?: res.detail.takeIf { it.isNotBlank() }
                    ?: "Command not acknowledged"
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                lastError = e.message?.takeIf { it.isNotBlank() } ?: "Connection error"
            }
            if (attempt < maxAttempts) {
                delay(config.retryDelayMs)
            }
        }
        return Result.failure(IllegalStateException(lastError))
    }

    private suspend fun pollUntilState(
        nodeId: String,
        expectedState: String,
        timeoutSec: Int,
        onTick: (Int) -> Unit,
    ): String {
        val timeoutMs = timeoutSec.coerceAtLeast(0) * 1_000L
        val pollMs = config.pollIntervalMs.coerceAtLeast(100L)
        var elapsedMs = 0L
        var latestState = _state.value.liveOpenCloseState

        while (true) {
            try {
                val detects = gateway.fetchDetects()
                gateway.onDetectsPolled(detects)
                val match = detects.firstOrNull { it.nodeId.equals(nodeId, ignoreCase = true) }
                if (match != null && match.openCloseState.isNotBlank()) {
                    latestState = match.openCloseState
                    _state.update { it.copy(liveOpenCloseState = latestState) }
                    if (latestState.equals(expectedState, ignoreCase = true)) {
                        return latestState
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep polling gracefully on transient errors until timeout.
            }

            if (elapsedMs >= timeoutMs) {
                return latestState
            }
            val sleepMs = minOf(pollMs, timeoutMs - elapsedMs)
            delay(sleepMs)
            elapsedMs += sleepMs
            onTick((elapsedMs / 1_000L).toInt().coerceAtMost(timeoutSec))
        }
    }
}
