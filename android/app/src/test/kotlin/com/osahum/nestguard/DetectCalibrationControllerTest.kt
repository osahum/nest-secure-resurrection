package com.osahum.nestguard

import com.osahum.nestguard.model.CommandResult
import com.osahum.nestguard.model.DetectPlacement
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.ui.DetectCalibrationConfig
import com.osahum.nestguard.ui.DetectCalibrationController
import com.osahum.nestguard.ui.DetectCalibrationGateway
import com.osahum.nestguard.ui.DetectCalibrationPhase
import com.osahum.nestguard.ui.DetectCalibrationPolicy
import com.osahum.nestguard.ui.DetectCalibrationStage
import com.osahum.nestguard.ui.DetectTestMode
import java.io.IOException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DetectCalibrationControllerTest {
    private val nodeId = "18b4300000000002"

    private class FakeGateway(
        var setModeHandler: (String, String, Int) -> CommandResult = { _, _, _ -> CommandResult(ok = true) },
        var fetchDetectsHandler: (Int) -> List<DetectSensor> = { emptyList() },
    ) : DetectCalibrationGateway {
        val sentModes = mutableListOf<Pair<String, String>>()
        var setModeCalls = 0
        var fetchCalls = 0
        var endedCalls = 0

        override suspend fun setTestMode(nodeId: String, mode: String): CommandResult {
            setModeCalls += 1
            sentModes.add(nodeId to mode)
            return setModeHandler(nodeId, mode, setModeCalls)
        }

        override suspend fun fetchDetects(): List<DetectSensor> {
            fetchCalls += 1
            return fetchDetectsHandler(fetchCalls)
        }

        override fun onCalibrationEnded() {
            endedCalls += 1
        }
    }

    private fun sensor(state: String, placement: String = "DOOR") = DetectSensor(
        nodeId = nodeId,
        placement = placement,
        fixtureLabel = "Front Door",
        online = true,
        openCloseState = state,
    )

    @Test
    fun `wall placement skips calibration and policy flags open or unknown door and window sensors`() = runTest {
        assertTrue(DetectCalibrationPolicy.requiresCalibration(DetectPlacement.DOOR))
        assertTrue(DetectCalibrationPolicy.requiresCalibration(DetectPlacement.WINDOW))
        assertFalse(DetectCalibrationPolicy.requiresCalibration(DetectPlacement.WALL))

        assertTrue(DetectCalibrationPolicy.needsAttention(sensor("OPEN", "DOOR")))
        assertTrue(DetectCalibrationPolicy.needsAttention(sensor("UNKNOWN", "WINDOW")))
        assertFalse(DetectCalibrationPolicy.needsAttention(sensor("CLOSED", "DOOR")))
        assertFalse(DetectCalibrationPolicy.needsAttention(sensor("OPEN", "WALL")))

        val gateway = FakeGateway()
        val controller = DetectCalibrationController(this, gateway)
        val started = controller.start(
            nodeId = nodeId,
            placement = DetectPlacement.WALL,
            fixtureLabel = "Hallway Wall",
            fromPairing = true,
        )
        assertFalse(started)
        assertFalse(controller.state.value.active)
        assertEquals(DetectCalibrationPhase.Inactive, controller.state.value.phase)
        assertTrue(gateway.sentModes.isEmpty())
    }

    @Test
    fun `completes full 3-stage calibration sequence cleanly`() = runTest {
        val states = ArrayDeque(listOf("CLOSED", "OPEN", "CLOSED", "OPEN", "CLOSED", "CLOSED"))
        val gateway = FakeGateway(
            fetchDetectsHandler = {
                val next = if (states.isNotEmpty()) states.removeFirst() else "CLOSED"
                listOf(sensor(next))
            },
        )
        val config = DetectCalibrationConfig(
            placementSettleSeconds = 25,
            openCloseRounds = 2,
            pollIntervalMs = 2_000L,
            openClosePollTimeoutSec = 30,
            stepConfirmDelayMs = 1_200L,
            idleVerifyTimeoutSec = 10,
        )
        val controller = DetectCalibrationController(this, gateway, config)

        assertTrue(controller.start(nodeId, DetectPlacement.DOOR, "Front Door", "OPEN", fromPairing = true))
        assertEquals(DetectCalibrationPhase.ReadyForPlacement, controller.state.value.phase)

        // Stage 1: Magnet placement + 25s settle countdown
        controller.beginPlacementGuidance()
        runCurrent()
        assertEquals(listOf(nodeId to "PLACEMENT_GUIDANCE"), gateway.sentModes)
        assertTrue(controller.state.value.phase is DetectCalibrationPhase.PlacementSettling)
        assertEquals(25, (controller.state.value.phase as DetectCalibrationPhase.PlacementSettling).secondsRemaining)

        advanceTimeBy(25_000L)
        runCurrent()
        assertEquals(DetectCalibrationPhase.PlacementSettled, controller.state.value.phase)
        assertEquals(DetectTestMode.PLACEMENT_GUIDANCE, controller.state.value.activeTestMode)

        // Stage 2: Open & close test (2 rounds)
        controller.proceedToOpenCloseTest()
        advanceUntilIdle()
        assertEquals(
            listOf(nodeId to "PLACEMENT_GUIDANCE", nodeId to "OPEN_CLOSE_TEST"),
            gateway.sentModes,
        )
        assertEquals(DetectCalibrationPhase.ReadyForIdle(confirmedChecks = 4), controller.state.value.phase)
        assertEquals(DetectTestMode.OPEN_CLOSE_TEST, controller.state.value.activeTestMode)

        // Stage 3: Return to IDLE & verify CLOSED
        controller.finishAndVerify()
        advanceUntilIdle()
        assertEquals(
            listOf(
                nodeId to "PLACEMENT_GUIDANCE",
                nodeId to "OPEN_CLOSE_TEST",
                nodeId to "IDLE",
            ),
            gateway.sentModes,
        )
        val finalPhase = controller.state.value.phase
        assertTrue(finalPhase is DetectCalibrationPhase.Completed)
        finalPhase as DetectCalibrationPhase.Completed
        assertEquals("CLOSED", finalPhase.finalState)
        assertEquals(4, finalPhase.confirmedChecks)
        assertTrue(finalPhase.allChecksSmooth)
        assertNull(controller.state.value.activeTestMode)
        assertEquals(1, gateway.endedCalls)
    }

    @Test
    fun `retries sleeping detect up to 5 times with 3s delay and recovers on retry`() = runTest {
        var attempts = 0
        val gateway = FakeGateway(
            setModeHandler = { _, _, _ ->
                attempts += 1
                when {
                    attempts == 1 -> throw IOException("timeout")
                    attempts <= 3 -> CommandResult(ok = false, error = "Detect asleep")
                    else -> CommandResult(ok = true)
                }
            },
        )
        val config = DetectCalibrationConfig(
            maxModeRetries = 5,
            retryDelayMs = 3_000L,
            placementSettleSeconds = 2,
        )
        val controller = DetectCalibrationController(this, gateway, config)
        controller.start(nodeId, DetectPlacement.WINDOW, "Kitchen Window")
        controller.beginPlacementGuidance()

        runCurrent()
        assertEquals(1, attempts)
        assertEquals(
            DetectCalibrationPhase.SendingPlacementGuidance(attempt = 1, maxAttempts = 5),
            controller.state.value.phase,
        )

        advanceTimeBy(3_000L)
        runCurrent()
        assertEquals(2, attempts)

        advanceTimeBy(6_000L)
        runCurrent()
        assertEquals(4, attempts)
        assertTrue(controller.state.value.phase is DetectCalibrationPhase.PlacementSettling)

        advanceUntilIdle()
        assertEquals(DetectCalibrationPhase.PlacementSettled, controller.state.value.phase)
    }

    @Test
    fun `exhausting 5 retries transitions to error and allows manual retry`() = runTest {
        var shouldFail = true
        val gateway = FakeGateway(
            setModeHandler = { _, _, _ ->
                if (shouldFail) CommandResult(ok = false, error = "Sleeping") else CommandResult(ok = true)
            },
        )
        val config = DetectCalibrationConfig(
            maxModeRetries = 5,
            retryDelayMs = 3_000L,
            placementSettleSeconds = 1,
        )
        val controller = DetectCalibrationController(this, gateway, config)
        controller.start(nodeId, DetectPlacement.DOOR, "Back Door")
        controller.beginPlacementGuidance()

        advanceUntilIdle()
        assertEquals(5, gateway.setModeCalls)
        val err = controller.state.value.phase
        assertTrue(err is DetectCalibrationPhase.Error)
        assertEquals(DetectCalibrationStage.MAGNET_PLACEMENT, (err as DetectCalibrationPhase.Error).stage)

        shouldFail = false
        controller.retryCurrentStep()
        advanceUntilIdle()
        assertEquals(6, gateway.setModeCalls)
        assertEquals(DetectCalibrationPhase.PlacementSettled, controller.state.value.phase)
    }

    @Test
    fun `open close poll times out gracefully and supports retry or continue`() = runTest {
        var currentState = "CLOSED"
        val gateway = FakeGateway(
            fetchDetectsHandler = { listOf(sensor(currentState)) },
        )
        val config = DetectCalibrationConfig(
            openCloseRounds = 1,
            pollIntervalMs = 2_000L,
            openClosePollTimeoutSec = 6,
            stepConfirmDelayMs = 500L,
        )
        val controller = DetectCalibrationController(this, gateway, config)
        controller.start(nodeId, DetectPlacement.DOOR, "Side Door", initialOpenCloseState = "CLOSED")
        controller.proceedToOpenCloseTest()

        // Never opens -> times out cleanly at 6s instead of hanging forever.
        advanceUntilIdle()
        val timedOut = controller.state.value.phase as DetectCalibrationPhase.OpenClosePrompt
        assertTrue(timedOut.expectingOpen)
        assertTrue(timedOut.timedOut)
        assertEquals(0, timedOut.confirmedChecks)

        // Retry after user actually opens the door -> detects OPEN, then detects CLOSED after closing.
        currentState = "OPEN"
        controller.retryCurrentStep()
        advanceTimeBy(1_000L)
        runCurrent()
        // Now transitions to expecting CLOSED; flip to CLOSED.
        currentState = "CLOSED"
        advanceUntilIdle()
        assertEquals(DetectCalibrationPhase.ReadyForIdle(confirmedChecks = 2), controller.state.value.phase)
    }

    @Test
    fun `continueAfterOpenCloseTimeout advances without trapping user`() = runTest {
        val gateway = FakeGateway(
            fetchDetectsHandler = { listOf(sensor("OPEN")) },
        )
        val config = DetectCalibrationConfig(
            openCloseRounds = 1,
            pollIntervalMs = 2_000L,
            openClosePollTimeoutSec = 4,
            stepConfirmDelayMs = 200L,
        )
        val controller = DetectCalibrationController(this, gateway, config)
        controller.start(nodeId, DetectPlacement.DOOR, "Garage Door", initialOpenCloseState = "OPEN")
        controller.proceedToOpenCloseTest()
        advanceUntilIdle()

        // Round 1 Open matched immediately, Round 1 Close timed out while stuck on OPEN.
        val phase = controller.state.value.phase as DetectCalibrationPhase.OpenClosePrompt
        assertFalse(phase.expectingOpen)
        assertTrue(phase.timedOut)
        assertEquals(1, phase.confirmedChecks)

        controller.continueAfterOpenCloseTimeout()
        assertEquals(DetectCalibrationPhase.ReadyForIdle(confirmedChecks = 1), controller.state.value.phase)

        // Final verification fails cleanly if still OPEN after IDLE.
        controller.finishAndVerify()
        advanceUntilIdle()
        val failed = controller.state.value.phase as DetectCalibrationPhase.VerificationFailed
        assertEquals("OPEN", failed.finalState)

        controller.restart()
        assertEquals(DetectCalibrationPhase.ReadyForPlacement, controller.state.value.phase)
    }

    @Test
    fun `cancelling in active test mode sends best-effort IDLE but skips IDLE before start or after completion`() = runTest {
        val gateway = FakeGateway(
            fetchDetectsHandler = { listOf(sensor("CLOSED")) },
        )
        val config = DetectCalibrationConfig(
            placementSettleSeconds = 25,
            openCloseRounds = 1,
            pollIntervalMs = 2_000L,
            openClosePollTimeoutSec = 6,
            stepConfirmDelayMs = 200L,
            idleVerifyTimeoutSec = 4,
        )
        val controller = DetectCalibrationController(this, gateway, config)

        // 1. Cancel before sending any mode -> no IDLE sent.
        controller.start(nodeId, DetectPlacement.DOOR, "Front Door")
        controller.cancel()
        advanceUntilIdle()
        assertTrue(gateway.sentModes.isEmpty())
        assertFalse(controller.state.value.active)

        // 2. Cancel during PLACEMENT_GUIDANCE -> sends IDLE.
        controller.start(nodeId, DetectPlacement.DOOR, "Front Door")
        controller.beginPlacementGuidance()
        runCurrent()
        assertEquals(DetectTestMode.PLACEMENT_GUIDANCE, controller.state.value.activeTestMode)
        controller.cancel()
        advanceUntilIdle()
        assertEquals(
            listOf(nodeId to "PLACEMENT_GUIDANCE", nodeId to "IDLE"),
            gateway.sentModes,
        )
        assertFalse(controller.state.value.active)

        // 3. Cancel during OPEN_CLOSE_TEST -> sends IDLE.
        gateway.sentModes.clear()
        controller.start(nodeId, DetectPlacement.WINDOW, "Living Room Window")
        controller.proceedToOpenCloseTest()
        runCurrent()
        assertEquals(DetectTestMode.OPEN_CLOSE_TEST, controller.state.value.activeTestMode)
        controller.cancel()
        advanceUntilIdle()
        assertEquals(
            listOf(nodeId to "OPEN_CLOSE_TEST", nodeId to "IDLE"),
            gateway.sentModes,
        )

        // 4. Close after IDLE already succeeded -> does NOT send duplicate IDLE.
        gateway.sentModes.clear()
        controller.start(nodeId, DetectPlacement.DOOR, "Front Door")
        controller.finishAndVerify()
        advanceUntilIdle()
        assertTrue(controller.state.value.phase is DetectCalibrationPhase.Completed)
        assertEquals(listOf(nodeId to "IDLE"), gateway.sentModes)
        controller.cancel()
        advanceUntilIdle()
        assertEquals(listOf(nodeId to "IDLE"), gateway.sentModes)
    }
}
