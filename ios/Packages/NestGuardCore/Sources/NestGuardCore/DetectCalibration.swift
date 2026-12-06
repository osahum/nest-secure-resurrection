import Foundation

public enum DetectTestMode: String, Codable, Equatable, Sendable {
    case idle = "IDLE"
    case placementGuidance = "PLACEMENT_GUIDANCE"
    case openCloseTest = "OPEN_CLOSE_TEST"
    case pirTest = "PIR_TEST"
}

public enum DetectOpenCloseTarget: String, Equatable, Sendable {
    case open = "OPEN"
    case closed = "CLOSED"

    public var displayLabel: String {
        switch self {
        case .open: return "Open"
        case .closed: return "Closed"
        }
    }
}

public enum DetectCalibrationRetryAction: Equatable, Sendable {
    case startPlacementGuidance
    case startOpenCloseTest
    case sendIdle
}

public enum DetectCalibrationOutcome: Equatable, Sendable {
    case passed(passedChecks: Int, totalChecks: Int)
    case passedWithWarning(passedChecks: Int, totalChecks: Int)
    case needsRecalibration(reportedState: String, passedChecks: Int, totalChecks: Int)

    public var isSuccess: Bool {
        switch self {
        case .passed, .passedWithWarning:
            return true
        case .needsRecalibration:
            return false
        }
    }
}

public enum DetectCalibrationStage: Equatable, Sendable {
    case intro
    case sendingPlacementGuidance(attempt: Int, maxAttempts: Int)
    case placementSettling(remainingSeconds: Int, totalSeconds: Int)
    case sendingOpenCloseTest(attempt: Int, maxAttempts: Int)
    case openCloseConfirmAction(round: Int, totalRounds: Int, expected: DetectOpenCloseTarget)
    case openCloseWaiting(round: Int, totalRounds: Int, expected: DetectOpenCloseTarget, elapsedSeconds: Int, timeoutSeconds: Int)
    case openCloseStepTimedOut(round: Int, totalRounds: Int, expected: DetectOpenCloseTarget, reportedState: String)
    case confirmClosedBeforeIdle
    case sendingIdle(attempt: Int, maxAttempts: Int)
    case verifyingFinalState(remainingSeconds: Int)
    case finished(DetectCalibrationOutcome)
    case failed(stageTitle: String, message: String, retryAction: DetectCalibrationRetryAction)
}

public enum DetectCalibrationHelper {
    public static let maxCommandAttempts = 5
    public static let commandRetryDelaySeconds = 3
    public static let placementSettleSeconds = 25
    public static let openClosePreSettleSeconds = 3
    public static let openCloseRounds = 2
    public static let openClosePollIntervalSeconds = 2
    public static let openClosePollTimeoutSeconds = 30
    public static let finalVerifySeconds = 10

    /// Door and Window Detects need magnetic open/close calibration; Wall Detects are motion-only.
    public static func requiresCalibration(placement: DetectPlacement) -> Bool {
        placement != .wall
    }

    public static func requiresCalibration(detect: DetectSensor) -> Bool {
        requiresCalibration(placement: detect.placementEnum)
    }

    /// Lowercase fixture noun ("door" or "window") for user-facing calibration instructions.
    public static func fixtureNoun(for placement: DetectPlacement) -> String {
        switch placement {
        case .window: return "window"
        case .door, .wall: return "door"
        }
    }

    /// Normalize a raw `open_close_state` wire string (`OPEN`, `CLOSED`, or `UNKNOWN`).
    public static func normalizedOpenCloseState(_ raw: String?) -> String {
        let trimmed = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return trimmed.isEmpty ? "UNKNOWN" : trimmed
    }

    public static func matchesTarget(_ rawState: String?, target: DetectOpenCloseTarget) -> Bool {
        normalizedOpenCloseState(rawState) == target.rawValue
    }

    /// Returns `true` when the Detect already reports the target state before the user moves
    /// the door/window (e.g. a freshly factory-reset Detect stuck at `OPEN` at the start of Round 1).
    /// Requiring explicit user confirmation prevents the step from auto-advancing before the user acts.
    public static func needsManualConfirmationBeforePolling(
        currentRawState: String?,
        target: DetectOpenCloseTarget
    ) -> Bool {
        matchesTarget(currentRawState, target: target)
    }

    /// Evaluate the final calibration outcome after returning the Detect to `IDLE`.
    public static func evaluateOutcome(
        finalRawState: String?,
        passedChecks: Int,
        totalChecks: Int = openCloseRounds * 2
    ) -> DetectCalibrationOutcome {
        let normalized = normalizedOpenCloseState(finalRawState)
        if normalized == DetectOpenCloseTarget.closed.rawValue {
            if passedChecks >= max(1, totalChecks - 1) {
                return .passed(passedChecks: passedChecks, totalChecks: totalChecks)
            }
            return .passedWithWarning(passedChecks: passedChecks, totalChecks: totalChecks)
        }
        return .needsRecalibration(
            reportedState: normalized,
            passedChecks: passedChecks,
            totalChecks: totalChecks
        )
    }

    /// 1-based stage number (1...3) for progress display.
    public static func stepNumber(for stage: DetectCalibrationStage) -> Int {
        switch stage {
        case .intro, .sendingPlacementGuidance, .placementSettling:
            return 1
        case .sendingOpenCloseTest, .openCloseConfirmAction, .openCloseWaiting, .openCloseStepTimedOut:
            return 2
        case .confirmClosedBeforeIdle, .sendingIdle, .verifyingFinalState, .finished:
            return 3
        case .failed(_, _, let retry):
            switch retry {
            case .startPlacementGuidance: return 1
            case .startOpenCloseTest: return 2
            case .sendIdle: return 3
            }
        }
    }
}
