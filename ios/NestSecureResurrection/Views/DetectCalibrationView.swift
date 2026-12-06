import NestGuardCore
import SwiftUI

struct DetectCalibrationView: View {
    @Bindable var store: GuardAppStore
    let nodeId: String
    let initialDetect: DetectSensor
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            DetectCalibrationFlowView(
                store: store,
                nodeId: nodeId,
                initialDetect: initialDetect,
                justPaired: false,
                onDismiss: { dismiss() }
            )
        }
    }
}

struct DetectCalibrationFlowView: View {
    @Bindable var store: GuardAppStore
    let nodeId: String
    let initialDetect: DetectSensor
    var justPaired: Bool = false
    let onDismiss: () -> Void

    @State private var stage: DetectCalibrationStage = .intro
    @State private var liveStateRaw: String
    @State private var inTestMode = false
    @State private var passedChecks = 0
    @State private var currentRound = 1
    @State private var currentTarget: DetectOpenCloseTarget = .open
    @State private var lastRoundClosedConfirmed = false
    @State private var activeTask: Task<Void, Never>?
    @State private var didCleanup = false

    init(
        store: GuardAppStore,
        nodeId: String,
        initialDetect: DetectSensor,
        justPaired: Bool = false,
        onDismiss: @escaping () -> Void
    ) {
        self.store = store
        self.nodeId = nodeId
        self.initialDetect = initialDetect
        self.justPaired = justPaired
        self.onDismiss = onDismiss
        _liveStateRaw = State(initialValue: DetectCalibrationHelper.normalizedOpenCloseState(initialDetect.openCloseState))
    }

    private var liveDetect: DetectSensor {
        store.status.detects.first(where: { $0.nodeId.caseInsensitiveCompare(nodeId) == .orderedSame }) ?? initialDetect
    }

    private var placement: DetectPlacement {
        liveDetect.placementEnum
    }

    private var noun: String {
        DetectCalibrationHelper.fixtureNoun(for: placement)
    }

    private var capitalizedNoun: String {
        noun.prefix(1).uppercased() + noun.dropFirst()
    }

    private var normalizedLiveState: String {
        DetectCalibrationHelper.normalizedOpenCloseState(liveStateRaw)
    }

    private var liveStateBadgeLabel: String {
        switch normalizedLiveState {
        case "OPEN": return "Open"
        case "CLOSED": return "Closed"
        default: return "Unknown"
        }
    }

    private var liveStateBadgeColor: Color {
        switch normalizedLiveState {
        case "OPEN": return .orange
        case "CLOSED": return .green
        default: return .secondary
        }
    }

    private var isFinishedStage: Bool {
        if case .finished = stage { return true }
        return false
    }

    var body: some View {
        List {
            if justPaired && stage == .intro {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.title2)
                            .foregroundStyle(.green)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(liveDetect.fixtureLabel) Paired!")
                                .font(.headline)
                            Text("Complete open & close sensing setup so it accurately reports Open and Closed.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }

            // Progress & Live Sensor Header
            Section {
                VStack(spacing: 12) {
                    CalibrationStepHeader(currentStep: DetectCalibrationHelper.stepNumber(for: stage), isComplete: isFinishedStage)

                    Divider()

                    HStack(spacing: 12) {
                        Image("prod_nest_detect_door")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 42, height: 42)
                            .clipShape(RoundedRectangle(cornerRadius: 8))

                        VStack(alignment: .leading, spacing: 2) {
                            Text(liveDetect.fixtureLabel)
                                .font(.subheadline.weight(.semibold))
                                .lineLimit(1)
                            HStack(spacing: 5) {
                                Circle()
                                    .fill(liveDetect.online ? Color.green : Color.gray)
                                    .frame(width: 6, height: 6)
                                Text("\(liveDetect.whereLabel) • \(liveDetect.online ? "Online" : "Offline")")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 6)

                        VStack(alignment: .trailing, spacing: 3) {
                            Text("Sensor Reports")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            StatusPill(text: liveStateBadgeLabel, color: liveStateBadgeColor)
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            // Active Stage Card
            stageSections
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Open & Close Setup")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                if !isFinishedStage {
                    Button(justPaired ? "Skip" : "Cancel") {
                        cleanupAndDismiss()
                    }
                }
            }
        }
        .onChange(of: liveDetect.openCloseState) { _, next in
            let normalized = DetectCalibrationHelper.normalizedOpenCloseState(next)
            if normalized != "UNKNOWN" {
                liveStateRaw = normalized
            }
        }
        .onDisappear {
            cleanupIfNeeded()
        }
    }

    @ViewBuilder
    private var stageSections: some View {
        switch stage {
        case .intro:
            introSection

        case .sendingPlacementGuidance(let attempt, let maxAttempts):
            sendingCommandSection(
                title: "Step 1: Magnet Placement",
                subtitle: "Starting placement guidance on \(liveDetect.fixtureLabel)…",
                attempt: attempt,
                maxAttempts: maxAttempts
            )

        case .placementSettling(let remaining, let total):
            placementSettlingSection(remaining: remaining, total: total)

        case .sendingOpenCloseTest(let attempt, let maxAttempts):
            sendingCommandSection(
                title: "Step 2: Open & Close Test",
                subtitle: "Switching \(liveDetect.fixtureLabel) to open/close test mode…",
                attempt: attempt,
                maxAttempts: maxAttempts
            )

        case .openCloseConfirmAction(let round, let totalRounds, let expected):
            openCloseConfirmActionSection(round: round, totalRounds: totalRounds, expected: expected)

        case .openCloseWaiting(let round, let totalRounds, let expected, let elapsed, let timeout):
            openCloseWaitingSection(round: round, totalRounds: totalRounds, expected: expected, elapsed: elapsed, timeout: timeout)

        case .openCloseStepTimedOut(let round, let totalRounds, let expected, let reportedState):
            openCloseTimedOutSection(round: round, totalRounds: totalRounds, expected: expected, reportedState: reportedState)

        case .confirmClosedBeforeIdle:
            confirmClosedBeforeIdleSection

        case .sendingIdle(let attempt, let maxAttempts):
            sendingCommandSection(
                title: "Step 3: Return to Normal Mode",
                subtitle: "Finishing calibration and returning \(liveDetect.fixtureLabel) to normal sensing…",
                attempt: attempt,
                maxAttempts: maxAttempts
            )

        case .verifyingFinalState(let remaining):
            verifyingFinalSection(remaining: remaining)

        case .finished(let outcome):
            finishedSection(outcome: outcome)

        case .failed(let stageTitle, let message, let retryAction):
            failedSection(stageTitle: stageTitle, message: message, retryAction: retryAction)
        }
    }

    // MARK: - Stage Views

    @ViewBuilder
    private var introSection: some View {
        Section("Step 1 of 3 — Magnet Placement") {
            VStack(alignment: .leading, spacing: 12) {
                Text("A newly paired or factory-reset Nest Detect needs a quick guided setup so it accurately detects when your \(noun) opens and closes.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                VStack(alignment: .leading, spacing: 8) {
                    Label("Stand near the \(noun) with your iPhone.", systemImage: "1.circle.fill")
                    Label("Close the \(noun) and align the magnet next to Nest Detect.", systemImage: "2.circle.fill")
                    Label("If Nest Detect is asleep, press its button once to wake it up.", systemImage: "3.circle.fill")
                }
                .font(.subheadline)
                .foregroundStyle(.primary)

                Button {
                    startPlacementGuidance()
                } label: {
                    Text("The \(capitalizedNoun) Is Closed — Start Setup")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .padding(.top, 4)

                Button(justPaired ? "Skip for Now" : "Not Now") {
                    cleanupAndDismiss()
                }
                .font(.subheadline.weight(.medium))
                .frame(maxWidth: .infinity)
            }
            .padding(.vertical, 6)
        }
    }

    @ViewBuilder
    private func sendingCommandSection(title: String, subtitle: String, attempt: Int, maxAttempts: Int) -> some View {
        Section(title) {
            VStack(spacing: 14) {
                ProgressView()
                    .controlSize(.large)
                    .padding(.top, 6)

                Text(subtitle)
                    .font(.headline)
                    .multilineTextAlignment(.center)

                if attempt > 1 {
                    Text("Attempt \(attempt) of \(maxAttempts) — Detect may be asleep, retrying…")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.orange)
                        .multilineTextAlignment(.center)

                    wakeTipBanner
                } else {
                    Text("Waiting for Nest Detect to acknowledge…")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
    }

    @ViewBuilder
    private func placementSettlingSection(remaining: Int, total: Int) -> some View {
        Section("Step 1 of 3 — Verify Magnet Alignment") {
            VStack(spacing: 14) {
                ZStack {
                    Circle()
                        .stroke(Color.green.opacity(0.25), lineWidth: 8)
                        .frame(width: 72, height: 72)
                    Circle()
                        .stroke(Color.green, lineWidth: 4)
                        .frame(width: 58, height: 58)
                    Text("\(remaining)s")
                        .font(.title3.bold().monospacedDigit())
                        .foregroundStyle(.green)
                }
                .padding(.top, 4)

                Text("Check for a Steady Green Ring")
                    .font(.headline)
                    .multilineTextAlignment(.center)

                Text("Keep the \(noun) closed while Nest Detect calibrates its magnet position. Its light ring should turn steady green.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                ProgressView(value: Double(max(0, total - remaining)), total: Double(max(1, total)))
                    .tint(.green)

                HStack(spacing: 12) {
                    Button("Restart Step 1") {
                        startPlacementGuidance()
                    }
                    .buttonStyle(.bordered)

                    if remaining <= 5 {
                        Button("Continue Now") {
                            startOpenCloseTest()
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                .padding(.top, 2)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder
    private func openCloseConfirmActionSection(round: Int, totalRounds: Int, expected: DetectOpenCloseTarget) -> some View {
        let isOpenAction = expected == .open
        Section("Step 2 of 3 — Open & Close Test (Round \(round) of \(totalRounds))") {
            VStack(spacing: 14) {
                Image(systemName: isOpenAction ? "door.left.hand.open" : "door.left.hand.closed")
                    .font(.system(size: 46))
                    .foregroundStyle(isOpenAction ? .orange : .green)
                    .padding(.top, 4)

                Text(isOpenAction ? "Open the \(capitalizedNoun)" : "Close the \(capitalizedNoun)")
                    .font(.title3.bold())
                    .multilineTextAlignment(.center)

                Text(
                    isOpenAction
                        ? "Open your \(noun) now, then tap the button below so we can confirm Nest Detect reads Open."
                        : "Close your \(noun) completely, then tap the button below so we can confirm Nest Detect reads Closed."
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

                Button {
                    pollForTarget(round: round, target: expected)
                } label: {
                    Text(isOpenAction ? "I Opened the \(capitalizedNoun)" : "I Closed the \(capitalizedNoun)")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder
    private func openCloseWaitingSection(
        round: Int,
        totalRounds: Int,
        expected: DetectOpenCloseTarget,
        elapsed: Int,
        timeout: Int
    ) -> some View {
        let isOpenAction = expected == .open
        Section("Step 2 of 3 — Open & Close Test (Round \(round) of \(totalRounds))") {
            VStack(spacing: 14) {
                Image(systemName: isOpenAction ? "door.left.hand.open" : "door.left.hand.closed")
                    .font(.system(size: 46))
                    .foregroundStyle(isOpenAction ? .orange : .green)
                    .padding(.top, 4)

                Text(isOpenAction ? "Open the \(capitalizedNoun) Now" : "Close the \(capitalizedNoun) Now")
                    .font(.title3.bold())
                    .multilineTextAlignment(.center)

                Text("Waiting for \(liveDetect.fixtureLabel) to report \(expected.displayLabel)…")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                HStack(spacing: 8) {
                    ProgressView()
                    Text("Checking every \(DetectCalibrationHelper.openClosePollIntervalSeconds)s (\(max(0, timeout - elapsed))s left)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                ProgressView(value: Double(min(elapsed, timeout)), total: Double(max(1, timeout)))
                    .tint(isOpenAction ? .orange : .green)

                Button("Skip This Check") {
                    activeTask?.cancel()
                    advanceAfterOpenCloseStep(round: round, target: expected)
                }
                .font(.footnote.weight(.medium))
                .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder
    private func openCloseTimedOutSection(
        round: Int,
        totalRounds: Int,
        expected: DetectOpenCloseTarget,
        reportedState: String
    ) -> some View {
        Section("Step 2 of 3 — Open & Close Test (Round \(round) of \(totalRounds))") {
            VStack(spacing: 14) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 42))
                    .foregroundStyle(.orange)
                    .padding(.top, 4)

                Text("Still Reporting \(reportedState.capitalized)")
                    .font(.headline)
                    .multilineTextAlignment(.center)

                Text("Expected \(expected.displayLabel). Make sure the \(noun) is \(expected == .open ? "fully open" : "fully closed"), press the Detect's button once if needed, and try again.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                wakeTipBanner

                Button {
                    pollForTarget(round: round, target: expected)
                } label: {
                    Text("Try Checking Again")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)

                Button("Continue Anyway") {
                    advanceAfterOpenCloseStep(round: round, target: expected)
                }
                .font(.subheadline.weight(.medium))
                .frame(maxWidth: .infinity)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder
    private var confirmClosedBeforeIdleSection: some View {
        Section("Step 3 of 3 — Finish Setup") {
            VStack(spacing: 14) {
                Image(systemName: "door.left.hand.closed")
                    .font(.system(size: 46))
                    .foregroundStyle(.green)
                    .padding(.top, 4)

                Text("Make Sure the \(capitalizedNoun) Is Closed")
                    .font(.title3.bold())
                    .multilineTextAlignment(.center)

                Text("Keep your \(noun) closed while we return Nest Detect to normal sensing mode and verify its final state.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                Button {
                    startIdleAndVerify()
                } label: {
                    Text("The \(capitalizedNoun) Is Closed — Finish Setup")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder
    private func verifyingFinalSection(remaining: Int) -> some View {
        Section("Step 3 of 3 — Verifying Normal Mode") {
            VStack(spacing: 14) {
                ProgressView()
                    .controlSize(.large)
                    .padding(.top, 6)

                Text("Confirming Closed State…")
                    .font(.headline)

                Text("Keep the \(noun) closed while we verify \(liveDetect.fixtureLabel) reports Closed in normal mode (\(remaining)s).")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .monospacedDigit()
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
    }

    @ViewBuilder
    private func finishedSection(outcome: DetectCalibrationOutcome) -> some View {
        Section("Calibration Result") {
            VStack(spacing: 14) {
                switch outcome {
                case .passed(let passed, let total):
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 54))
                        .foregroundStyle(.green)
                        .padding(.top, 4)
                    Text("Open & Close Sensing Ready!")
                        .font(.title3.bold())
                        .multilineTextAlignment(.center)
                    Text("\(liveDetect.fixtureLabel) reports Closed and passed \(passed) of \(total) open/close checks. Open the \(noun) once to confirm Nest Guard chimes.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)

                case .passedWithWarning(let passed, let total):
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 54))
                        .foregroundStyle(.green)
                        .padding(.top, 4)
                    Text("Detect Reports Closed")
                        .font(.title3.bold())
                        .multilineTextAlignment(.center)
                    Text("Some test steps were slow to report (\(passed) of \(total) confirmed), but \(liveDetect.fixtureLabel) now reports Closed. Open and close the \(noun) once to verify everything chimes normally.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)

                case .needsRecalibration(let reportedState, _, _):
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 54))
                        .foregroundStyle(.orange)
                        .padding(.top, 4)
                    Text("Needs Magnet Alignment Check")
                        .font(.title3.bold())
                        .multilineTextAlignment(.center)
                    Text("\(liveDetect.fixtureLabel) still reports \(reportedState.capitalized) with the \(noun) closed. Check that the magnet sits cleanly beside Nest Detect (its ring should turn steady green in Step 1) and run setup again.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                if outcome.isSuccess {
                    Button {
                        cleanupAndDismiss()
                    } label: {
                        Text("Done")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .padding(.top, 4)

                    if case .passedWithWarning = outcome {
                        Button("Run Setup Again") {
                            startPlacementGuidance()
                        }
                        .font(.subheadline.weight(.medium))
                    }
                } else {
                    Button {
                        startPlacementGuidance()
                    } label: {
                        Text("Run Setup Again")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .padding(.top, 4)

                    Button("Done") {
                        cleanupAndDismiss()
                    }
                    .font(.subheadline.weight(.medium))
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
    }

    @ViewBuilder
    private func failedSection(stageTitle: String, message: String, retryAction: DetectCalibrationRetryAction) -> some View {
        Section(stageTitle) {
            VStack(spacing: 14) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.orange)
                    .padding(.top, 4)

                Text("Couldn't Reach Nest Detect")
                    .font(.headline)

                Text(message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                wakeTipBanner

                Button {
                    switch retryAction {
                    case .startPlacementGuidance:
                        startPlacementGuidance()
                    case .startOpenCloseTest:
                        startOpenCloseTest()
                    case .sendIdle:
                        startIdleAndVerify()
                    }
                } label: {
                    Text("Try Again")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)

                Button(justPaired ? "Skip for Now" : "Cancel") {
                    cleanupAndDismiss()
                }
                .font(.subheadline.weight(.medium))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
    }

    private var wakeTipBanner: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "hand.tap.fill")
                .foregroundStyle(.orange)
            Text("Press the Detect's button once to wake it up.")
                .font(.footnote.weight(.medium))
                .foregroundStyle(.primary)
            Spacer(minLength: 0)
        }
        .padding(10)
        .background(Color.orange.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    // MARK: - Calibration State Machine

    private func startPlacementGuidance() {
        activeTask?.cancel()
        didCleanup = false
        passedChecks = 0
        currentRound = 1
        currentTarget = .open
        lastRoundClosedConfirmed = false
        inTestMode = true

        activeTask = Task {
            let outcome = await sendModeWithRetry(.placementGuidance) { attempt, maxAttempts in
                stage = .sendingPlacementGuidance(attempt: attempt, maxAttempts: maxAttempts)
            }
            guard !Task.isCancelled else { return }

            switch outcome {
            case .failed(let msg):
                Haptics.error()
                stage = .failed(
                    stageTitle: "Step 1: Magnet Placement",
                    message: msg.isEmpty ? "Nest Detect didn't accept placement guidance mode. Press its button once and try again." : msg,
                    retryAction: .startPlacementGuidance
                )
            case .ok:
                Haptics.tap()
                let total = DetectCalibrationHelper.placementSettleSeconds
                for remaining in stride(from: total, through: 1, by: -1) {
                    if Task.isCancelled { return }
                    stage = .placementSettling(remainingSeconds: remaining, totalSeconds: total)
                    try? await Task.sleep(for: .seconds(1))
                }
                guard !Task.isCancelled else { return }
                await runOpenCloseTestFlow()
            }
        }
    }

    private func startOpenCloseTest() {
        activeTask?.cancel()
        inTestMode = true
        activeTask = Task {
            await runOpenCloseTestFlow()
        }
    }

    private func runOpenCloseTestFlow() async {
        let outcome = await sendModeWithRetry(.openCloseTest) { attempt, maxAttempts in
            stage = .sendingOpenCloseTest(attempt: attempt, maxAttempts: maxAttempts)
        }
        guard !Task.isCancelled else { return }

        switch outcome {
        case .failed(let msg):
            Haptics.error()
            stage = .failed(
                stageTitle: "Step 2: Open & Close Test",
                message: msg.isEmpty ? "Nest Detect didn't accept open/close test mode. Press its button once and try again." : msg,
                retryAction: .startOpenCloseTest
            )
        case .ok:
            Haptics.tap()
            try? await Task.sleep(for: .seconds(DetectCalibrationHelper.openClosePreSettleSeconds))
            guard !Task.isCancelled else { return }
            await refreshLiveDetectState()
            guard !Task.isCancelled else { return }
            beginOpenCloseStep(round: 1, target: .open)
        }
    }

    private func beginOpenCloseStep(round: Int, target: DetectOpenCloseTarget) {
        currentRound = round
        currentTarget = target
        if DetectCalibrationHelper.needsManualConfirmationBeforePolling(currentRawState: liveStateRaw, target: target) {
            stage = .openCloseConfirmAction(
                round: round,
                totalRounds: DetectCalibrationHelper.openCloseRounds,
                expected: target
            )
        } else {
            pollForTarget(round: round, target: target)
        }
    }

    private func pollForTarget(round: Int, target: DetectOpenCloseTarget) {
        activeTask?.cancel()
        currentRound = round
        currentTarget = target

        activeTask = Task {
            let timeout = DetectCalibrationHelper.openClosePollTimeoutSeconds
            let interval = DetectCalibrationHelper.openClosePollIntervalSeconds
            var elapsed = 0

            while elapsed <= timeout && !Task.isCancelled {
                stage = .openCloseWaiting(
                    round: round,
                    totalRounds: DetectCalibrationHelper.openCloseRounds,
                    expected: target,
                    elapsedSeconds: elapsed,
                    timeoutSeconds: timeout
                )

                await refreshLiveDetectState()
                guard !Task.isCancelled else { return }

                if DetectCalibrationHelper.matchesTarget(liveStateRaw, target: target) {
                    passedChecks += 1
                    if round == DetectCalibrationHelper.openCloseRounds && target == .closed {
                        lastRoundClosedConfirmed = true
                    }
                    Haptics.success()
                    try? await Task.sleep(for: .milliseconds(450))
                    guard !Task.isCancelled else { return }
                    advanceAfterOpenCloseStep(round: round, target: target)
                    return
                }

                if elapsed >= timeout {
                    break
                }
                try? await Task.sleep(for: .seconds(interval))
                elapsed += interval
            }

            guard !Task.isCancelled else { return }
            Haptics.warning()
            stage = .openCloseStepTimedOut(
                round: round,
                totalRounds: DetectCalibrationHelper.openCloseRounds,
                expected: target,
                reportedState: normalizedLiveState
            )
        }
    }

    private func advanceAfterOpenCloseStep(round: Int, target: DetectOpenCloseTarget) {
        if target == .open {
            beginOpenCloseStep(round: round, target: .closed)
        } else if round < DetectCalibrationHelper.openCloseRounds {
            beginOpenCloseStep(round: round + 1, target: .open)
        } else {
            if lastRoundClosedConfirmed && DetectCalibrationHelper.matchesTarget(liveStateRaw, target: .closed) {
                startIdleAndVerify()
            } else {
                stage = .confirmClosedBeforeIdle
            }
        }
    }

    private func startIdleAndVerify() {
        activeTask?.cancel()
        activeTask = Task {
            let outcome = await sendModeWithRetry(.idle) { attempt, maxAttempts in
                stage = .sendingIdle(attempt: attempt, maxAttempts: maxAttempts)
            }
            guard !Task.isCancelled else { return }

            switch outcome {
            case .failed(let msg):
                Haptics.error()
                stage = .failed(
                    stageTitle: "Step 3: Return to Normal Mode",
                    message: msg.isEmpty
                        ? "Nest Detect didn't acknowledge returning to normal mode. Press its button once and try again, or wait a minute for it to exit test mode automatically."
                        : msg,
                    retryAction: .sendIdle
                )
            case .ok:
                inTestMode = false
                let totalVerify = DetectCalibrationHelper.finalVerifySeconds
                for remaining in stride(from: totalVerify, through: 1, by: -1) {
                    if Task.isCancelled { return }
                    stage = .verifyingFinalState(remainingSeconds: remaining)
                    if remaining % DetectCalibrationHelper.openClosePollIntervalSeconds == 0 {
                        await refreshLiveDetectState()
                    }
                    try? await Task.sleep(for: .seconds(1))
                }
                guard !Task.isCancelled else { return }
                await refreshLiveDetectState()
                await store.refreshAll()
                guard !Task.isCancelled else { return }

                let outcome = DetectCalibrationHelper.evaluateOutcome(
                    finalRawState: liveStateRaw,
                    passedChecks: passedChecks,
                    totalChecks: DetectCalibrationHelper.openCloseRounds * 2
                )
                stage = .finished(outcome)
                if outcome.isSuccess {
                    Haptics.success()
                } else {
                    Haptics.warning()
                }
            }
        }
    }

    private enum SendModeOutcome {
        case ok
        case failed(String)
    }

    private func sendModeWithRetry(
        _ mode: DetectTestMode,
        onAttempt: (Int, Int) -> Void
    ) async -> SendModeOutcome {
        let maxAttempts = DetectCalibrationHelper.maxCommandAttempts
        let retryDelay = DetectCalibrationHelper.commandRetryDelaySeconds
        var lastError = ""

        for attempt in 1...maxAttempts {
            if Task.isCancelled { return .failed("") }
            onAttempt(attempt, maxAttempts)
            do {
                let res = try await store.sendDetectTestMode(nodeId, mode: mode)
                if res.ok {
                    return .ok
                }
                lastError = res.error ?? (res.detail.isEmpty ? "Nest Detect didn't acknowledge \(mode.rawValue)." : res.detail)
            } catch {
                if Task.isCancelled || RequestErrorHelper.isCancellation(error) {
                    return .failed("")
                }
                if !RequestErrorHelper.isRetryableDetectCommandError(error) {
                    return .failed(error.localizedDescription)
                }
                lastError = error.localizedDescription
            }

            if attempt < maxAttempts {
                try? await Task.sleep(for: .seconds(retryDelay))
            }
        }
        return .failed(lastError)
    }

    private func refreshLiveDetectState() async {
        if let fresh = try? await store.fetchDetect(nodeId: nodeId) {
            liveStateRaw = DetectCalibrationHelper.normalizedOpenCloseState(fresh.openCloseState)
        } else {
            let fromStore = DetectCalibrationHelper.normalizedOpenCloseState(liveDetect.openCloseState)
            if fromStore != "UNKNOWN" {
                liveStateRaw = fromStore
            }
        }
    }

    private func cleanupIfNeeded() {
        guard !didCleanup else { return }
        didCleanup = true
        activeTask?.cancel()
        activeTask = nil
        if inTestMode {
            inTestMode = false
            store.exitDetectTestModeBestEffort(nodeId)
        }
    }

    private func cleanupAndDismiss() {
        cleanupIfNeeded()
        onDismiss()
    }
}

private struct CalibrationStepHeader: View {
    let currentStep: Int
    let isComplete: Bool

    private let labels = ["Magnet", "Open/Close", "Verify"]

    var body: some View {
        HStack(spacing: 8) {
            ForEach(Array(labels.enumerated()), id: \.offset) { idx, title in
                let step = idx + 1
                let done = isComplete || step < currentStep
                let active = !isComplete && step == currentStep

                HStack(spacing: 5) {
                    Image(systemName: done ? "checkmark.circle.fill" : "\(step).circle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(done ? .green : (active ? Color.accentColor : .secondary))
                    Text(title)
                        .font(.caption.weight(active ? .semibold : .regular))
                        .foregroundStyle(active || done ? .primary : .secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                .frame(maxWidth: .infinity)
            }
        }
    }
}
