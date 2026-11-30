import NestGuardCore
import SwiftUI

struct GuardDialView: View {
    let status: GuardStatus
    let nowMs: Int64
    let busy: Bool

    private var isCompactScreen: Bool {
        UIScreen.main.bounds.height <= 700
    }

    private var dialDiameter: CGFloat {
        isCompactScreen ? 186 : 216
    }

    private var ringColor: Color {
        if !status.online { return .gray }
        switch status.effectiveAlarmState {
        case .alarming: return .red
        case .prealarming: return .orange
        case .notAlarming:
            switch status.armMode {
            case .disarmed: return Color(.systemGray3)
            case .homeAndGuarding: return Color(red: 0.0, green: 0.53, blue: 0.61)
            case .awayAndGuarding: return Color(red: 0.10, green: 0.45, blue: 0.91)
            }
        }
    }

    private var headline: String {
        if !status.online { return "Offline" }
        switch status.effectiveAlarmState {
        case .alarming: return status.panicState == .alarming ? "Panic Alarm" : "Alarming"
        case .prealarming: return "Entry Delay"
        case .notAlarming:
            if status.armState == .arming { return "Arming…" }
            return status.armMode.label
        }
    }

    private var subtext: String? {
        if !status.online { return "Check server & Guard Wi-Fi" }
        if status.effectiveAlarmState == .prealarming {
            let rem = CountdownHelper.remainingSeconds(
                targetEpochOrSeconds: status.prealarmEndTimeMs,
                nowMs: nowMs,
                fallbackTotalSec: status.prealarmDurationSec
            )
            return "Alarm in \(CountdownHelper.formatMmSs(rem))"
        }
        if status.armState == .arming {
            let rem = CountdownHelper.remainingSeconds(
                targetEpochOrSeconds: status.expectedArmTimeMs,
                nowMs: nowMs,
                fallbackTotalSec: status.exitAllowanceSec
            )
            return "Exit delay \(CountdownHelper.formatMmSs(rem))"
        }
        if let trigger = status.triggerSummary, !trigger.isEmpty, status.effectiveAlarmState == .alarming {
            return trigger
        }
        return status.device.guardRoom.isEmpty ? nil : status.device.guardRoom
    }

    private var iconName: String {
        if !status.online { return "wifi.slash" }
        switch status.effectiveAlarmState {
        case .alarming: return "exclamationmark.triangle.fill"
        case .prealarming: return "timer"
        case .notAlarming:
            switch status.armMode {
            case .disarmed: return "shield.slash"
            case .homeAndGuarding: return "house.fill"
            case .awayAndGuarding: return "lock.shield.fill"
            }
        }
    }

    var body: some View {
        ZStack {
            Circle()
                .fill(Color(.secondarySystemGroupedBackground))
                .shadow(color: .black.opacity(0.06), radius: 12, y: 4)

            Circle()
                .stroke(ringColor.opacity(0.22), lineWidth: isCompactScreen ? 11 : 13)
                .padding(9)

            Circle()
                .trim(from: 0, to: progressFraction)
                .stroke(ringColor, style: StrokeStyle(lineWidth: isCompactScreen ? 11 : 13, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .padding(9)
                .animation(.easeInOut(duration: 0.4), value: progressFraction)

            VStack(spacing: isCompactScreen ? 5 : 7) {
                if busy {
                    ProgressView()
                        .controlSize(.regular)
                } else {
                    Image(systemName: iconName)
                        .font(.system(size: isCompactScreen ? 28 : 34, weight: .semibold))
                        .foregroundStyle(ringColor)
                }

                Text(headline)
                    .font(isCompactScreen ? .headline.bold() : .title3.bold())
                    .multilineTextAlignment(.center)
                    .lineLimit(2)
                    .minimumScaleFactor(0.75)

                if let subtext {
                    Text(subtext)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .multilineTextAlignment(.center)
                        .lineLimit(2)
                        .minimumScaleFactor(0.8)
                }
            }
            .padding(isCompactScreen ? 22 : 26)
        }
        .frame(width: dialDiameter, height: dialDiameter)
    }

    private var progressFraction: CGFloat {
        if status.armState == .arming, status.exitAllowanceSec > 0 {
            let rem = CountdownHelper.remainingSeconds(
                targetEpochOrSeconds: status.expectedArmTimeMs,
                nowMs: nowMs,
                fallbackTotalSec: status.exitAllowanceSec
            )
            return max(0.05, CGFloat(rem) / CGFloat(status.exitAllowanceSec))
        }
        if status.effectiveAlarmState == .prealarming, status.prealarmDurationSec > 0 {
            let rem = CountdownHelper.remainingSeconds(
                targetEpochOrSeconds: status.prealarmEndTimeMs,
                nowMs: nowMs,
                fallbackTotalSec: status.prealarmDurationSec
            )
            return max(0.05, CGFloat(rem) / CGFloat(status.prealarmDurationSec))
        }
        return status.armMode == .disarmed && status.effectiveAlarmState == .notAlarming ? 0.0 : 1.0
    }
}

struct HoldPanicButton: View {
    let title: String
    let subtitle: String
    let tint: Color
    let onTriggered: () -> Void

    @State private var isPressing = false
    @State private var progress: CGFloat = 0
    @State private var holdTask: Task<Void, Never>?

    var body: some View {
        ZStack(alignment: .leading) {
            RoundedRectangle(cornerRadius: 12)
                .fill(tint.opacity(0.12))

            GeometryReader { geo in
                RoundedRectangle(cornerRadius: 12)
                    .fill(tint.opacity(0.32))
                    .frame(width: geo.size.width * progress)
            }
            .clipShape(RoundedRectangle(cornerRadius: 12))

            HStack(spacing: 10) {
                Image(systemName: "bell.and.waves.left.and.right.fill")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(tint)
                        .lineLimit(1)
                    Text(isPressing ? "Keep holding…" : subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                Spacer(minLength: 4)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .frame(height: 56)
        .contentShape(Rectangle())
        .onLongPressGesture(minimumDuration: 2.0, maximumDistance: 40, pressing: { pressing in
            isPressing = pressing
            holdTask?.cancel()
            if pressing {
                Haptics.medium()
                progress = 0
                holdTask = Task {
                    let steps = 40
                    for i in 1...steps {
                        if Task.isCancelled { return }
                        try? await Task.sleep(for: .milliseconds(50))
                        await MainActor.run {
                            progress = CGFloat(i) / CGFloat(steps)
                        }
                    }
                }
            } else {
                withAnimation(.easeOut(duration: 0.2)) { progress = 0 }
            }
        }, perform: {
            holdTask?.cancel()
            progress = 1
            Haptics.warning()
            onTriggered()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                progress = 0
            }
        })
    }
}
