import NestGuardCore
import SwiftUI

struct GuardDialView: View {
    let status: GuardStatus
    let nowMs: Int64
    let busy: Bool

    private var ringColor: Color {
        if !status.online { return .gray }
        switch status.effectiveAlarmState {
        case .alarming: return .red
        case .prealarming: return .orange
        case .notAlarming:
            switch status.armMode {
            case .disarmed: return Color(.systemGray3)
            case .homeAndGuarding: return Color(red: 0.0, green: 0.53, blue: 0.61) // Nest Teal
            case .awayAndGuarding: return Color(red: 0.10, green: 0.45, blue: 0.91) // Nest Blue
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
                .shadow(color: .black.opacity(0.06), radius: 14, y: 6)

            Circle()
                .stroke(ringColor.opacity(0.22), lineWidth: 14)
                .padding(10)

            Circle()
                .trim(from: 0, to: progressFraction)
                .stroke(ringColor, style: StrokeStyle(lineWidth: 14, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .padding(10)
                .animation(.easeInOut(duration: 0.4), value: progressFraction)

            VStack(spacing: 8) {
                if busy {
                    ProgressView()
                        .controlSize(.large)
                } else {
                    Image(systemName: iconName)
                        .font(.system(size: 36, weight: .semibold))
                        .foregroundStyle(ringColor)
                }

                Text(headline)
                    .font(.title2.bold())
                    .multilineTextAlignment(.center)

                if let subtext {
                    Text(subtext)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .multilineTextAlignment(.center)
                }
            }
            .padding(28)
        }
        .frame(width: 224, height: 224)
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
            RoundedRectangle(cornerRadius: 14)
                .fill(tint.opacity(0.14))

            GeometryReader { geo in
                RoundedRectangle(cornerRadius: 14)
                    .fill(tint.opacity(0.35))
                    .frame(width: geo.size.width * progress)
            }
            .clipShape(RoundedRectangle(cornerRadius: 14))

            HStack(spacing: 12) {
                Image(systemName: "bell.and.waves.left.and.right.fill")
                    .font(.title3)
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(tint)
                    Text(isPressing ? "Keep holding…" : subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
        }
        .frame(height: 62)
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
