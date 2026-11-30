import NestGuardCore
import SwiftUI

struct HomeView: View {
    @Bindable var store: GuardAppStore
    let onOpenActivityForDevice: (String?) -> Void
    let onOpenSettings: () -> Void

    @State private var showHealthSheet = false
    @State private var showAddDetect = false

    var body: some View {
        NavigationStack {
            List {
                if !store.config.isConfigured {
                    Section {
                        VStack(alignment: .leading, spacing: 10) {
                            Label("Connect Your Server", systemImage: "server.rack")
                                .font(.headline)
                            Text("Enter your Nest Secure Resurrection server URL and Bearer API token in Settings to control Nest Guard and Nest Detects.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            Button("Open Settings", action: onOpenSettings)
                                .buttonStyle(.borderedProminent)
                        }
                        .padding(.vertical, 6)
                    }
                } else {
                    if let banner = store.bannerMessage, !banner.isEmpty {
                        Section {
                            HStack(spacing: 10) {
                                Image(systemName: "info.circle.fill")
                                    .foregroundStyle(.orange)
                                Text(banner)
                                    .font(.subheadline)
                                Spacer()
                                Button {
                                    store.bannerMessage = nil
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.caption.bold())
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    if !store.status.healthAlerts.isEmpty || store.status.healthBadge != nil {
                        Section {
                            Button {
                                showHealthSheet = true
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: healthIcon)
                                        .font(.title3)
                                        .foregroundStyle(healthColor)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(store.status.healthBadge?.label ?? "Attention Needed")
                                            .font(.headline)
                                            .foregroundStyle(.primary)
                                        Text(store.status.healthAlerts.first?.title ?? "Tap to view system alerts")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                    }

                    // Hero Dial + Arm / Disarm controls
                    Section {
                        VStack(spacing: 18) {
                            GuardDialView(
                                status: store.status,
                                nowMs: store.nowMs,
                                busy: store.commandBusy
                            )
                            .padding(.top, 6)

                            HStack(spacing: 10) {
                                ModeButton(
                                    title: "Off",
                                    icon: "shield.slash",
                                    selected: store.status.armMode == .disarmed && store.status.effectiveAlarmState == .notAlarming,
                                    tint: .secondary,
                                    disabled: store.commandBusy || !store.status.online
                                ) {
                                    Haptics.tap()
                                    store.requestArm(.disarmed)
                                }

                                ModeButton(
                                    title: "Home",
                                    icon: "house.fill",
                                    selected: store.status.armMode == .homeAndGuarding,
                                    tint: Color(red: 0.0, green: 0.53, blue: 0.61),
                                    disabled: store.commandBusy || !store.status.online
                                ) {
                                    Haptics.tap()
                                    store.requestArm(.homeAndGuarding)
                                }

                                ModeButton(
                                    title: "Away",
                                    icon: "lock.shield.fill",
                                    selected: store.status.armMode == .awayAndGuarding,
                                    tint: Color(red: 0.10, green: 0.45, blue: 0.91),
                                    disabled: store.commandBusy || !store.status.online
                                ) {
                                    Haptics.tap()
                                    store.requestArm(.awayAndGuarding)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))

                    // Panic control
                    Section("Emergency") {
                        if store.status.panicState == .alarming {
                            Button(role: .destructive) {
                                store.requestEndPanic()
                            } label: {
                                Label("End Panic Alarm (PIN Required)", systemImage: "stop.circle.fill")
                                    .font(.headline)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 6)
                            }
                        } else {
                            HoldPanicButton(
                                title: "Hold for Panic Alarm",
                                subtitle: "Press and hold 2 seconds to sound Guard siren",
                                tint: .red
                            ) {
                                Task { await store.triggerPanic() }
                            }
                            .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                        }
                    }

                    // Devices (Guard + Detects)
                    Section {
                        NavigationLink {
                            GuardDeviceView(
                                store: store,
                                onSeeAllActivity: {
                                    let nid = store.status.device.nodeId
                                    onOpenActivityForDevice(nid.isEmpty ? "__guard__" : nid)
                                }
                            )
                        } label: {
                            GuardRowView(status: store.status)
                        }

                        ForEach(store.status.detects) { detect in
                            NavigationLink {
                                DetectDeviceView(
                                    store: store,
                                    nodeId: detect.nodeId,
                                    onSeeAllActivity: {
                                        onOpenActivityForDevice(detect.nodeId)
                                    }
                                )
                            } label: {
                                DetectRowView(detect: detect)
                            }
                        }

                        Button {
                            showAddDetect = true
                        } label: {
                            Label("Add Nest Detect", systemImage: "plus.circle.fill")
                        }
                    } header: {
                        Text("Devices")
                    }

                    // Security Options & Recent Activity
                    Section("Controls") {
                        NavigationLink {
                            AlarmOptionsView(store: store)
                        } label: {
                            Label("Alarm Options", systemImage: "slider.horizontal.3")
                        }

                        Button {
                            onOpenActivityForDevice(nil)
                        } label: {
                            HStack {
                                Label("Recent Activity", systemImage: "clock.arrow.circlepath")
                                    .foregroundStyle(.primary)
                                Spacer()
                                if let latest = store.history.first {
                                    Text(latest.title)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(store.config.homeName)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(store.sseConnected ? Color.green : Color.orange)
                            .frame(width: 8, height: 8)
                        Text(store.sseConnected ? "Live" : "Sync")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .refreshable {
                await store.refreshAll()
            }
            .sheet(isPresented: $showHealthSheet) {
                HealthAlertsSheet(status: store.status)
                    .presentationDetents([.medium, .large])
            }
            .sheet(isPresented: $showAddDetect) {
                AddDetectView(store: store)
            }
        }
    }

    private var healthIcon: String {
        switch store.status.healthBadge {
        case .alarm: return "exclamationmark.triangle.fill"
        case .prealarm: return "timer"
        case .offline: return "wifi.slash"
        case .powerOut: return "battery.25percent"
        case .issue, nil: return "exclamationmark.circle.fill"
        }
    }

    private var healthColor: Color {
        switch store.status.healthBadge {
        case .alarm: return .red
        case .prealarm, .powerOut, .issue: return .orange
        case .offline, nil: return .gray
        }
    }
}

private struct ModeButton: View {
    let title: String
    let icon: String
    let selected: Bool
    let tint: Color
    let disabled: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.title3)
                Text(title)
                    .font(.footnote.weight(.semibold))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .background(selected ? tint : Color(.secondarySystemGroupedBackground))
            .foregroundStyle(selected ? .white : .primary)
            .clipShape(RoundedRectangle(cornerRadius: 14))
            .overlay(
                RoundedRectangle(cornerRadius: 14)
                    .stroke(selected ? tint : Color(.separator).opacity(0.4), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.5 : 1.0)
    }
}

private struct GuardRowView: View {
    let status: GuardStatus

    var body: some View {
        HStack(spacing: 12) {
            Image("prod_nest_guard")
                .resizable()
                .scaledToFit()
                .frame(width: 44, height: 44)
                .clipShape(RoundedRectangle(cornerRadius: 10))

            VStack(alignment: .leading, spacing: 3) {
                Text(status.device.guardLabel)
                    .font(.headline)
                HStack(spacing: 6) {
                    Circle()
                        .fill(status.online ? Color.green : Color.gray)
                        .frame(width: 7, height: 7)
                    Text(status.online ? (status.power.acPresent ? "Online • AC Power" : "Online • Battery \(status.power.batteryPct ?? 0)%") : "Offline")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if status.ambientMotionDetected {
                StatusPill(text: "Motion", color: .blue)
            }
        }
        .padding(.vertical, 2)
    }
}

private struct DetectRowView: View {
    let detect: DetectSensor

    var body: some View {
        HStack(spacing: 12) {
            Image(detect.placementEnum == .wall ? "prod_nest_detect" : "prod_nest_detect_door")
                .resizable()
                .scaledToFit()
                .frame(width: 44, height: 44)
                .clipShape(RoundedRectangle(cornerRadius: 10))

            VStack(alignment: .leading, spacing: 3) {
                Text(detect.fixtureLabel)
                    .font(.headline)
                HStack(spacing: 6) {
                    Circle()
                        .fill(detect.online ? Color.green : Color.gray)
                        .frame(width: 7, height: 7)
                    Text("\(detect.whereLabel) • \(detect.online ? "Online" : "Offline")")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 4) {
                if detect.placementEnum != .wall {
                    StatusPill(
                        text: detect.isOpen ? "Open" : "Closed",
                        color: detect.isOpen ? .orange : .green
                    )
                }
                if detect.motionDetected {
                    StatusPill(text: "Motion", color: .blue)
                }
                if detect.hasBatteryIssue {
                    StatusPill(text: detect.effectiveBatteryHealth.capitalized, color: .red)
                }
            }
        }
        .padding(.vertical, 2)
    }
}

struct StatusPill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

private struct HealthAlertsSheet: View {
    let status: GuardStatus
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                if !status.blockingIssues.isEmpty {
                    Section("Blocking Issues") {
                        ForEach(status.blockingIssues) { issue in
                            Label(issue.label, systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                        }
                    }
                }
                if !status.healthAlerts.isEmpty {
                    Section("System Alerts") {
                        ForEach(status.healthAlerts) { alert in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(alert.title).font(.headline)
                                if !alert.body.isEmpty {
                                    Text(alert.body).font(.subheadline).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
                if status.blockingIssues.isEmpty && status.healthAlerts.isEmpty {
                    Text("No active issues reported.")
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("System Health")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
