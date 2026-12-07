import NestGuardCore
import SwiftUI

struct HomeView: View {
    @Bindable var store: GuardAppStore
    let onOpenActivityForDevice: (String?) -> Void
    let onOpenSettings: () -> Void

    @State private var showHealthSheet = false
    @State private var showAddDetect = false
    @State private var showQRScanner = false
    @State private var showGuardWifiSetup = false

    var body: some View {
        NavigationStack {
            List {
                if !store.config.isConfigured {
                    Section {
                        VStack(spacing: 14) {
                            Image("prod_nest_guard")
                                .resizable()
                                .scaledToFit()
                                .frame(width: 84, height: 84)
                                .padding(.top, 6)

                            Text("Connect Your Home Server")
                                .font(.title3.bold())
                                .multilineTextAlignment(.center)

                            Text("Scan the QR code printed by setup.sh (or shown in your server's Web Setup Portal at /setup) to connect automatically.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)

                            Button {
                                showQRScanner = true
                            } label: {
                                Label("Scan Server QR Code", systemImage: "qrcode.viewfinder")
                                    .font(.headline)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 6)
                            }
                            .buttonStyle(.borderedProminent)

                            Button {
                                showGuardWifiSetup = true
                            } label: {
                                Label("Put Guard on Wi-Fi (Bluetooth)", systemImage: "dot.radiowaves.left.and.right")
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 5)
                            }
                            .buttonStyle(.bordered)

                            Button("Enter Manually in Settings", action: onOpenSettings)
                                .font(.subheadline.weight(.medium))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                    }
                } else {
                    if let banner = store.bannerMessage, !banner.isEmpty {
                        Section {
                            HStack(spacing: 10) {
                                Image(systemName: "info.circle.fill")
                                    .foregroundStyle(.orange)
                                Text(banner)
                                    .font(.footnote)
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
                                            .font(.subheadline.weight(.semibold))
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
                        VStack(spacing: 14) {
                            GuardDialView(
                                status: store.status,
                                nowMs: store.nowMs,
                                busy: store.commandBusy
                            )
                            .padding(.top, 2)

                            HStack(spacing: 8) {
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
                        .padding(.vertical, 4)
                    }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 0, leading: 12, bottom: 0, trailing: 12))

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
                                subtitle: "Hold 2s to sound Nest Guard siren",
                                tint: .red
                            ) {
                                Task { await store.triggerPanic() }
                            }
                            .listRowInsets(EdgeInsets(top: 6, leading: 10, bottom: 6, trailing: 10))
                        }
                    }

                    // Devices (Guard + Detects)
                    Section("Devices") {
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
                                Spacer(minLength: 8)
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
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(store.sseConnected ? Color.green : Color.orange)
                            .frame(width: 7, height: 7)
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
            .sheet(isPresented: $showQRScanner) {
                QRScannerSheet { payload in
                    var next = store.config
                    next.baseUrl = payload.baseUrl
                    next.apiToken = payload.apiToken
                    next.homeName = payload.homeName
                    store.saveConfig(next, reconnect: true)
                }
            }
            .sheet(isPresented: $showGuardWifiSetup) {
                GuardWifiSetupView(store: store)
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
            VStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.body.weight(.semibold))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .background(selected ? tint : Color(.secondarySystemGroupedBackground))
            .foregroundStyle(selected ? .white : .primary)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .overlay(
                RoundedRectangle(cornerRadius: 12)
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
        HStack(spacing: 10) {
            Image("prod_nest_guard")
                .resizable()
                .scaledToFit()
                .frame(width: 40, height: 40)
                .clipShape(RoundedRectangle(cornerRadius: 8))

            VStack(alignment: .leading, spacing: 2) {
                Text(status.device.guardLabel)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .layoutPriority(1)
                HStack(spacing: 5) {
                    Circle()
                        .fill(status.online ? Color.green : Color.gray)
                        .frame(width: 6, height: 6)
                    Text(status.online ? (status.power.acPresent ? "Online • AC Power" : "Battery \(status.power.batteryPct ?? 0)%") : "Offline")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 4)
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
        HStack(spacing: 10) {
            Image(detect.placementEnum == .wall ? "prod_nest_detect" : "prod_nest_detect_door")
                .resizable()
                .scaledToFit()
                .frame(width: 40, height: 40)
                .clipShape(RoundedRectangle(cornerRadius: 8))

            VStack(alignment: .leading, spacing: 2) {
                Text(detect.fixtureLabel)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .layoutPriority(1)
                HStack(spacing: 5) {
                    Circle()
                        .fill(detect.online ? Color.green : Color.gray)
                        .frame(width: 6, height: 6)
                    Text("\(detect.whereLabel) • \(detect.online ? "Online" : "Offline")")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 4)

            VStack(alignment: .trailing, spacing: 3) {
                if detect.placementEnum != .wall {
                    StatusPill(
                        text: detect.isOpen ? "Open" : "Closed",
                        color: detect.isOpen ? .orange : .green
                    )
                }
                if detect.placementEnum != .window && detect.motionDetected {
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
            .lineLimit(1)
            .padding(.horizontal, 7)
            .padding(.vertical, 2.5)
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
