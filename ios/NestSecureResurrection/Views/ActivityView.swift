import NestGuardCore
import SwiftUI

struct ActivityView: View {
    @Bindable var store: GuardAppStore
    @Binding var deviceFilter: String?

    @State private var categoryFilter: String = "all"

    private let categories: [(String, String)] = [
        ("all", "All"),
        ("security", "Security"),
        ("sensors", "Doors"),
        ("motion", "Motion"),
        ("system", "System"),
    ]

    private var filteredEvents: [GuardEvent] {
        let guardNid = store.status.device.nodeId.lowercased()
        return store.history.filter { ev in
            if let filter = deviceFilter, !filter.isEmpty {
                let target = filter.lowercased()
                let evDev = ev.deviceId.lowercased()
                if target == "__guard__" || (!guardNid.isEmpty && target == guardNid) {
                    if !evDev.isEmpty && evDev != guardNid { return false }
                } else if evDev != target {
                    return false
                }
            }
            switch categoryFilter {
            case "security":
                return ["ARMED_HOME", "ARMED_AWAY", "DISARMED", "ALARM", "PREALARM", "PANIC", "TAMPER"].contains(ev.kind)
            case "sensors":
                return ["DOOR_OPEN", "DOOR_CLOSED", "QUIET_OPEN"].contains(ev.kind)
            case "motion":
                return ev.kind == "MOTION"
            case "system":
                return ["POWER_OUT", "POWER_RESTORED", "OFFLINE", "ONLINE", "LOW_BATTERY"].contains(ev.kind)
            default:
                return true
            }
        }
    }

    private var groupedByDay: [(String, [GuardEvent])] {
        var order: [String] = []
        var map: [String: [GuardEvent]] = [:]
        for ev in filteredEvents {
            let key = CountdownHelper.formatDayHeading(ev.tsMs)
            if map[key] == nil { order.append(key) }
            map[key, default: []].append(ev)
        }
        return order.map { ($0, map[$0] ?? []) }
    }

    var body: some View {
        NavigationStack {
            List {
                // Filter controls (clean layout for compact iPhone screens)
                Section {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(categories, id: \.0) { item in
                                let selected = categoryFilter == item.0
                                Button {
                                    Haptics.tap()
                                    categoryFilter = item.0
                                } label: {
                                    Text(item.1)
                                        .font(.caption.weight(.semibold))
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 6)
                                        .background(selected ? Color.accentColor : Color(.secondarySystemFill))
                                        .foregroundStyle(selected ? .white : .primary)
                                        .clipShape(Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))

                    Picker("Device", selection: Binding(
                        get: { deviceFilter ?? "" },
                        set: { deviceFilter = $0.isEmpty ? nil : $0 }
                    )) {
                        Text("All Devices").tag("")
                        Text(store.status.device.guardLabel).tag(store.status.device.nodeId.isEmpty ? "__guard__" : store.status.device.nodeId)
                        ForEach(store.status.detects) { det in
                            Text(det.fixtureLabel).tag(det.nodeId)
                        }
                    }

                    Picker("Lookback", selection: $store.historyLookbackDays) {
                        Text("3 days").tag(3)
                        Text("7 days").tag(7)
                        Text("10 days").tag(10)
                        Text("30 days").tag(30)
                    }
                    .onChange(of: store.historyLookbackDays) { _, _ in
                        Task { await store.refreshHistoryOnly() }
                    }
                }

                if store.historyLoading && store.history.isEmpty {
                    Section {
                        HStack {
                            Spacer()
                            ProgressView("Loading activity…")
                            Spacer()
                        }
                        .padding(.vertical, 20)
                    }
                } else if groupedByDay.isEmpty {
                    Section {
                        ContentUnavailableView(
                            "No Activity",
                            systemImage: "clock.arrow.circlepath",
                            description: Text("Events from Nest Guard and Nest Detects will appear here.")
                        )
                    }
                } else {
                    ForEach(groupedByDay, id: \.0) { day, events in
                        Section {
                            TimelineStripView(segments: HistoryTimelineHelper.buildDaySegments(events))
                                .frame(height: 8)
                                .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 16))

                            ForEach(events) { ev in
                                EventRowView(event: ev)
                            }
                        } header: {
                            Text(day)
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Activity")
            .refreshable {
                await store.refreshHistoryOnly()
            }
            .onAppear {
                if store.history.isEmpty && store.config.isConfigured {
                    Task { await store.refreshHistoryOnly() }
                }
            }
        }
    }
}

private struct TimelineStripView: View {
    let segments: [TimelineSegment]

    var body: some View {
        GeometryReader { geo in
            let total = max(1.0, segments.reduce(0) { $0 + $1.weight })
            HStack(spacing: 1) {
                ForEach(segments) { seg in
                    RoundedRectangle(cornerRadius: 3)
                        .fill(color(for: seg.state))
                        .frame(width: max(4, geo.size.width * (seg.weight / total)))
                }
            }
        }
        .clipShape(Capsule())
    }

    private func color(for state: TimelineSegmentState) -> Color {
        switch state {
        case .off: return Color(.systemGray4)
        case .guarding: return Color(red: 0.0, green: 0.53, blue: 0.61)
        case .prealarm: return .orange
        case .alarm: return .red
        }
    }
}

private struct EventRowView: View {
    let event: GuardEvent

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: iconName)
                .font(.body.weight(.semibold))
                .foregroundStyle(iconColor)
                .frame(width: 28, height: 28)
                .background(iconColor.opacity(0.14))
                .clipShape(Circle())

            VStack(alignment: .leading, spacing: 2) {
                Text(event.title)
                    .font(.subheadline.weight(.medium))
                if !event.subtitle.isEmpty {
                    Text(event.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            Text(CountdownHelper.formatEventClock(event.tsMs))
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.vertical, 2)
    }

    private var iconName: String {
        switch event.kind {
        case "ALARM", "PANIC", "TAMPER": return "exclamationmark.triangle.fill"
        case "PREALARM": return "timer"
        case "ARMED_HOME": return "house.fill"
        case "ARMED_AWAY": return "lock.shield.fill"
        case "DISARMED": return "shield.slash"
        case "DOOR_OPEN": return "door.left.hand.open"
        case "DOOR_CLOSED": return "door.left.hand.closed"
        case "QUIET_OPEN": return "hand.tap.fill"
        case "MOTION": return "figure.walk"
        case "POWER_OUT": return "battery.25percent"
        default: return "bell.fill"
        }
    }

    private var iconColor: Color {
        switch event.kind {
        case "ALARM", "PANIC", "TAMPER": return .red
        case "PREALARM", "POWER_OUT", "DOOR_OPEN": return .orange
        case "ARMED_HOME": return Color(red: 0.0, green: 0.53, blue: 0.61)
        case "ARMED_AWAY": return .blue
        case "DISARMED", "DOOR_CLOSED": return .green
        default: return .secondary
        }
    }
}
