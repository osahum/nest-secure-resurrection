import NestGuardCore
import SwiftUI

struct DetectDeviceView: View {
    @Bindable var store: GuardAppStore
    let nodeId: String
    let onSeeAllActivity: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var nameDraft = ""
    @State private var roomId = 0
    @State private var placement: DetectPlacement = .door
    @State private var pathlight: DetectPathlight = .low
    @State private var chime: DetectChime = .single
    @State private var showTechInfo = false
    @State private var showDeleteConfirm = false
    @State private var showCalibration = false

    private var detect: DetectSensor? {
        store.status.detects.first(where: { $0.nodeId == nodeId })
    }

    var body: some View {
        Group {
            if let det = detect {
                List {
                    Section {
                        HStack(spacing: 16) {
                            Image(det.placementEnum == .wall ? "prod_nest_detect" : "prod_nest_detect_door")
                                .resizable()
                                .scaledToFit()
                                .frame(width: 68, height: 68)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(det.fixtureLabel)
                                    .font(.title3.bold())
                                Text("\(det.whereLabel) • \(det.online ? "Online" : "Offline")")
                                    .font(.subheadline)
                                    .foregroundStyle(det.online ? .green : .secondary)
                                HStack(spacing: 6) {
                                    if det.placementEnum != .wall {
                                        StatusPill(text: det.isOpen ? "Open" : "Closed", color: det.isOpen ? .orange : .green)
                                    }
                                    if det.placementEnum != .window && det.motionDetected {
                                        StatusPill(text: "Motion", color: .blue)
                                    }
                                    if det.hasBatteryIssue {
                                        StatusPill(text: det.effectiveBatteryHealth.capitalized, color: .red)
                                    }
                                }
                            }
                        }
                        .padding(.vertical, 6)
                    }

                    Section("Sensor Telemetry") {
                        if det.placementEnum != .wall {
                            LabeledContent(det.placementEnum == .window ? "Window" : "Door", value: det.openCloseState.capitalized)
                        }
                        if det.placementEnum != .window {
                            LabeledContent("Motion", value: det.motionDetected ? "Detected" : "Clear")
                        }
                        LabeledContent("Tamper", value: det.tamperState.capitalized)
                        LabeledContent("Battery Health", value: det.effectiveBatteryHealth)
                        if let v = det.batteryVoltageV {
                            LabeledContent("Battery Voltage", value: String(format: "%.2f V", v))
                        }
                        if let reason = det.batteryHealthReason, !reason.isEmpty {
                            Text(reason)
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                    }

                    Section("Location & Placement") {
                        let trimmedRoom = det.whereLabel.trimmingCharacters(in: .whitespacesAndNewlines)
                        let hasCustomRoom = !trimmedRoom.isEmpty && PredefinedRoom.id(forName: trimmedRoom) == nil
                        TextField("Sensor Name", text: $nameDraft)
                        Picker("Room", selection: $roomId) {
                            if hasCustomRoom {
                                Text(trimmedRoom).tag(PredefinedRoom.customRoomTag)
                            }
                            ForEach(PredefinedRoom.all) { room in
                                Text(room.name).tag(room.id)
                            }
                        }
                        Picker("Mounted On", selection: $placement) {
                            ForEach(DetectPlacement.allCases) { p in
                                Text(p.label).tag(p)
                            }
                        }
                        Button("Save Name & Placement") {
                            let isKeepingCustomRoom = roomId == PredefinedRoom.customRoomTag
                            let targetWhereId = isKeepingCustomRoom ? det.whereId : roomId
                            let roomName = isKeepingCustomRoom ? det.whereLabel : (PredefinedRoom.name(for: roomId) ?? det.whereLabel)
                            let clean = nameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task {
                                await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(
                                    placement: placement.rawValue,
                                    majorFixtureType: placement.majorType,
                                    minorFixtureType: placement.defaultMinor,
                                    whereId: targetWhereId,
                                    whereLabel: roomName,
                                    fixtureLabel: clean.isEmpty ? det.fixtureLabel : clean,
                                    quietOpenEnabled: placement == .wall ? false : nil,
                                    pathlightMode: placement == .window ? DetectPathlight.off.rawValue : nil,
                                    chimeMode: placement == .wall ? DetectChime.off.rawValue : nil,
                                    motionEnabled: placement == .wall ? true : (placement == .window ? false : nil)
                                ))
                            }
                        }
                        .disabled(store.detectSaving)
                    }

                    Section("Sensor Behavior") {
                        if det.placementEnum != .window {
                            Picker("Pathlight", selection: $pathlight) {
                                ForEach(DetectPathlight.allCases) { m in
                                    Text(m.label).tag(m)
                                }
                            }
                            .onChange(of: pathlight) { _, newValue in
                                guard newValue != det.pathlightEnum else { return }
                                Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(pathlightMode: newValue.rawValue)) }
                            }
                        }

                        if det.placementEnum != .wall {
                            Picker("Open Tone", selection: $chime) {
                                ForEach(DetectChime.allCases) { m in
                                    Text(m.label).tag(m)
                                }
                            }
                            .onChange(of: chime) { _, newValue in
                                guard newValue != det.chimeEnum else { return }
                                Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(chimeMode: newValue.rawValue)) }
                            }

                            Toggle("Quiet Open Button", isOn: Binding(
                                get: { det.quietOpenEnabled },
                                set: { v in Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(quietOpenEnabled: v)) } }
                            ))
                        }

                        if det.placementEnum == .door {
                            Toggle("Motion Detection", isOn: Binding(
                                get: { det.motionEnabled },
                                set: { v in Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(motionEnabled: v)) } }
                            ))
                        }
                    }

                    Section("Security Participation") {
                        Toggle("Active in Home & Guarding", isOn: Binding(
                            get: { det.homeEnabled },
                            set: { v in Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(homeEnabled: v)) } }
                        ))
                        Toggle("Active in Away & Guarding", isOn: Binding(
                            get: { det.awayEnabled },
                            set: { v in Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(awayEnabled: v)) } }
                        ))
                    }

                    if DetectCalibrationHelper.requiresCalibration(detect: det) {
                        Section {
                            Button {
                                showCalibration = true
                            } label: {
                                Label("Set up open & close sensing", systemImage: "door.left.hand.closed")
                                    .font(.body.weight(.medium))
                            }
                            .disabled(!det.online)
                        } header: {
                            Text("Open & Close Calibration")
                        } footer: {
                            Text("Run this guided setup after factory-resetting or remounting Nest Detect, or if it stays stuck reporting Open.")
                        }
                    }

                    Section("Sensor Test") {
                        if det.placementEnum != .window {
                            Button("Start Motion Walk Test") {
                                Task { await store.setDetectTestMode(det.nodeId, mode: DetectTestMode.pirTest.rawValue) }
                            }
                            .disabled(store.detectTestBusy || !det.online)
                        }

                        if det.placementEnum != .wall {
                            Button("Start Open/Close Test") {
                                Task { await store.setDetectTestMode(det.nodeId, mode: DetectTestMode.openCloseTest.rawValue) }
                            }
                            .disabled(store.detectTestBusy || !det.online)
                        }

                        Button("Stop Test Mode") {
                            Task { await store.setDetectTestMode(det.nodeId, mode: DetectTestMode.idle.rawValue) }
                        }
                        .disabled(store.detectTestBusy || !det.online)
                    }

                    Section {
                        Button("See Sensor Activity", action: onSeeAllActivity)
                        Button("Technical Information") {
                            showTechInfo = true
                        }
                    }

                    Section {
                        Button("Remove Nest Detect", role: .destructive) {
                            showDeleteConfirm = true
                        }
                        .disabled(store.status.armMode != .disarmed || store.detectSaving)
                    } footer: {
                        if store.status.armMode != .disarmed {
                            Text("Disarm Nest Guard before removing a sensor.")
                        }
                    }
                }
                .listStyle(.insetGrouped)
                .navigationTitle(det.fixtureLabel)
                .navigationBarTitleDisplayMode(.inline)
                .onAppear {
                    nameDraft = det.fixtureLabel
                    roomId = PredefinedRoom.resolvePickerSelection(whereId: det.whereId, whereLabel: det.whereLabel)
                    placement = det.placementEnum
                    pathlight = det.pathlightEnum
                    chime = det.chimeEnum
                }
                .sheet(isPresented: $showCalibration) {
                    DetectCalibrationView(
                        store: store,
                        nodeId: det.nodeId,
                        initialDetect: det
                    )
                }
                .sheet(isPresented: $showTechInfo) {
                    TechnicalInfoSheet(
                        title: "\(det.fixtureLabel) Technical Info",
                        rows: [
                            ("Node ID", det.nodeId),
                            ("Serial", det.serialNumber ?? "—"),
                            ("Software Version", det.swVersion ?? "—"),
                            ("Hardware Rev", det.hwRevision.map(String.init) ?? "—"),
                            ("Last Seen (UTC)", det.lastSeenUtc ?? "—"),
                            ("Settings ACK", det.settingsAckCode ?? "—"),
                        ]
                    )
                    .presentationDetents([.medium, .large])
                }
                .alert("Remove \(det.fixtureLabel)?", isPresented: $showDeleteConfirm) {
                    Button("Remove", role: .destructive) {
                        Task {
                            if await store.deleteDetect(det.nodeId) {
                                dismiss()
                            }
                        }
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("This unregisters the sensor from your local server. Factory reset the Nest Detect if you want to pair it again later.")
                }
            } else {
                ContentUnavailableView("Sensor Not Found", systemImage: "sensor.tag.radiowaves.forward")
            }
        }
    }
}
