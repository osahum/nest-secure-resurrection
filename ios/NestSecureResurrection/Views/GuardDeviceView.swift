import NestGuardCore
import SwiftUI

struct GuardDeviceView: View {
    @Bindable var store: GuardAppStore
    let onSeeAllActivity: () -> Void

    @State private var labelDraft: String = ""
    @State private var selectedRoomId: Int = 0
    @State private var showTechInfo = false

    var body: some View {
        List {
            Section {
                HStack(spacing: 16) {
                    Image("prod_nest_guard")
                        .resizable()
                        .scaledToFit()
                        .frame(width: 72, height: 72)

                    VStack(alignment: .leading, spacing: 4) {
                        Text(store.status.device.guardLabel)
                            .font(.title3.bold())
                        Text(store.status.online ? "Online" : "Offline")
                            .font(.subheadline)
                            .foregroundStyle(store.status.online ? .green : .secondary)
                        Text("Last contact: \(LastContactHelper.formatLastContact(store.status.subscription, online: store.status.online))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 6)
            }

            Section("Status") {
                LabeledContent("Power", value: store.status.power.acPresent ? "AC Power Connected" : "Backup Battery")
                if let pct = store.status.power.batteryPct {
                    LabeledContent("Backup Battery", value: "\(pct)% (\(store.status.power.batteryHealth))")
                }
                LabeledContent("Tamper", value: store.status.tamperState.capitalized)
                LabeledContent("Motion Sensor", value: store.status.ambientMotionDetected ? "Movement Detected" : "Clear")
            }

            Section("Name & Room") {
                TextField("Guard Label", text: $labelDraft)
                Picker("Room", selection: $selectedRoomId) {
                    ForEach(PredefinedRoom.all) { room in
                        Text(room.name).tag(room.id)
                    }
                }
                Button("Save Name & Room") {
                    let roomName = PredefinedRoom.name(for: selectedRoomId) ?? "Entryway"
                    let cleanLabel = labelDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        await store.updateGuardOptions { opts in
                            opts.whereId = selectedRoomId
                            opts.guardRoom = roomName
                            if !cleanLabel.isEmpty { opts.guardLabel = cleanLabel }
                        }
                    }
                }
                .disabled(store.optionsSaving)
            }

            Section("Testing & Diagnostics") {
                Toggle("Motion Walk Test", isOn: Binding(
                    get: { store.motionTestActive },
                    set: { enabled in
                        Task { await store.setMotionWalkTest(enabled) }
                    }
                ))
                .disabled(store.motionTestBusy || !store.status.online)

                Button {
                    Task { await store.runDiagnostics() }
                } label: {
                    HStack {
                        Label("Run Health Diagnostics", systemImage: "stethoscope")
                        Spacer()
                        if store.diagnosticsRunning {
                            ProgressView()
                        }
                    }
                }
                .disabled(store.diagnosticsRunning)

                ForEach(store.diagnostics) { check in
                    HStack(spacing: 10) {
                        Image(systemName: check.status == .pass ? "checkmark.circle.fill" : (check.status == .warn ? "exclamationmark.triangle.fill" : "xmark.octagon.fill"))
                            .foregroundStyle(check.status == .pass ? .green : (check.status == .warn ? .orange : .red))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(check.label).font(.subheadline.weight(.medium))
                            Text(check.detail).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Section {
                Button("See Guard Activity", action: onSeeAllActivity)
                Button("Technical Information") {
                    showTechInfo = true
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Nest Guard")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            labelDraft = store.status.guardOptions.guardLabel
            selectedRoomId = store.status.guardOptions.whereId ?? store.status.device.whereId ?? 0
        }
        .sheet(isPresented: $showTechInfo) {
            TechnicalInfoSheet(
                title: "Nest Guard Technical Info",
                rows: [
                    ("Product", store.status.device.product),
                    ("Model", store.status.device.modelLabel),
                    ("Node ID", store.status.device.nodeId),
                    ("Serial", store.status.device.serialNumber ?? "—"),
                    ("Software Version", store.status.device.swVersion ?? "—"),
                    ("Hardware Rev", store.status.device.hwRevision.map(String.init) ?? "—"),
                    ("Fabric ID", store.status.device.fabricId ?? "—"),
                    ("Key ID", store.status.subscription.keyId ?? "—"),
                    ("Cellular Model", store.status.device.cellular?.model ?? "—"),
                ]
            )
            .presentationDetents([.medium, .large])
        }
    }
}

struct TechnicalInfoSheet: View {
    let title: String
    let rows: [(String, String)]
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                    LabeledContent(row.0) {
                        Text(row.1)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
