import NestGuardCore
import SwiftUI

struct AddDetectView: View {
    @Bindable var store: GuardAppStore
    @Environment(\.dismiss) private var dismiss

    @State private var setupCode = ""
    @State private var placement: DetectPlacement = .door
    @State private var roomId = 0
    @State private var label = "Front Door"

    var body: some View {
        NavigationStack {
            if let paired = store.detectPairResult, DetectCalibrationHelper.requiresCalibration(detect: paired) {
                DetectCalibrationFlowView(
                    store: store,
                    nodeId: paired.nodeId,
                    initialDetect: paired,
                    justPaired: true,
                    onDismiss: {
                        store.detectPairResult = nil
                        store.detectPairError = nil
                        dismiss()
                    }
                )
            } else {
                Form {
                    if let paired = store.detectPairResult {
                        Section {
                            VStack(spacing: 12) {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 52))
                                    .foregroundStyle(.green)
                                Text("\(paired.fixtureLabel) Paired!")
                                    .font(.title3.bold())
                                Text("Node ID: \(paired.nodeId)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                        }
                        Section {
                            Button("Done") {
                                store.detectPairResult = nil
                                store.detectPairError = nil
                                dismiss()
                            }
                            .frame(maxWidth: .infinity)
                        }
                    } else {
                        Section {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("1. Pull the battery tab or factory-reset your Nest Detect until its ring pulses blue.")
                                Text("2. Keep the Detect near Nest Guard (within Thread range).")
                                Text("3. Enter the 6-character Entry Key printed on the back of the Detect.")
                            }
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        } header: {
                            Text("Before You Pair")
                        }

                        Section("Pairing Details") {
                            TextField("6-Character Entry Key", text: $setupCode)
                                .textInputAutocapitalization(.characters)
                                .autocorrectionDisabled()
                                .font(.body.monospaced())

                            Picker("Placement", selection: $placement) {
                                ForEach(DetectPlacement.allCases) { p in
                                    Text(p.label).tag(p)
                                }
                            }

                            Picker("Room", selection: $roomId) {
                                ForEach(PredefinedRoom.all) { room in
                                    Text(room.name).tag(room.id)
                                }
                            }

                            TextField("Sensor Name", text: $label)
                        }

                        if let err = store.detectPairError {
                            Section {
                                Label(err, systemImage: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.red)
                                    .font(.subheadline)
                            }
                        }

                        Section {
                            Button {
                                let room = PredefinedRoom.all.first(where: { $0.id == roomId }) ?? PredefinedRoom.all[0]
                                let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
                                Task {
                                    await store.pairDetect(
                                        setupCode: setupCode,
                                        placement: placement,
                                        room: room,
                                        label: cleanLabel.isEmpty ? room.name : cleanLabel
                                    )
                                }
                            } label: {
                                HStack {
                                    Spacer()
                                    if store.detectPairing {
                                        ProgressView().padding(.trailing, 8)
                                        Text("Pairing over Thread…")
                                    } else {
                                        Text("Pair Nest Detect").font(.headline)
                                    }
                                    Spacer()
                                }
                            }
                            .disabled(setupCode.trimmingCharacters(in: .whitespacesAndNewlines).count < 6 || store.detectPairing)
                        }
                    }
                }
                .navigationTitle("Add Nest Detect")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            store.detectPairError = nil
                            store.detectPairResult = nil
                            dismiss()
                        }
                    }
                }
            }
        }
        .onDisappear {
            store.detectPairError = nil
            store.detectPairResult = nil
        }
    }
}
