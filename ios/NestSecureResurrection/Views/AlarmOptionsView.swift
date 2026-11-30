import NestGuardCore
import SwiftUI

struct AlarmOptionsView: View {
    @Bindable var store: GuardAppStore
    @State private var showResetConfirm = false

    private var opts: GuardHardwareOptions { store.status.guardOptions }

    var body: some View {
        Form {
            Section("Delays") {
                Picker("Exit Delay", selection: Binding(
                    get: { opts.exitAllowanceSec },
                    set: { v in Task { await store.updateGuardOptions { $0.exitAllowanceSec = v } } }
                )) {
                    ForEach(GuardHardwareOptions.exitDelayOptions, id: \.self) { sec in
                        Text(GuardHardwareOptions.formatDelayLabel(sec)).tag(sec)
                    }
                }

                Picker("Entry Delay (Home)", selection: Binding(
                    get: { opts.prealarmHomeSec },
                    set: { v in Task { await store.updateGuardOptions { $0.prealarmHomeSec = v } } }
                )) {
                    ForEach(GuardHardwareOptions.prealarmDelayOptions, id: \.self) { sec in
                        Text(GuardHardwareOptions.formatDelayLabel(sec)).tag(sec)
                    }
                }

                Picker("Entry Delay (Away)", selection: Binding(
                    get: { opts.prealarmAwaySec },
                    set: { v in Task { await store.updateGuardOptions { $0.prealarmAwaySec = v } } }
                )) {
                    ForEach(GuardHardwareOptions.prealarmDelayOptions, id: \.self) { sec in
                        Text(GuardHardwareOptions.formatDelayLabel(sec)).tag(sec)
                    }
                }
            }

            Section("Arming & Sensors") {
                Toggle("Require Passcode to Arm", isOn: Binding(
                    get: { opts.armingRequiresAuth || store.config.passcodeToArm },
                    set: { v in
                        Task { await store.updateGuardOptions({ $0.armingRequiresAuth = v }, syncLocalPasscodeToArm: v) }
                    }
                ))

                Toggle("Allow Open-Sensor Bypass", isOn: Binding(
                    get: { opts.bypassFeatureEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.bypassFeatureEnabled = v } } }
                ))

                Toggle("Motion Detection", isOn: Binding(
                    get: { opts.motionDetectionEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.motionDetectionEnabled = v } } }
                ))

                Toggle("Reduce Motion Sensitivity (Pets)", isOn: Binding(
                    get: { opts.petRejectionEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.petRejectionEnabled = v } } }
                ))
            }

            Section("Nest Guard Participation") {
                Toggle("Guard Motion (Home)", isOn: Binding(
                    get: { opts.homeMotionEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.homeMotionEnabled = v } } }
                ))
                Toggle("Guard Motion (Away)", isOn: Binding(
                    get: { opts.awayMotionEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.awayMotionEnabled = v } } }
                ))
                Toggle("Guard Microphone", isOn: Binding(
                    get: { opts.microphoneEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.microphoneEnabled = v } } }
                ))
                Toggle("Glass Break (Home)", isOn: Binding(
                    get: { opts.homeGlassBreakEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.homeGlassBreakEnabled = v } } }
                ))
                Toggle("Glass Break (Away)", isOn: Binding(
                    get: { opts.awayGlassBreakEnabled },
                    set: { v in Task { await store.updateGuardOptions { $0.awayGlassBreakEnabled = v } } }
                ))
            }

            if !store.status.detects.isEmpty {
                Section("Nest Detect Participation") {
                    ForEach(store.status.detects) { det in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(det.fixtureLabel).font(.headline)
                            Toggle("Home & Guarding", isOn: Binding(
                                get: { det.homeEnabled },
                                set: { v in Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(homeEnabled: v)) } }
                            ))
                            Toggle("Away & Guarding", isOn: Binding(
                                get: { det.awayEnabled },
                                set: { v in Task { await store.updateDetect(det.nodeId, update: DetectSettingsUpdate(awayEnabled: v)) } }
                            ))
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Section {
                Button("Restore Defaults", role: .destructive) {
                    showResetConfirm = true
                }
                .disabled(store.optionsSaving)
            }
        }
        .navigationTitle("Alarm Options")
        .navigationBarTitleDisplayMode(.inline)
        .alert("Restore Default Alarm Options?", isPresented: $showResetConfirm) {
            Button("Restore", role: .destructive) {
                Task { await store.resetGuardOptions() }
            }
            Button("Cancel", role: .cancel) {}
        }
    }
}
