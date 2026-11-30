import CoreImage
import CoreImage.CIFilterBuiltins
import NestGuardCore
import SwiftUI

struct HomeKitSetupView: View {
    @Bindable var store: GuardAppStore
    @State private var showResetConfirm = false
    @State private var copied = false

    private var hk: HomeKitStatus { store.homeKitStatus }

    var body: some View {
        List {
            Section("Bridge Status") {
                LabeledContent("Apple HomeKit", value: hk.enabled ? (hk.running ? "Running" : "Starting / Error") : "Disabled")
                LabeledContent("Paired with Apple Home", value: hk.paired ? "Paired" : "Not Paired")
                LabeledContent("Bridge Name", value: hk.bridgeName)
                LabeledContent("HAP Port", value: "\(hk.port)")
                LabeledContent("Disarm via Apple Home / Siri", value: hk.allowDisarm ? "Allowed" : "PIN Only")

                if let err = hk.error, !err.isEmpty {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }

            if hk.enabled, let code = hk.setupCode, let uri = hk.setupUri {
                Section {
                    VStack(spacing: 14) {
                        if let qrImage = makeQRCode(from: uri) {
                            Image(uiImage: qrImage)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 184, height: 184)
                                .padding(12)
                                .background(Color.white)
                                .clipShape(RoundedRectangle(cornerRadius: 16))
                                .shadow(color: .black.opacity(0.08), radius: 8, y: 3)
                        }

                        Text(code)
                            .font(.title2.bold().monospaced())
                            .textSelection(.enabled)

                        VStack(spacing: 10) {
                            if let homeAppURL = URL(string: "com.apple.home://") {
                                Link(destination: homeAppURL) {
                                    Label("Open Apple Home", systemImage: "homekit")
                                        .frame(maxWidth: .infinity)
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.large)
                            }

                            Button {
                                UIPasteboard.general.string = code
                                copied = true
                                Haptics.success()
                                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { copied = false }
                            } label: {
                                Label(copied ? "Copied!" : "Copy Setup Code", systemImage: copied ? "checkmark" : "doc.on.doc")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                        }

                        Text("In the Apple Home app, tap + → Add Accessory → More options… → Nest Secure Bridge, or scan the QR code above from another device.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                } header: {
                    Text("Pair with Apple Home")
                }
            } else {
                Section("How to Enable Apple HomeKit") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Apple HomeKit runs 100% locally on your Nest Secure Resurrection server with zero cloud accounts:")
                            .font(.subheadline)
                        Text("1. Install HAP-python on your server:\n   pip3 install 'HAP-python[QRCode]'")
                            .font(.caption.monospaced())
                        Text("2. Set NSR_HOMEKIT_ENABLED=1 in /etc/nest-secure-resurrection.env and restart nest-guard-api.")
                            .font(.caption.monospaced())
                        Text("3. Return here to view your HomeKit QR code and 8-digit setup code.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            }

            if !hk.accessories.isEmpty {
                Section("Bridged Accessories") {
                    ForEach(hk.accessories) { acc in
                        HStack(spacing: 12) {
                            Image(systemName: acc.kind == "guard" ? "lock.shield.fill" : "sensor.tag.radiowaves.forward.fill")
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(acc.name).font(.headline)
                                Text(acc.services.joined(separator: " • "))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            if hk.enabled {
                Section {
                    Button("Reset HomeKit Pairing", role: .destructive) {
                        showResetConfirm = true
                    }
                    .disabled(store.homeKitBusy)
                } footer: {
                    Text("Clears existing Apple Home pairings and generates a fresh setup code. Also remove the bridge from the Apple Home app before re-pairing.")
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Apple HomeKit")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable {
            await store.refreshHomeKitStatus()
        }
        .onAppear {
            Task { await store.refreshHomeKitStatus() }
        }
        .alert("Reset Apple HomeKit Pairing?", isPresented: $showResetConfirm) {
            Button("Reset Pairing", role: .destructive) {
                Task { await store.resetHomeKitPairing() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Apple Home will disconnect from this bridge until you pair it again with the new code.")
        }
    }

    private func makeQRCode(from text: String) -> UIImage? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}
