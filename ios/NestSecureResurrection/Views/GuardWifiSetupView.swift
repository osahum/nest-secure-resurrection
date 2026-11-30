import NestGuardCore
import SwiftUI

struct GuardWifiSetupView: View {
    @Bindable var store: GuardAppStore
    @Environment(\.dismiss) private var dismiss

    @State private var ble = GuardBLEProvisioner()
    @State private var selectedGuard: DiscoveredBLEGuard?
    @State private var entryKey = ""
    @State private var wifiSsid = ""
    @State private var wifiPassword = ""
    @State private var revealPassword = false
    @State private var showQRScanner = false
    @State private var copiedLabel: String?

    var body: some View {
        NavigationStack {
            List {
                if let err = ble.errorMessage, !err.isEmpty {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.subheadline)
                            .foregroundStyle(.red)
                    }
                }

                if let res = ble.result {
                    successSections(res)
                } else if ble.provisioning {
                    progressSection
                } else if let target = selectedGuard {
                    credentialsSections(target)
                } else {
                    scanSections
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Guard Wi-Fi Setup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        ble.cancelAll()
                        dismiss()
                    }
                }
            }
            .onDisappear {
                ble.cancelAll()
            }
            .onChange(of: ble.discoveredGuards) { _, guards in
                if !ble.scanning && guards.count == 1 && selectedGuard == nil {
                    selectedGuard = guards.first
                }
            }
            .sheet(isPresented: $showQRScanner) {
                QRScannerSheet { payload in
                    var next = store.config
                    next.baseUrl = payload.baseUrl
                    next.apiToken = payload.apiToken
                    next.homeName = payload.homeName
                    store.saveConfig(next, reconnect: true)
                    dismiss()
                }
            }
        }
    }

    @ViewBuilder
    private var scanSections: some View {
        Section {
            VStack(spacing: 14) {
                Image("prod_nest_guard")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 84, height: 84)
                    .padding(.top, 4)

                Text("Put Factory-Reset Guard on Wi-Fi")
                    .font(.title3.bold())
                    .multilineTextAlignment(.center)

                Text("No terminal needed. Plug in your factory-reset Nest Guard, stay nearby, and tap Scan below.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                Button {
                    ble.startScan()
                } label: {
                    HStack(spacing: 8) {
                        if ble.scanning {
                            ProgressView()
                                .tint(.white)
                        } else {
                            Image(systemName: "dot.radiowaves.left.and.right")
                        }
                        Text(ble.scanning ? "Scanning Bluetooth…" : "Scan for Nest Guard")
                            .font(.headline)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .disabled(ble.scanning)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }

        if !ble.discoveredGuards.isEmpty {
            Section("Nearby Nest Guards") {
                ForEach(ble.discoveredGuards) { guardDev in
                    Button {
                        ble.stopScan()
                        selectedGuard = guardDev
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "lock.shield.fill")
                                .font(.title3)
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(guardDev.name)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text("Node ID: \(guardDev.nodeIDHex)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            StatusPill(text: "\(guardDev.rssi) dBm", color: .green)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func credentialsSections(_ target: DiscoveredBLEGuard) -> some View {
        Section("Selected Nest Guard") {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(target.name).font(.headline)
                    Text("Node ID: \(target.nodeIDHex)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Change") {
                    selectedGuard = nil
                    ble.errorMessage = nil
                }
                .font(.subheadline)
            }
        }

        Section {
            TextField("6-character Entry Key (e.g. ABC123)", text: $entryKey)
                .font(.title3.monospaced().bold())
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .onChange(of: entryKey) { _, val in
                    let filtered = String(val.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(6))
                    if filtered != val { entryKey = filtered }
                }
        } header: {
            Text("Entry Key")
        } footer: {
            Text("Printed on the bottom of your Nest Guard next to the QR code.")
        }

        Section {
            TextField("Home Wi-Fi SSID (WPA2)", text: $wifiSsid)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

            HStack {
                Group {
                    if revealPassword {
                        TextField("Wi-Fi Password", text: $wifiPassword)
                    } else {
                        SecureField("Wi-Fi Password", text: $wifiPassword)
                    }
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

                Button {
                    revealPassword.toggle()
                } label: {
                    Image(systemName: revealPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
        } header: {
            Text("Home Wi-Fi")
        } footer: {
            Text("Sent directly over an encrypted Weave PASE Bluetooth session to your Nest Guard.")
        }

        Section {
            Button {
                ble.startProvisioning(
                    guardDevice: target,
                    entryKey: entryKey,
                    ssid: wifiSsid,
                    password: wifiPassword
                )
            } label: {
                Label("Connect Guard to Wi-Fi", systemImage: "wifi")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .disabled(entryKey.count != 6 || wifiSsid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || wifiPassword.count < 8)
        }
    }

    @ViewBuilder
    private var progressSection: some View {
        let stages: [BLEProvisionStage] = [
            .connecting, .handshake, .authenticating, .creatingFabric, .provisioningWiFi, .testingWiFi,
        ]
        let currentIdx = ble.activeStage?.rawValue ?? 0

        Section {
            VStack(spacing: 12) {
                Image("prod_nest_guard")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 72, height: 72)
                Text("Setting up your Nest Guard…")
                    .font(.headline)
                Text("Keep your iPhone near the Nest Guard until Wi-Fi connectivity is confirmed.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }

        Section("Live Progress") {
            ForEach(stages, id: \.rawValue) { stage in
                HStack(spacing: 12) {
                    if stage.rawValue < currentIdx {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    } else if stage.rawValue == currentIdx {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "circle")
                            .foregroundStyle(.tertiary)
                    }
                    Text(stage.label)
                        .font(.subheadline)
                        .foregroundStyle(stage.rawValue <= currentIdx ? .primary : .secondary)
                }
            }
        }

        Section {
            Button(role: .destructive) {
                ble.cancelAll()
            } label: {
                Text("Cancel Setup")
                    .frame(maxWidth: .infinity)
            }
        }
    }

    @ViewBuilder
    private func successSections(_ res: BLEProvisionResult) -> some View {
        Section {
            VStack(spacing: 10) {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 46))
                    .foregroundStyle(.green)
                Text("Nest Guard Joined \(res.ssid)")
                    .font(.title3.bold())
                    .multilineTextAlignment(.center)
                Text(res.createdNewFabric
                     ? "Created a fresh local Weave Fabric and verified Wi-Fi connectivity."
                     : "Verified Wi-Fi connectivity on your Nest Guard.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }

        Section("Detected Guard IDs") {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Node ID").font(.caption).foregroundStyle(.secondary)
                    Text(res.nodeIDHex).font(.subheadline.monospaced())
                }
                Spacer()
                Button {
                    UIPasteboard.general.string = res.nodeIDHex
                    copiedLabel = "Node ID copied"
                    Haptics.success()
                } label: {
                    Image(systemName: "doc.on.doc")
                }
            }

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Fabric ID").font(.caption).foregroundStyle(.secondary)
                    Text(res.fabricIDHex).font(.subheadline.monospaced())
                }
                Spacer()
                Button {
                    UIPasteboard.general.string = res.fabricIDHex
                    copiedLabel = "Fabric ID copied"
                    Haptics.success()
                } label: {
                    Image(systemName: "doc.on.doc")
                }
            }

            if let copiedLabel {
                Text(copiedLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.green)
            }
        }

        Section("Next Step") {
            Text("Complete enrollment on your server's /setup web page (or install.sh) using these IDs, then scan the server QR code below to link this app.")
                .font(.caption)
                .foregroundStyle(.secondary)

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
                UIPasteboard.general.string = "NSR_GUARD_NODE_ID=\(res.nodeIDHex)\nNSR_FABRIC_ID=\(res.fabricIDHex)"
                copiedLabel = "Both IDs copied"
                Haptics.success()
            } label: {
                Label("Copy Both IDs for Server Setup", systemImage: "doc.on.clipboard")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
        }
    }
}
