import NestGuardCore
import SwiftUI

struct SettingsView: View {
    @Bindable var store: GuardAppStore

    @State private var baseUrlDraft = ""
    @State private var tokenDraft = ""
    @State private var homeNameDraft = "Home"
    @State private var revealToken = false
    @State private var showQRScanner = false
    @State private var showGuardWifiSetup = false
    @State private var showAddContact = false
    @State private var newContactName = ""
    @State private var newContactPhone = ""

    private let commonTimezones = [
        "UTC",
        "America/New_York",
        "America/Chicago",
        "America/Denver",
        "America/Los_Angeles",
        "Europe/London",
        "Europe/Berlin",
        "Asia/Amman",
        "Asia/Riyadh",
        "Asia/Dubai",
        "Asia/Tokyo",
        "Australia/Sydney",
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button {
                        showQRScanner = true
                    } label: {
                        Label("Scan Server QR Code", systemImage: "qrcode.viewfinder")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 4)
                    }
                    .buttonStyle(.borderedProminent)
                    .listRowInsets(EdgeInsets(top: 10, leading: 14, bottom: 10, trailing: 14))

                    TextField("Server URL (e.g. http://192.168.1.50:8420)", text: $baseUrlDraft)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline)

                    HStack(spacing: 8) {
                        Group {
                            if revealToken {
                                TextField("API Bearer Token", text: $tokenDraft)
                            } else {
                                SecureField("API Bearer Token", text: $tokenDraft)
                            }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline)

                        Button {
                            revealToken.toggle()
                        } label: {
                            Image(systemName: revealToken ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)

                        Button {
                            if let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines), !clip.isEmpty {
                                tokenDraft = clip
                                Haptics.tap()
                            }
                        } label: {
                            Image(systemName: "doc.on.clipboard")
                                .foregroundStyle(.tint)
                        }
                        .buttonStyle(.plain)
                    }

                    TextField("Home Name", text: $homeNameDraft)
                        .font(.subheadline)

                    Button {
                        var next = store.config
                        next.baseUrl = baseUrlDraft
                        next.apiToken = tokenDraft
                        next.homeName = homeNameDraft
                        store.saveConfig(next, reconnect: true)
                        Haptics.success()
                    } label: {
                        Text("Save & Connect")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }

                    Button {
                        var next = store.config
                        next.baseUrl = baseUrlDraft
                        next.apiToken = tokenDraft
                        next.homeName = homeNameDraft
                        store.saveConfig(next, reconnect: false)
                        Task { await store.testConnection() }
                    } label: {
                        Text("Test Connection")
                            .font(.subheadline)
                            .frame(maxWidth: .infinity)
                    }

                    if let result = store.connectionTestResult, !result.isEmpty {
                        Text(result)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Server Connection")
                } footer: {
                    Text("Scan the QR code from setup.sh or your server's /setup web portal. Your token is encrypted in the iOS Keychain. Over Tailscale, use HTTPS (e.g. tailscale serve --bg 8420 for an https://*.ts.net URL).")
                }

                Section("First-Time Guard Setup") {
                    Button {
                        showGuardWifiSetup = true
                    } label: {
                        Label("Put Guard on Wi-Fi (Bluetooth)", systemImage: "dot.radiowaves.left.and.right")
                    }
                }

                Section("Apple Home Integration") {
                    NavigationLink {
                        HomeKitSetupView(store: store)
                    } label: {
                        HStack {
                            Label("Apple HomeKit Bridge", systemImage: "homekit")
                            Spacer()
                            Text(store.homeKitStatus.enabled ? (store.homeKitStatus.paired ? "Paired" : "Ready") : "Off")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section("Alerts & Testing") {
                    Toggle("Entry Countdown Alerts", isOn: Binding(
                        get: { store.config.preAlarmPhoneAlert },
                        set: { v in
                            var c = store.config
                            c.preAlarmPhoneAlert = v
                            store.saveConfig(c)
                        }
                    ))

                    Toggle("Power Out & Offline Alerts", isOn: Binding(
                        get: { store.config.powerAndOfflineAlerts },
                        set: { v in
                            var c = store.config
                            c.powerAndOfflineAlerts = v
                            store.saveConfig(c)
                        }
                    ))

                    Button("Send Test Alarm Notification") {
                        Task { await store.triggerTestAlarm() }
                    }
                    .disabled(!store.config.isConfigured)
                }

                Section("Server Timezone") {
                    LabeledContent("Current", value: store.status.settings.timezoneName)
                    Picker("Set Timezone", selection: Binding(
                        get: { store.status.settings.timezoneName },
                        set: { tz in Task { await store.updateServerTimezone(tz) } }
                    )) {
                        ForEach(commonTimezones, id: \.self) { tz in
                            Text(tz).tag(tz)
                        }
                        if !commonTimezones.contains(store.status.settings.timezoneName) {
                            Text(store.status.settings.timezoneName).tag(store.status.settings.timezoneName)
                        }
                    }
                }

                Section("Emergency Contacts") {
                    ForEach(store.config.emergencyContacts) { contact in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(contact.name).font(.subheadline.weight(.semibold))
                                Text(contact.phone).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if let url = URL(string: "tel:\(contact.phone.filter { $0.isNumber || $0 == "+" })") {
                                Link(destination: url) {
                                    Image(systemName: "phone.fill")
                                }
                            }
                        }
                    }
                    .onDelete { offsets in
                        var c = store.config
                        c.emergencyContacts.remove(atOffsets: offsets)
                        store.saveConfig(c)
                    }

                    Button {
                        showAddContact = true
                    } label: {
                        Label("Add Emergency Contact", systemImage: "plus")
                    }
                }

                Section("About") {
                    LabeledContent("App Version", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.1.2")
                    LabeledContent("Live Stream", value: store.sseConnected ? "Connected" : "Disconnected")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                baseUrlDraft = store.config.baseUrl
                tokenDraft = store.config.apiToken
                homeNameDraft = store.config.homeName
                if store.config.isConfigured {
                    Task { await store.refreshHomeKitStatus() }
                }
            }
            .sheet(isPresented: $showQRScanner) {
                QRScannerSheet { payload in
                    baseUrlDraft = payload.baseUrl
                    tokenDraft = payload.apiToken
                    homeNameDraft = payload.homeName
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
            .alert("Add Emergency Contact", isPresented: $showAddContact) {
                TextField("Name", text: $newContactName)
                TextField("Phone Number", text: $newContactPhone)
                Button("Add") {
                    let n = newContactName.trimmingCharacters(in: .whitespacesAndNewlines)
                    let p = newContactPhone.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !n.isEmpty && !p.isEmpty {
                        var c = store.config
                        c.emergencyContacts.append(EmergencyContact(name: n, phone: p))
                        store.saveConfig(c)
                    }
                    newContactName = ""
                    newContactPhone = ""
                }
                Button("Cancel", role: .cancel) {
                    newContactName = ""
                    newContactPhone = ""
                }
            }
        }
    }
}
