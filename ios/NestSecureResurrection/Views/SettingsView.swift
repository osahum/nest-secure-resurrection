import NestGuardCore
import SwiftUI

struct SettingsView: View {
    @Bindable var store: GuardAppStore

    @State private var baseUrlDraft = ""
    @State private var tokenDraft = ""
    @State private var homeNameDraft = "Home"
    @State private var showAddContact = false
    @State private var newContactName = ""
    @State private var newContactPhone = ""
    @State private var showTimezonePicker = false

    private let commonTimezones = [
        "UTC",
        "America/New_York",
        "America/Chicago",
        "America/Denver",
        "America/Los_Angeles",
        "Europe/London",
        "Europe/Berlin",
        "Asia/Riyadh",
        "Asia/Dubai",
        "Asia/Tokyo",
        "Australia/Sydney",
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Server URL (e.g. http://192.168.1.50:8420)", text: $baseUrlDraft)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    SecureField("API Bearer Token", text: $tokenDraft)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    TextField("Home Name", text: $homeNameDraft)

                    HStack {
                        Button("Save & Connect") {
                            var next = store.config
                            next.baseUrl = baseUrlDraft
                            next.apiToken = tokenDraft
                            next.homeName = homeNameDraft
                            store.saveConfig(next, reconnect: true)
                            Haptics.success()
                        }
                        .buttonStyle(.borderedProminent)

                        Spacer()

                        Button("Test") {
                            var next = store.config
                            next.baseUrl = baseUrlDraft
                            next.apiToken = tokenDraft
                            next.homeName = homeNameDraft
                            store.saveConfig(next, reconnect: false)
                            Task { await store.testConnection() }
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.vertical, 4)

                    if let result = store.connectionTestResult, !result.isEmpty {
                        Text(result)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Server Connection")
                } footer: {
                    Text("Your API token is stored securely in the iOS Keychain. HTTP is allowed on private LAN / Tailscale networks; public hostnames require HTTPS.")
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
                                Text(contact.name).font(.headline)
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
                    LabeledContent("App Version", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.1.0")
                    LabeledContent("Live Stream", value: store.sseConnected ? "Connected" : "Disconnected")
                }
            }
            .navigationTitle("Settings")
            .onAppear {
                baseUrlDraft = store.config.baseUrl
                tokenDraft = store.config.apiToken
                homeNameDraft = store.config.homeName
                if store.config.isConfigured {
                    Task { await store.refreshHomeKitStatus() }
                }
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
