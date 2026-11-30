import NestGuardCore
import SwiftUI

struct PeopleView: View {
    @Bindable var store: GuardAppStore

    @State private var showAddUser = false
    @State private var editingUser: GuardUser?
    @State private var showAddTag = false
    @State private var editingTag: NfcTag?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if store.users.isEmpty {
                        Text("No keypad passcodes configured yet.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.users) { user in
                            Button {
                                editingUser = user
                            } label: {
                                HStack(spacing: 12) {
                                    Circle()
                                        .fill(user.enabled ? Color.accentColor.opacity(0.16) : Color(.systemGray5))
                                        .frame(width: 40, height: 40)
                                        .overlay {
                                            Text(String(user.name.prefix(1)).uppercased())
                                                .font(.headline)
                                                .foregroundStyle(user.enabled ? Color.accentColor : .secondary)
                                        }

                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 6) {
                                            Text(user.name)
                                                .font(.headline)
                                                .foregroundStyle(.primary)
                                            Text(user.role.capitalized)
                                                .font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color(.secondarySystemFill))
                                                .clipShape(Capsule())
                                        }
                                        Text("\(user.pinLength)-digit PIN • \(user.scheduleLabel)")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }

                                    Spacer()
                                    if !user.enabled {
                                        StatusPill(text: "Disabled", color: .gray)
                                    }
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                    }

                    Button {
                        showAddUser = true
                    } label: {
                        Label("Add Person & Passcode", systemImage: "person.badge.plus")
                    }
                } header: {
                    Text("Keypad Passcodes")
                }

                Section {
                    if store.nfcTags.isEmpty {
                        Text("No Nest Tags registered yet.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.nfcTags) { tag in
                            Button {
                                editingTag = tag
                            } label: {
                                HStack(spacing: 12) {
                                    Image("prod_nest_tag")
                                        .resizable()
                                        .scaledToFit()
                                        .frame(width: 38, height: 38)
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(tag.label)
                                            .font(.headline)
                                            .foregroundStyle(.primary)
                                        Text(tag.personName.isEmpty ? "Unassigned" : "Assigned to \(tag.personName)")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if !tag.enabled {
                                        StatusPill(text: "Disabled", color: .gray)
                                    }
                                }
                            }
                        }
                    }

                    Button {
                        showAddTag = true
                    } label: {
                        Label("Add Nest Tag (NFC)", systemImage: "wave.3.right.circle.fill")
                    }
                } header: {
                    Text("Nest Tags")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("People")
            .refreshable {
                await store.refreshPeopleAndTags()
            }
            .onAppear {
                if store.config.isConfigured {
                    Task { await store.refreshPeopleAndTags() }
                }
            }
            .sheet(isPresented: $showAddUser) {
                UserEditorSheet(store: store, existing: nil)
            }
            .sheet(item: $editingUser) { user in
                UserEditorSheet(store: store, existing: user)
            }
            .sheet(isPresented: $showAddTag) {
                AddTagSheet(store: store)
            }
            .sheet(item: $editingTag) { tag in
                TagEditorSheet(store: store, tag: tag)
            }
        }
    }
}

private struct UserEditorSheet: View {
    @Bindable var store: GuardAppStore
    let existing: GuardUser?
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var role = "resident"
    @State private var pin = ""
    @State private var masterPin = ""
    @State private var enabled = true
    @State private var scheduleMode = "always"
    @State private var selectedDays: Set<Int> = [1, 2, 3, 4, 5, 6, 7]
    @State private var startDateTime = Calendar.current.date(bySettingHour: 9, minute: 0, second: 0, of: Date()) ?? Date()
    @State private var endDateTime = Calendar.current.date(bySettingHour: 17, minute: 0, second: 0, of: Date()) ?? Date()
    @State private var showDeleteConfirm = false
    @State private var deleteMasterPin = ""

    private var requiresMasterPin: Bool { !store.users.isEmpty }

    private let roles = ["owner", "resident", "guest"]
    private let dayChoices: [(Int, String)] = [(1, "M"), (2, "T"), (3, "W"), (4, "T"), (5, "F"), (6, "S"), (7, "S")]

    var body: some View {
        NavigationStack {
            Form {
                Section("Person") {
                    TextField("Name", text: $name)
                    Picker("Role", selection: $role) {
                        ForEach(roles, id: \.self) { r in
                            Text(r.capitalized).tag(r)
                        }
                    }
                    SecureField(existing == nil ? "Passcode (4–8 digits)" : "New Passcode (optional)", text: $pin)
                        .keyboardType(.numberPad)
                    if existing != nil {
                        Toggle("Passcode Active", isOn: $enabled)
                    }
                }

                Section("Access Schedule") {
                    Picker("Access", selection: $scheduleMode) {
                        Text("Always Active").tag("always")
                        Text("Scheduled").tag("scheduled")
                    }
                    .pickerStyle(.segmented)

                    if scheduleMode == "scheduled" {
                        HStack(spacing: 4) {
                            ForEach(dayChoices, id: \.0) { day in
                                let active = selectedDays.contains(day.0)
                                Button {
                                    if active { selectedDays.remove(day.0) } else { selectedDays.insert(day.0) }
                                } label: {
                                    Text(day.1)
                                        .font(.caption2.bold())
                                        .frame(maxWidth: .infinity)
                                        .frame(height: 32)
                                        .background(active ? Color.accentColor : Color(.secondarySystemFill))
                                        .foregroundStyle(active ? .white : .primary)
                                        .clipShape(Circle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)

                        DatePicker("Start Time", selection: $startDateTime, displayedComponents: .hourAndMinute)
                        DatePicker("End Time", selection: $endDateTime, displayedComponents: .hourAndMinute)
                    }
                }

                if requiresMasterPin {
                    Section {
                        SecureField("Current Master Passcode", text: $masterPin)
                            .keyboardType(.numberPad)
                    } header: {
                        Text("Authorization")
                    } footer: {
                        Text("Enter your current Master Passcode to confirm passcode changes.")
                    }
                }

                if let existing, existing.role != "owner" {
                    Section {
                        Button("Delete Person", role: .destructive) {
                            deleteMasterPin = masterPin
                            showDeleteConfirm = true
                        }
                    }
                }
            }
            .navigationTitle(existing == nil ? "Add Person" : "Edit Person")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        Task { await save() }
                    }
                    .disabled(!canSave || store.usersBusy)
                }
            }
            .onAppear {
                guard let existing else { return }
                name = existing.name
                role = existing.role
                enabled = existing.enabled
                scheduleMode = existing.schedule.mode
                selectedDays = Set(existing.schedule.days)
                startDateTime = dateForMinutes(existing.schedule.startMin)
                endDateTime = dateForMinutes(existing.schedule.endMin)
            }
            .alert("Delete \(existing?.name ?? "person")?", isPresented: $showDeleteConfirm) {
                SecureField("Current Master Passcode", text: $deleteMasterPin)
                    .keyboardType(.numberPad)
                Button("Delete", role: .destructive) {
                    guard let id = existing?.id else { return }
                    let auth = deleteMasterPin.filter(\.isNumber)
                    Task {
                        if await store.deleteUser(id, authPin: auth) {
                            dismiss()
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Enter your current Master Passcode to remove this person.")
            }
        }
    }

    private var canSave: Bool {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { return false }
        let cleanPin = pin.filter(\.isNumber)
        let pinOK = existing == nil ? (4...8).contains(cleanPin.count) : (cleanPin.isEmpty || (4...8).contains(cleanPin.count))
        guard pinOK else { return false }
        if requiresMasterPin {
            return (4...8).contains(masterPin.filter(\.isNumber).count)
        }
        return true
    }

    private func minutesForDate(_ date: Date) -> Int {
        let comps = Calendar.current.dateComponents([.hour, .minute], from: date)
        return (comps.hour ?? 9) * 60 + (comps.minute ?? 0)
    }

    private func dateForMinutes(_ min: Int) -> Date {
        Calendar.current.date(bySettingHour: min / 60, minute: min % 60, second: 0, of: Date()) ?? Date()
    }

    private func save() async {
        let sched = UserSchedule(
            mode: scheduleMode,
            days: selectedDays.isEmpty ? [1, 2, 3, 4, 5, 6, 7] : Array(selectedDays).sorted(),
            startMin: minutesForDate(startDateTime),
            endMin: minutesForDate(endDateTime)
        )
        let cleanPin = pin.filter(\.isNumber)
        let cleanAuth = masterPin.filter(\.isNumber)
        let ok: Bool
        if let existing {
            ok = await store.updateUser(
                userId: existing.id,
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                role: role,
                pin: cleanPin.isEmpty ? nil : cleanPin,
                enabled: enabled,
                schedule: sched,
                authPin: cleanAuth.isEmpty ? nil : cleanAuth
            )
        } else {
            ok = await store.createUser(
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                role: role,
                pin: cleanPin,
                schedule: sched,
                authPin: cleanAuth.isEmpty ? nil : cleanAuth
            )
        }
        if ok { dismiss() }
    }
}

private struct AddTagSheet: View {
    @Bindable var store: GuardAppStore
    @Environment(\.dismiss) private var dismiss

    @State private var label = "Nest Tag"
    @State private var selectedUserId = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 12) {
                        Image("prod_nest_tag_on_guard")
                            .resizable()
                            .scaledToFit()
                            .frame(height: 110)

                        if let scanned = store.scannedTag, scanned.isReady {
                            Label("Nest Tag Ready", systemImage: "checkmark.circle.fill")
                                .font(.headline)
                                .foregroundStyle(.green)
                            Text("Token ID: \(scanned.deviceId ?? "")")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Tap Scan Nest Tag and hold your Nest Tag flat against the top edge of your iPhone.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                if let err = store.tagScanError {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.subheadline)
                            .foregroundStyle(.orange)
                    }
                }

                if store.scannedTag?.isReady == true {
                    Section("Tag Details") {
                        TextField("Tag Label", text: $label)
                        Picker("Assign to Person", selection: $selectedUserId) {
                            ForEach(store.users) { u in
                                Text(u.name).tag(u.userId)
                            }
                        }
                        Button("Register Nest Tag") {
                            Task {
                                let uid = selectedUserId.isEmpty ? (store.users.first?.userId ?? "") : selectedUserId
                                if await store.registerScannedTag(label: label, userId: uid) {
                                    dismiss()
                                }
                            }
                        }
                        .disabled(store.tagSaving || store.users.isEmpty)
                    }
                } else {
                    Section {
                        Button {
                            store.startNfcTagScan()
                        } label: {
                            HStack {
                                Spacer()
                                Label("Scan Nest Tag", systemImage: "wave.3.right")
                                    .font(.headline)
                                Spacer()
                            }
                        }
                        .disabled(store.tagScanBusy)
                    } footer: {
                        Text("Note: CoreNFC ISO-7816 scanning on iPhone requires an Apple Developer signing profile with the NFC Tag Reading capability. Free sideloaded builds can still view, assign, enable/disable, and remove tags registered via Android or another build.")
                    }
                }
            }
            .navigationTitle("Add Nest Tag")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        store.scannedTag = nil
                        store.tagScanError = nil
                        dismiss()
                    }
                }
            }
            .onAppear {
                selectedUserId = store.users.first?.userId ?? ""
            }
        }
    }
}

private struct TagEditorSheet: View {
    @Bindable var store: GuardAppStore
    let tag: NfcTag
    @Environment(\.dismiss) private var dismiss

    @State private var label = ""
    @State private var userId = ""
    @State private var enabled = true
    @State private var showDeleteConfirm = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Nest Tag") {
                    TextField("Label", text: $label)
                    Picker("Assigned Person", selection: $userId) {
                        ForEach(store.users) { u in
                            Text(u.name).tag(u.userId)
                        }
                    }
                    Toggle("Enabled", isOn: $enabled)
                    LabeledContent("Token ID", value: tag.tokenId)
                }

                Section {
                    Button("Remove Nest Tag", role: .destructive) {
                        showDeleteConfirm = true
                    }
                }
            }
            .navigationTitle(tag.label)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        Task {
                            await store.updateNfcTag(tokenId: tag.tokenId, label: label, userId: userId, enabled: enabled)
                            dismiss()
                        }
                    }
                    .disabled(store.tagsBusy)
                }
            }
            .onAppear {
                label = tag.label
                userId = tag.userId
                enabled = tag.enabled
            }
            .alert("Remove \(tag.label)?", isPresented: $showDeleteConfirm) {
                Button("Remove", role: .destructive) {
                    Task {
                        await store.deleteNfcTag(tag.tokenId)
                        dismiss()
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }
}
