import Foundation
import NestGuardCore
import Observation

@MainActor
@Observable
final class GuardAppStore {
    let api = GuardAPIClient()
    private let settingsStore = SettingsStore()
    private let nfcReader = NestTagNFCReader()

    var config: ServerConfig
    var status = GuardStatus()
    var homeKitStatus = HomeKitStatus()
    var history: [GuardEvent] = []
    var historyLookbackDays: Int = 10
    var historyLoading = false
    var historyError: String?

    var users: [GuardUser] = []
    var nfcTags: [NfcTag] = []

    var sseConnected = false
    var commandBusy = false
    var usersBusy = false
    var tagsBusy = false
    var optionsSaving = false
    var detectSaving = false
    var detectTestBusy = false
    var motionTestActive = false
    var motionTestBusy = false
    var homeKitBusy = false

    // PIN Sheet state
    var pinSheetMode: ArmMode?
    var pinSheetEndPanic = false
    var pinSheetError: String?

    // Banners & feedback
    var bannerMessage: String?
    var connectionTestResult: String?
    var activeAlarmBanner: AlarmPayload?

    // Detect pairing
    var detectPairing = false
    var detectPairError: String?
    var detectPairResult: DetectSensor?

    // NFC Tag scanning
    var tagScanBusy = false
    var tagScanError: String?
    var scannedTag: NestTagScanResult?
    var tagSaving = false

    // Diagnostics
    var diagnostics: [DiagnosticCheck] = []
    var diagnosticsRunning = false

    var nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)

    private var sseTask: Task<Void, Never>?
    private var clockTask: Task<Void, Never>?
    private var fallbackPollTask: Task<Void, Never>?
    private var sseBackoffSec: Double = 2.0
    private var lastAcPresent: Bool?
    private var lastOnline: Bool?
    private var bannerIsRefreshError = false

    var isPinSheetPresented: Bool {
        pinSheetMode != nil || pinSheetEndPanic
    }

    init() {
        self.config = settingsStore.load()
        startFallbackPoll()
        if config.isConfigured {
            Task { await refreshAll() }
            reconnectSSE()
        }
    }

    func onForeground() {
        guard config.isConfigured else { return }
        startFallbackPoll()
        syncClockTicker(for: status)
        if !sseConnected && (sseTask == nil || sseBackoffSec > 2.0) {
            sseBackoffSec = 2.0
            reconnectSSE()
        }
        Task { await refreshAll() }
    }

    func onBackground() {
        clockTask?.cancel()
        clockTask = nil
        fallbackPollTask?.cancel()
        fallbackPollTask = nil
        sseTask?.cancel()
        sseTask = nil
        sseConnected = false
    }

    func saveConfig(_ next: ServerConfig, reconnect: Bool = false) {
        var clean = next
        clean.baseUrl = ServerURLPolicy.normalizeURL(next.baseUrl)
        config = clean
        settingsStore.save(clean)
        if reconnect {
            connectionTestResult = clean.isConfigured ? "Saved. Connecting…" : "Saved."
            bannerMessage = nil
            bannerIsRefreshError = false
            if clean.isConfigured {
                Task { await refreshAll() }
                reconnectSSE()
            } else {
                sseTask?.cancel()
                sseConnected = false
            }
        }
    }

    // MARK: - Live Sync

    func reconnectSSE() {
        sseTask?.cancel()
        guard config.isConfigured else {
            sseConnected = false
            return
        }
        let cfg = config
        sseTask = Task { [weak self] in
            guard let self else { return }
            let stream = api.eventStream(config: cfg)
            for await event in stream {
                if Task.isCancelled { break }
                switch event {
                case .connected:
                    self.sseConnected = true
                    self.sseBackoffSec = 2.0
                case .disconnected:
                    self.sseConnected = false
                case .state(let st):
                    self.applyLiveStatus(st)
                case .armChange(let st):
                    self.applyLiveStatus(st)
                    Task { await self.refreshHistoryOnly() }
                case .alarm(let payload):
                    self.handleAlarm(payload)
                }
            }
            if !Task.isCancelled && self.config.isConfigured {
                let wait = self.sseBackoffSec
                self.sseBackoffSec = min(30.0, self.sseBackoffSec * 2.0)
                try? await Task.sleep(for: .seconds(wait))
                if !Task.isCancelled {
                    self.reconnectSSE()
                    Task { [weak self] in
                        await self?.refreshAll()
                    }
                }
            }
        }
    }

    private func syncClockTicker(for next: GuardStatus) {
        let needsTick = next.armState == .arming || next.effectiveAlarmState == .prealarming
        if !needsTick {
            clockTask?.cancel()
            clockTask = nil
            return
        }
        guard clockTask == nil else { return }
        clockTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                self?.nowMs = Int64(Date().timeIntervalSince1970 * 1000)
            }
        }
    }

    private func startFallbackPoll() {
        fallbackPollTask?.cancel()
        fallbackPollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(20))
                guard let self else { return }
                if self.config.isConfigured && !self.sseConnected {
                    await self.refreshAll()
                }
            }
        }
    }

    private func applyLiveStatus(_ next: GuardStatus) {
        if config.powerAndOfflineAlerts {
            if let prevAc = lastAcPresent, prevAc && !next.power.acPresent {
                AlarmAlertManager.postHealthNotification(
                    title: "Nest Guard Power Out",
                    body: "Nest Guard switched to backup battery."
                )
            }
            if let prevOnline = lastOnline, prevOnline && !next.online {
                AlarmAlertManager.postHealthNotification(
                    title: "Nest Guard Offline",
                    body: "Lost connection to Nest Guard."
                )
            }
        }
        lastAcPresent = next.power.acPresent
        lastOnline = next.online
        status = next
        syncClockTicker(for: next)
        motionTestActive = next.installationMode == "PIR_TEST"
        if next.effectiveAlarmState == .notAlarming {
            activeAlarmBanner = nil
        }
    }

    private func handleAlarm(_ payload: AlarmPayload) {
        let isPre = payload.level.uppercased() == "PREALARMING"
        if isPre && !config.preAlarmPhoneAlert { return }
        activeAlarmBanner = payload
        Haptics.error()
        AlarmAlertManager.postAlarmNotification(payload: payload)
    }

    func refreshAll() async {
        guard config.isConfigured else { return }
        let cfg = config
        do {
            let st = try await api.fetchStatus(config: cfg)
            applyLiveStatus(st)
            if bannerIsRefreshError {
                bannerMessage = nil
                bannerIsRefreshError = false
            }
        } catch {
            if !Task.isCancelled && !RequestErrorHelper.isCancellation(error) {
                bannerMessage = error.localizedDescription
                bannerIsRefreshError = true
            }
        }
        guard !Task.isCancelled else { return }
        await refreshHistoryOnly()
        guard !Task.isCancelled else { return }
        await refreshPeopleAndTags()
        guard !Task.isCancelled else { return }
        await refreshHomeKitStatus()
    }

    func refreshHistoryOnly() async {
        guard config.isConfigured else { return }
        historyLoading = true
        historyError = nil
        defer { historyLoading = false }
        do {
            history = try await api.fetchHistory(config: config, limit: 300, days: historyLookbackDays)
        } catch {
            if !Task.isCancelled && !RequestErrorHelper.isCancellation(error) {
                historyError = error.localizedDescription
            }
        }
    }

    func refreshPeopleAndTags() async {
        guard config.isConfigured else { return }
        if let u = try? await api.fetchUsers(config: config) {
            users = u
        }
        if let t = try? await api.fetchNfcTags(config: config) {
            nfcTags = t
        }
    }

    func refreshHomeKitStatus() async {
        guard config.isConfigured else { return }
        if let hk = try? await api.fetchHomeKitStatus(config: config) {
            homeKitStatus = hk
        }
    }

    func resetHomeKitPairing() async {
        guard config.isConfigured else { return }
        homeKitBusy = true
        defer { homeKitBusy = false }
        do {
            homeKitStatus = try await api.resetHomeKitPairing(config: config)
            Haptics.success()
            bannerIsRefreshError = false
            bannerMessage = "HomeKit pairing reset. Scan the new QR code in Apple Home."
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            Haptics.error()
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func testConnection() async {
        let normalized = ServerURLPolicy.normalizeURL(config.baseUrl)
        guard !normalized.isEmpty else {
            connectionTestResult = "Enter your server URL first."
            return
        }
        connectionTestResult = "Testing…"
        do {
            let health = try await api.fetchHealth(baseUrl: normalized)
            if config.isConfigured {
                let st = try await api.fetchStatus(config: config)
                applyLiveStatus(st)
                connectionTestResult = health.guardConnected
                    ? "Connected — \(st.device.guardLabel) is online."
                    : "Server reachable, but Nest Guard is offline."
            } else {
                connectionTestResult = health.ok ? "Server reachable. Add your API token to sign in." : "Server responded with error."
            }
            Haptics.success()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            connectionTestResult = error.localizedDescription
            Haptics.error()
        }
    }

    // MARK: - Arm / Disarm / Panic

    func requestArm(_ mode: ArmMode) {
        if mode == .disarmed {
            pinSheetMode = .disarmed
            pinSheetEndPanic = false
            pinSheetError = nil
            return
        }
        let requirePin = config.passcodeToArm || status.guardOptions.armingRequiresAuth
        if requirePin {
            pinSheetMode = mode
            pinSheetEndPanic = false
            pinSheetError = nil
        } else {
            Task { await executeArm(mode, pin: nil) }
        }
    }

    func requestEndPanic() {
        pinSheetEndPanic = true
        pinSheetMode = nil
        pinSheetError = nil
    }

    func dismissPinSheet() {
        pinSheetMode = nil
        pinSheetEndPanic = false
        pinSheetError = nil
    }

    func submitPin(_ pin: String) async {
        if pinSheetEndPanic {
            await executeEndPanic(pin: pin)
        } else if let mode = pinSheetMode {
            if mode == .disarmed {
                await executeDisarm(pin: pin)
            } else {
                await executeArm(mode, pin: pin)
            }
        }
    }

    private func executeArm(_ mode: ArmMode, pin: String?) async {
        guard config.isConfigured else { return }
        commandBusy = true
        bannerMessage = nil
        pinSheetError = nil
        defer { commandBusy = false }
        do {
            let res = try await api.armGuard(config: config, mode: mode, pin: pin)
            if res.ok {
                dismissPinSheet()
                Haptics.success()
                await refreshAll()
            } else {
                let msg = res.error ?? (res.detail.isEmpty ? "Arm command rejected" : res.detail)
                if isPinSheetPresented { pinSheetError = msg } else { bannerMessage = msg }
                Haptics.error()
            }
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            if isPinSheetPresented {
                pinSheetError = error.localizedDescription
            } else {
                bannerIsRefreshError = false
                bannerMessage = error.localizedDescription
            }
            Haptics.error()
        }
    }

    private func executeDisarm(pin: String) async {
        guard config.isConfigured else { return }
        commandBusy = true
        pinSheetError = nil
        defer { commandBusy = false }
        do {
            let res = try await api.disarmGuard(config: config, pin: pin)
            if res.ok {
                dismissPinSheet()
                activeAlarmBanner = nil
                Haptics.success()
                await refreshAll()
            } else {
                pinSheetError = res.error ?? "Incorrect passcode"
                Haptics.error()
            }
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            pinSheetError = error.localizedDescription
            Haptics.error()
        }
    }

    func triggerPanic() async {
        guard config.isConfigured else { return }
        commandBusy = true
        defer { commandBusy = false }
        do {
            let res = try await api.sendPanic(config: config, trigger: true)
            bannerIsRefreshError = false
            bannerMessage = res.ok ? "Panic alarm triggered on Nest Guard" : (res.error ?? "Panic rejected")
            Haptics.warning()
            await refreshAll()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
            Haptics.error()
        }
    }

    private func executeEndPanic(pin: String) async {
        guard config.isConfigured else { return }
        commandBusy = true
        pinSheetError = nil
        defer { commandBusy = false }
        do {
            let res = try await api.sendPanic(config: config, trigger: false, pin: pin)
            if res.ok {
                dismissPinSheet()
                activeAlarmBanner = nil
                bannerIsRefreshError = false
                bannerMessage = "Panic alarm ended"
                Haptics.success()
                await refreshAll()
            } else {
                pinSheetError = res.error ?? "Unable to end panic alarm"
                Haptics.error()
            }
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            pinSheetError = error.localizedDescription
            Haptics.error()
        }
    }

    // MARK: - Guard Options & Diagnostics

    func updateGuardOptions(_ mutate: (inout GuardHardwareOptions) -> Void, syncLocalPasscodeToArm: Bool? = nil) async {
        var next = status.guardOptions
        mutate(&next)
        status.guardOptions = next
        if let sync = syncLocalPasscodeToArm {
            var c = config
            c.passcodeToArm = sync
            saveConfig(c, reconnect: false)
        }
        guard config.isConfigured else { return }
        optionsSaving = true
        defer { optionsSaving = false }
        do {
            status.guardOptions = try await api.updateGuardOptions(config: config, options: next)
            Haptics.tap()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func resetGuardOptions() async {
        var c = config
        c.passcodeToArm = false
        c.preAlarmPhoneAlert = true
        c.powerAndOfflineAlerts = true
        saveConfig(c, reconnect: false)
        guard config.isConfigured else { return }
        optionsSaving = true
        defer { optionsSaving = false }
        do {
            status.guardOptions = try await api.resetGuardOptions(config: config)
            bannerIsRefreshError = false
            bannerMessage = "Alarm options restored to defaults"
            Haptics.success()
            await refreshAll()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func setMotionWalkTest(_ enabled: Bool) async {
        motionTestActive = enabled
        guard config.isConfigured else { return }
        motionTestBusy = true
        defer { motionTestBusy = false }
        do {
            let res = try await api.setMotionTestMode(config: config, enabled: enabled)
            if !res.ok {
                bannerIsRefreshError = false
                bannerMessage = res.error ?? "Motion walk test rejected"
                motionTestActive = status.installationMode == "PIR_TEST"
            }
            await refreshAll()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func runDiagnostics() async {
        diagnosticsRunning = true
        defer { diagnosticsRunning = false }
        var checks: [DiagnosticCheck] = []
        do {
            let health = try await api.fetchHealth(baseUrl: config.baseUrl)
            checks.append(DiagnosticCheck(
                label: "Local Server",
                detail: health.ok ? "Reachable and healthy" : "Server reported unhealthy",
                status: health.ok ? .pass : .fail
            ))
            let st = try await api.fetchStatus(config: config)
            applyLiveStatus(st)
            checks.append(DiagnosticCheck(
                label: "Nest Guard Connection",
                detail: st.online ? "Online (\(LastContactHelper.formatLastContact(st.subscription, online: true)))" : "Offline",
                status: st.online ? .pass : .fail
            ))
            checks.append(DiagnosticCheck(
                label: "Power & Battery",
                detail: st.power.acPresent
                    ? "AC power OK • Battery \(st.power.batteryPct ?? 100)%"
                    : "On backup battery (\(st.power.batteryPct ?? 0)%)",
                status: st.power.acPresent ? .pass : .warn
            ))
            checks.append(DiagnosticCheck(
                label: "Live Stream (SSE)",
                detail: sseConnected ? "Connected" : "Reconnecting…",
                status: sseConnected ? .pass : .warn
            ))
            let offlineDetects = st.detects.filter { !$0.online }
            checks.append(DiagnosticCheck(
                label: "Nest Detect Sensors",
                detail: st.detects.isEmpty
                    ? "None paired"
                    : (offlineDetects.isEmpty ? "All \(st.detects.count) online" : "\(offlineDetects.count) of \(st.detects.count) offline"),
                status: offlineDetects.isEmpty ? .pass : .warn
            ))
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            checks.append(DiagnosticCheck(label: "Server Check", detail: error.localizedDescription, status: .fail))
        }
        diagnostics = checks
    }

    // MARK: - Detects

    func updateDetect(_ nodeId: String, update: DetectSettingsUpdate) async {
        guard config.isConfigured else { return }
        detectSaving = true
        defer { detectSaving = false }
        do {
            let updated = try await api.updateDetectSettings(config: config, nodeId: nodeId, update: update)
            if let idx = status.detects.firstIndex(where: { $0.nodeId == nodeId }) {
                status.detects[idx] = updated
            } else {
                status.detects.append(updated)
            }
            Haptics.tap()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func setDetectTestMode(_ nodeId: String, mode: String) async {
        guard config.isConfigured else { return }
        detectTestBusy = true
        defer { detectTestBusy = false }
        do {
            let res = try await api.setDetectTestMode(config: config, nodeId: nodeId, mode: mode)
            if !res.ok {
                bannerIsRefreshError = false
                bannerMessage = res.error ?? "Test mode rejected"
            }
            await refreshAll()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func sendDetectTestMode(_ nodeId: String, mode: DetectTestMode) async throws -> CommandResult {
        guard config.isConfigured else {
            throw GuardAPIError.invalidURL
        }
        return try await api.setDetectTestMode(config: config, nodeId: nodeId, mode: mode.rawValue)
    }

    func fetchDetect(nodeId: String) async throws -> DetectSensor? {
        guard config.isConfigured else { return nil }
        let detects = try await api.fetchDetects(config: config)
        status.detects = detects
        return detects.first(where: { $0.nodeId.caseInsensitiveCompare(nodeId) == .orderedSame })
    }

    /// Best-effort cleanup so dismissing the calibration flow never leaves a Detect stuck in test mode.
    func exitDetectTestModeBestEffort(_ nodeId: String) {
        guard config.isConfigured else { return }
        let cfg = config
        Task { [weak self] in
            guard let self else { return }
            for attempt in 1...2 {
                if let res = try? await self.api.setDetectTestMode(config: cfg, nodeId: nodeId, mode: DetectTestMode.idle.rawValue), res.ok {
                    break
                }
                if attempt < 2 {
                    try? await Task.sleep(for: .seconds(2))
                }
            }
            await self.refreshAll()
        }
    }

    func pairDetect(setupCode: String, placement: DetectPlacement, room: PredefinedRoom, label: String) async {
        guard config.isConfigured else { return }
        detectPairing = true
        detectPairError = nil
        detectPairResult = nil
        defer { detectPairing = false }
        do {
            let res = try await api.pairDetect(
                config: config,
                setupCode: setupCode,
                placement: placement.rawValue,
                whereId: room.id,
                whereLabel: room.name,
                fixtureLabel: label
            )
            if res.paired, let det = res.detect {
                detectPairResult = det
                Haptics.success()
                await refreshAll()
            } else {
                detectPairError = res.error ?? "Pairing did not complete. Make sure Nest Detect is awake and close to Nest Guard."
                Haptics.error()
            }
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            detectPairError = error.localizedDescription
            Haptics.error()
        }
    }

    func deleteDetect(_ nodeId: String) async -> Bool {
        guard config.isConfigured else { return false }
        detectSaving = true
        defer { detectSaving = false }
        do {
            try await api.deleteDetect(config: config, nodeId: nodeId)
            status.detects.removeAll { $0.nodeId == nodeId }
            Haptics.success()
            await refreshAll()
            return true
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return false }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
            Haptics.error()
            return false
        }
    }

    // MARK: - Users & NFC Tags

    func createUser(name: String, role: String, pin: String, schedule: UserSchedule, authPin: String? = nil) async -> Bool {
        guard config.isConfigured else { return false }
        usersBusy = true
        defer { usersBusy = false }
        do {
            _ = try await api.createUser(config: config, name: name, role: role, pin: pin, schedule: schedule, authPin: authPin)
            await refreshPeopleAndTags()
            Haptics.success()
            return true
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return false }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
            Haptics.error()
            return false
        }
    }

    func updateUser(
        userId: String,
        name: String? = nil,
        role: String? = nil,
        pin: String? = nil,
        enabled: Bool? = nil,
        schedule: UserSchedule? = nil,
        authPin: String? = nil
    ) async -> Bool {
        guard config.isConfigured else { return false }
        usersBusy = true
        defer { usersBusy = false }
        do {
            _ = try await api.updateUser(config: config, userId: userId, name: name, role: role, pin: pin, enabled: enabled, schedule: schedule, authPin: authPin)
            await refreshPeopleAndTags()
            Haptics.success()
            return true
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return false }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
            Haptics.error()
            return false
        }
    }

    func deleteUser(_ userId: String, authPin: String? = nil) async -> Bool {
        guard config.isConfigured else { return false }
        usersBusy = true
        defer { usersBusy = false }
        do {
            try await api.deleteUser(config: config, userId: userId, authPin: authPin)
            await refreshPeopleAndTags()
            Haptics.success()
            return true
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return false }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
            Haptics.error()
            return false
        }
    }

    func startNfcTagScan() {
        tagScanBusy = true
        tagScanError = nil
        scannedTag = nil
        nfcReader.beginScan { [weak self] result in
            guard let self else { return }
            self.tagScanBusy = false
            if result.isReady {
                self.scannedTag = result
                Haptics.success()
            } else {
                self.tagScanError = result.error ?? "Couldn't read Nest Tag."
                Haptics.error()
            }
        }
    }

    func registerScannedTag(label: String, userId: String) async -> Bool {
        guard config.isConfigured, let scan = scannedTag, scan.isReady,
              let tokenId = scan.deviceId, let pub = scan.publicKeyHex,
              let ch = scan.challengeHex, let sig = scan.signatureHex else { return false }
        tagSaving = true
        defer { tagSaving = false }
        do {
            let (_, tags) = try await api.registerNfcTag(
                config: config,
                tokenId: tokenId,
                publicKeyHex: pub,
                serial: scan.serial ?? "",
                label: label,
                userId: userId,
                challengeHex: ch,
                signatureHex: sig
            )
            nfcTags = tags
            scannedTag = nil
            Haptics.success()
            return true
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return false }
            tagScanError = error.localizedDescription
            Haptics.error()
            return false
        }
    }

    func updateNfcTag(tokenId: String, label: String?, userId: String?, enabled: Bool?) async {
        guard config.isConfigured else { return }
        tagsBusy = true
        defer { tagsBusy = false }
        do {
            nfcTags = try await api.updateNfcTag(config: config, tokenId: tokenId, label: label, userId: userId, enabled: enabled)
            Haptics.tap()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func deleteNfcTag(_ tokenId: String) async {
        guard config.isConfigured else { return }
        tagsBusy = true
        defer { tagsBusy = false }
        do {
            nfcTags = try await api.deleteNfcTag(config: config, tokenId: tokenId)
            Haptics.success()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func updateServerTimezone(_ tzName: String) async {
        guard config.isConfigured else { return }
        do {
            try await api.updateSettings(config: config, timezoneName: tzName)
            await refreshAll()
            Haptics.success()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }

    func triggerTestAlarm() async {
        guard config.isConfigured else { return }
        do {
            try await api.triggerTestAlarm(config: config)
            Haptics.warning()
        } catch {
            guard !RequestErrorHelper.isCancellation(error) else { return }
            bannerIsRefreshError = false
            bannerMessage = error.localizedDescription
        }
    }
}
