import CoreBluetooth
import Foundation
import NestGuardCore
import Observation
import UIKit

public struct DiscoveredBLEGuard: Identifiable, Equatable {
    public let id: UUID
    public let name: String
    public let nodeID: UInt64
    public let nodeIDHex: String
    public let rssi: Int
    public let statusFlags: UInt8?
}

public enum BLEProvisionStage: Int, CaseIterable {
    case connecting = 0
    case handshake = 1
    case authenticating = 2
    case creatingFabric = 3
    case provisioningWiFi = 4
    case testingWiFi = 5
    case done = 6

    public var label: String {
        switch self {
        case .connecting: return "Connecting over Bluetooth"
        case .handshake: return "Opening WoBLE session"
        case .authenticating: return "Verifying 6-character Entry Key"
        case .creatingFabric: return "Preparing local Weave Fabric"
        case .provisioningWiFi: return "Sending home Wi-Fi credentials"
        case .testingWiFi: return "Testing Wi-Fi connection (up to 45s)"
        case .done: return "Nest Guard is on Wi-Fi"
        }
    }
}

public struct BLEProvisionResult: Equatable {
    public let nodeIDHex: String
    public let fabricIDHex: String
    public let networkID: UInt32
    public let ssid: String
    public let createdNewFabric: Bool
}

@MainActor
@Observable
final class GuardBLEProvisioner: NSObject {
    var scanning = false
    var discoveredGuards: [DiscoveredBLEGuard] = []
    var provisioning = false
    var activeStage: BLEProvisionStage?
    var result: BLEProvisionResult?
    var errorMessage: String?

    private let serviceUUID = CBUUID(string: WoBLEConstants.serviceShortUUIDString)
    private let c1UUID = CBUUID(string: WoBLEConstants.c1UUIDString)
    private let c2UUID = CBUUID(string: WoBLEConstants.c2UUIDString)

    private var central: CBCentralManager?
    private var peripheralsByID: [UUID: CBPeripheral] = [:]
    private var activePeripheral: CBPeripheral?
    private var c1Char: CBCharacteristic?
    private var c2Char: CBCharacteristic?

    private var framer = WoBLEFramer()
    private var rxQueue: [Data] = []
    private var rxWaiters: [(id: UUID, cont: CheckedContinuation<Data, Error>)] = []
    private var ackWaiters: [(id: UUID, cont: CheckedContinuation<Bool, Never>)] = []
    private var isWritingC1 = false
    private var writeLockWaiters: [CheckedContinuation<Void, Never>] = []

    private var poweredOnContinuation: CheckedContinuation<Void, Error>?
    private var connectContinuation: CheckedContinuation<Void, Error>?
    private var servicesContinuation: CheckedContinuation<Void, Error>?
    private var characteristicsContinuation: CheckedContinuation<Void, Error>?
    private var notifyContinuation: CheckedContinuation<Void, Error>?
    private var readyContinuation: CheckedContinuation<Void, Error>?
    private var writeContinuation: CheckedContinuation<Void, Error>?

    private var scanStopTask: Task<Void, Never>?
    private var provisionTask: Task<Void, Never>?

    func startScan() {
        cancelAll()
        errorMessage = nil
        discoveredGuards = []
        peripheralsByID = [:]
        scanning = true

        let mgr = ensureCentral()
        scanStopTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await self.waitForBluetoothPoweredOn(mgr)
                // Scan unfiltered in the foreground and match 0xFEAF service data in didDiscover
                // (same as Python bleak), so Guards that only advertise 0xFEAF in Service Data are found.
                mgr.scanForPeripherals(
                    withServices: nil,
                    options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
                )
                try await Task.sleep(for: .seconds(10))
                mgr.stopScan()
                self.scanning = false
                if self.discoveredGuards.isEmpty {
                    self.errorMessage = "No Nest Guard found over Bluetooth. Plug it in nearby and press its center button to wake it up."
                }
            } catch is CancellationError {
                mgr.stopScan()
                self.scanning = false
            } catch {
                mgr.stopScan()
                self.scanning = false
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func stopScan() {
        scanStopTask?.cancel()
        scanStopTask = nil
        central?.stopScan()
        scanning = false
    }

    func startProvisioning(guardDevice: DiscoveredBLEGuard, entryKey: String, ssid: String, password: String) {
        stopScan()
        provisionTask?.cancel()
        errorMessage = nil
        result = nil
        provisioning = true
        activeStage = .connecting
        UIApplication.shared.isIdleTimerDisabled = true

        provisionTask = Task { [weak self] in
            guard let self else { return }
            defer {
                UIApplication.shared.isIdleTimerDisabled = false
                self.disconnectActive()
                self.provisioning = false
            }
            do {
                let res = try await self.runProvisionFlow(
                    guardDevice: guardDevice,
                    entryKey: entryKey,
                    ssid: ssid,
                    password: password
                )
                self.activeStage = .done
                self.result = res
            } catch is CancellationError {
                self.activeStage = nil
            } catch {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func cancelAll() {
        scanStopTask?.cancel()
        scanStopTask = nil
        provisionTask?.cancel()
        provisionTask = nil
        central?.stopScan()
        UIApplication.shared.isIdleTimerDisabled = false
        disconnectActive()
        scanning = false
        provisioning = false
        activeStage = nil
    }

    private func ensureCentral() -> CBCentralManager {
        if let central { return central }
        let mgr = CBCentralManager(delegate: self, queue: .main)
        self.central = mgr
        return mgr
    }

    private func waitForBluetoothPoweredOn(_ mgr: CBCentralManager) async throws {
        switch mgr.state {
        case .poweredOn:
            return
        case .poweredOff:
            throw GuardBLEProvisionError.bluetoothUnavailable("Bluetooth is turned off. Turn on Bluetooth in Settings and try again.")
        case .unauthorized:
            throw GuardBLEProvisionError.bluetoothUnavailable("Bluetooth access is denied. Allow Bluetooth for Nest Guard in Settings.")
        case .unsupported:
            throw GuardBLEProvisionError.bluetoothUnavailable("Bluetooth Low Energy is not supported on this device.")
        default:
            try await awaitWithTimeout(
                seconds: 8,
                register: { cont in
                    self.poweredOnContinuation = cont
                },
                cancel: { err in
                    self.poweredOnContinuation?.resume(throwing: err)
                    self.poweredOnContinuation = nil
                }
            )
        }
    }

    private func runProvisionFlow(
        guardDevice: DiscoveredBLEGuard,
        entryKey: String,
        ssid: String,
        password: String
    ) async throws -> BLEProvisionResult {
        let trimmedSsid = ssid.trimmingCharacters(in: .whitespacesAndNewlines)
        let wifiTLV = try WeaveProtocolHelpers.buildWiFiNetworkInfo(ssid: trimmedSsid, password: password)

        let mgr = ensureCentral()
        try await waitForBluetoothPoweredOn(mgr)

        guard let peripheral = peripheralsByID[guardDevice.id] ?? mgr.retrievePeripherals(withIdentifiers: [guardDevice.id]).first else {
            throw GuardBLEProvisionError.bluetoothUnavailable("Selected Nest Guard is no longer available. Scan again.")
        }

        framer = WoBLEFramer()
        rxQueue.removeAll()
        activePeripheral = peripheral
        peripheral.delegate = self

        // 1. Connect + Discover GATT
        activeStage = .connecting
        try await awaitWithTimeout(
            seconds: 20,
            register: { cont in
                self.connectContinuation = cont
                mgr.connect(peripheral, options: nil)
            },
            cancel: { err in
                self.connectContinuation?.resume(throwing: err)
                self.connectContinuation = nil
                mgr.cancelPeripheralConnection(peripheral)
            }
        )

        let maxWrite = peripheral.maximumWriteValueLength(for: .withResponse)
        framer.maxFrag = max(20, maxWrite)

        try await awaitWithTimeout(
            seconds: 15,
            register: { cont in
                self.servicesContinuation = cont
                peripheral.discoverServices([self.serviceUUID])
            },
            cancel: { err in
                self.servicesContinuation?.resume(throwing: err)
                self.servicesContinuation = nil
            }
        )

        guard let service = peripheral.services?.first(where: { $0.uuid == serviceUUID }) else {
            throw GuardBLEProvisionError.exchangeError("Nest Guard WoBLE service (0xFEAF) not found.")
        }

        try await awaitWithTimeout(
            seconds: 15,
            register: { cont in
                self.characteristicsContinuation = cont
                peripheral.discoverCharacteristics([self.c1UUID, self.c2UUID], for: service)
            },
            cancel: { err in
                self.characteristicsContinuation?.resume(throwing: err)
                self.characteristicsContinuation = nil
            }
        )

        guard let c1 = service.characteristics?.first(where: { $0.uuid == c1UUID }),
              let c2 = service.characteristics?.first(where: { $0.uuid == c2UUID })
        else {
            throw GuardBLEProvisionError.exchangeError("Nest Guard WoBLE characteristics missing.")
        }
        c1Char = c1
        c2Char = c2

        // 2. Write WoBLE capabilities handshake to C1 BEFORE subscribing to C2;
        // subscribing to C2 first causes Nest Guard 1.4-7 to reject/disconnect.
        activeStage = .handshake
        try await withWriteLock {
            try await self.writeC1Locked(WoBLEConstants.handshakeReq)
        }

        try await awaitWithTimeout(
            seconds: 10,
            register: { cont in
                self.notifyContinuation = cont
                peripheral.setNotifyValue(true, for: c2)
            },
            cancel: { err in
                self.notifyContinuation?.resume(throwing: err)
                self.notifyContinuation = nil
            }
        )

        if !framer.ready {
            try await awaitWithTimeout(
                seconds: 15,
                register: { cont in
                    self.readyContinuation = cont
                },
                cancel: { err in
                    self.readyContinuation?.resume(throwing: err)
                    self.readyContinuation = nil
                }
            )
        }

        // Honor Guard's selected fragment size, bounded only by CoreBluetooth's max write length.
        if maxWrite >= 20 {
            framer.maxFrag = min(framer.maxFrag, maxWrite)
        }

        // BTP: acknowledge the Guard's capabilities handshake response (implicit sequence number 0).
        try await sendAckNow()

        // 3. PASE Authentication (run MODP-1024 big-integer math off @MainActor so UI stays responsive)
        activeStage = .authenticating
        let peerNode = guardDevice.nodeID
        let (pase, step1Frame) = try await Task.detached(priority: .userInitiated) {
            let initiator = try PASEInitiator(peerNode: peerNode, entryKey: entryKey)
            let frame = try initiator.buildStep1Frame()
            return (initiator, frame)
        }.value

        try await sendWeaveFrame(step1Frame)
        let r1Raw = try await waitRxFrame(timeoutSeconds: 15)
        let r2Raw = try await waitRxFrame(timeoutSeconds: 15)
        let step2Frame = try await Task.detached(priority: .userInitiated) {
            try pase.processResponderFrames(r1Raw: r1Raw, r2Raw: r2Raw)
        }.value
        try await sendWeaveFrame(step2Frame)
        let r3Raw = try await waitRxFrame(timeoutSeconds: 15)
        let session = try pase.verifyResponderConfirmation(r3Raw: r3Raw)

        // 4. Echo + Identify + CreateFabric (if factory-reset)
        _ = try await executeRequest(session: session, name: "Echo", profile: 0x00000001, messageType: 1, payload: Data("hello".utf8))
        let ident = try await executeRequest(session: session, name: "Identify", profile: 0x0000000E, messageType: 1, payload: WoBLEConstants.identifyReqPayload)
        var fabricID = try WeaveProtocolHelpers.parseIdentifyFabricID(ident.body)
        var createdFabric = false

        if fabricID == 0 {
            activeStage = .creatingFabric
            _ = try await executeRequest(session: session, name: "CreateFabric", profile: 0x00000005, messageType: 1, payload: Data())
            let ident2 = try await executeRequest(session: session, name: "Identify", profile: 0x0000000E, messageType: 1, payload: WoBLEConstants.identifyReqPayload)
            fabricID = try WeaveProtocolHelpers.parseIdentifyFabricID(ident2.body)
            createdFabric = true
        }

        // 5. AddNetworkV2 + EnableNetwork + TestConnectivity (with RemoveNetwork cleanup on failure)
        activeStage = .provisioningWiFi
        let addResp = try await executeRequest(session: session, name: "AddNetworkV2", profile: 0x00000003, messageType: 14, payload: wifiTLV)
        let netID = try WeaveProtocolHelpers.parseAddNetworkComplete(addResp.body)
        var netIDLe = netID.littleEndian
        let netIDData = withUnsafeBytes(of: &netIDLe) { Data($0) }
        _ = try await executeRequest(session: session, name: "EnableNetwork", profile: 0x00000003, messageType: 7, payload: netIDData)

        activeStage = .testingWiFi
        do {
            _ = try await executeRequest(session: session, name: "TestConnectivity", profile: 0x00000003, messageType: 9, payload: netIDData, timeoutSeconds: 45)
        } catch {
            // Best-effort cleanup so retrying after a wrong Wi-Fi password does not duplicate entries.
            _ = try? await executeRequest(session: session, name: "RemoveNetwork", profile: 0x00000003, messageType: 6, payload: netIDData, timeoutSeconds: 6)
            throw error
        }

        return BLEProvisionResult(
            nodeIDHex: String(format: "%016llx", guardDevice.nodeID),
            fabricIDHex: String(format: "%016llx", fabricID),
            networkID: netID,
            ssid: trimmedSsid,
            createdNewFabric: createdFabric
        )
    }

    private func executeRequest(
        session: WeaveSession,
        name: String,
        profile: UInt32,
        messageType: UInt8,
        payload: Data,
        timeoutSeconds: TimeInterval = 15
    ) async throws -> WeaveDecodedMessage {
        let eid = session.nextEID()
        let frame = try session.encodeEncrypted(profile: profile, messageType: messageType, payload: payload, eid: eid)
        try await sendWeaveFrame(frame)
        let rxRaw = try await waitRxFrame(timeoutSeconds: timeoutSeconds)
        let decoded = try session.decodeAuthenticated(rxRaw, expectedEID: eid)
        if decoded.prof == 0 && decoded.mtype == 1 {
            guard decoded.body.count >= 6 else {
                throw GuardBLEProvisionError.exchangeError("Truncated StatusReport")
            }
            let b = Array(decoded.body)
            let srProf = UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
            let srCode = UInt16(b[4]) | (UInt16(b[5]) << 8)
            if srProf != 0 || srCode != 0 {
                throw GuardBLEProvisionError.statusReport(profile: srProf, code: srCode)
            }
            return decoded
        }
        let expected: (UInt32, Set<UInt8>)? = switch name {
        case "Echo": (0x00000001, [2])
        case "Identify": (0x0000000E, [2])
        case "GetNetworks": (0x00000003, [12])
        case "AddNetworkV2": (0x00000003, [4])
        default: nil
        }
        guard let expected, decoded.prof == expected.0, expected.1.contains(decoded.mtype) else {
            throw GuardBLEProvisionError.exchangeError(
                String(format: "Unexpected response to %@: prof=0x%08x type=%d", name, decoded.prof, decoded.mtype)
            )
        }
        return decoded
    }

    private func withWriteLock<T>(_ body: () async throws -> T) async throws -> T {
        if isWritingC1 {
            await withCheckedContinuation { cont in
                writeLockWaiters.append(cont)
            }
        }
        isWritingC1 = true
        defer {
            if !writeLockWaiters.isEmpty {
                let next = writeLockWaiters.removeFirst()
                next.resume()
            } else {
                isWritingC1 = false
            }
        }
        try Task.checkCancellation()
        return try await body()
    }

    private func writeC1Locked(_ data: Data) async throws {
        guard let peripheral = activePeripheral, let c1 = c1Char else {
            throw GuardBLEProvisionError.disconnected
        }
        try await awaitWithTimeout(
            seconds: 10,
            register: { cont in
                self.writeContinuation = cont
                peripheral.writeValue(data, for: c1, type: .withResponse)
            },
            cancel: { err in
                self.writeContinuation?.resume(throwing: err)
                self.writeContinuation = nil
            }
        )
    }

    private func sendAckNow() async throws {
        try await withWriteLock {
            guard self.framer.hasUnackedRx else { return }
            let (_, pkt) = self.framer.buildStandaloneAck()
            try await self.writeC1Locked(pkt)
        }
    }

    private func scheduleDelayedAck(expectedSeq: UInt8) {
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard let self, self.activePeripheral != nil else { return }
            try? await self.withWriteLock {
                guard self.framer.hasUnackedRx, self.framer.rxLastSeq == expectedSeq else { return }
                let (_, pkt) = self.framer.buildStandaloneAck()
                try await self.writeC1Locked(pkt)
            }
        }
    }

    private func sendWeaveFrame(_ rawWeave: Data) async throws {
        try await withWriteLock {
            let msg = self.framer.prepareWeaveMessage(rawWeave)
            var offset = 0
            while offset < msg.count {
                let seq = self.framer.txSeq
                let deadline = Date().addingTimeInterval(10.0)
                while !self.framer.canSendNext(seq: seq) {
                    let remaining = deadline.timeIntervalSinceNow
                    if remaining <= 0 {
                        throw GuardBLEProvisionError.timeout(
                            "No BTP acknowledgment from Nest Guard for 10s (lastAcked=\(self.framer.lastAckedTx), nextSeq=\(seq))."
                        )
                    }
                    let gotSignal = await self.waitForAckSignal(timeoutSeconds: remaining)
                    if self.activePeripheral == nil {
                        throw GuardBLEProvisionError.disconnected
                    }
                    if !gotSignal && !self.framer.canSendNext(seq: seq) {
                        throw GuardBLEProvisionError.timeout(
                            "No BTP acknowledgment from Nest Guard for 10s (lastAcked=\(self.framer.lastAckedTx), nextSeq=\(seq))."
                        )
                    }
                }
                let (_, pkt, consumed) = self.framer.buildFragment(msg: msg, offset: offset)
                offset += consumed
                try await self.writeC1Locked(pkt)
            }
        }
    }

    private func waitForAckSignal(timeoutSeconds: TimeInterval) async -> Bool {
        let waiterID = UUID()
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(timeoutSeconds))
            guard !Task.isCancelled, let self else { return }
            if let idx = self.ackWaiters.firstIndex(where: { $0.id == waiterID }) {
                let waiter = self.ackWaiters.remove(at: idx)
                waiter.cont.resume(returning: false)
            }
        }
        defer { timer.cancel() }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { cont in
                if Task.isCancelled {
                    cont.resume(returning: false)
                    return
                }
                self.ackWaiters.append((id: waiterID, cont: cont))
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let idx = self.ackWaiters.firstIndex(where: { $0.id == waiterID }) {
                    let waiter = self.ackWaiters.remove(at: idx)
                    waiter.cont.resume(returning: false)
                }
            }
        }
    }

    private func waitRxFrame(timeoutSeconds: TimeInterval) async throws -> Data {
        if !rxQueue.isEmpty {
            return rxQueue.removeFirst()
        }
        let waiterID = UUID()
        return try await awaitWithTimeout(
            seconds: timeoutSeconds,
            register: { cont in
                self.rxWaiters.append((id: waiterID, cont: cont))
            },
            cancel: { err in
                if let idx = self.rxWaiters.firstIndex(where: { $0.id == waiterID }) {
                    let waiter = self.rxWaiters.remove(at: idx)
                    waiter.cont.resume(throwing: err)
                }
            }
        )
    }

    /// Awaits a MainActor-bound continuation with a real deadline and cooperative cancellation
    /// that resumes the underlying continuation immediately on timeout or task cancel.
    private func awaitWithTimeout<T>(
        seconds: TimeInterval,
        register: (CheckedContinuation<T, Error>) -> Void,
        cancel: @escaping @MainActor (Error) -> Void
    ) async throws -> T {
        let timeoutError = GuardBLEProvisionError.timeout(
            "Timed out waiting for Nest Guard over Bluetooth. Move closer, press its center Info button to wake it, and try again."
        )
        let timer = Task { @MainActor in
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            cancel(timeoutError)
        }
        defer { timer.cancel() }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                if Task.isCancelled {
                    cont.resume(throwing: CancellationError())
                    return
                }
                register(cont)
            }
        } onCancel: {
            Task { @MainActor in
                cancel(CancellationError())
            }
        }
    }

    private func disconnectActive() {
        if let p = activePeripheral {
            central?.cancelPeripheralConnection(p)
        }
        activePeripheral = nil
        c1Char = nil
        c2Char = nil
        failAllWaiters(GuardBLEProvisionError.disconnected)
    }

    private func failAllWaiters(_ error: Error) {
        poweredOnContinuation?.resume(throwing: error); poweredOnContinuation = nil
        connectContinuation?.resume(throwing: error); connectContinuation = nil
        servicesContinuation?.resume(throwing: error); servicesContinuation = nil
        characteristicsContinuation?.resume(throwing: error); characteristicsContinuation = nil
        notifyContinuation?.resume(throwing: error); notifyContinuation = nil
        readyContinuation?.resume(throwing: error); readyContinuation = nil
        writeContinuation?.resume(throwing: error); writeContinuation = nil
        let waiters = rxWaiters
        rxWaiters.removeAll()
        for w in waiters { w.cont.resume(throwing: error) }
        let acks = ackWaiters
        ackWaiters.removeAll()
        for a in acks { a.cont.resume(returning: false) }
    }
}

// MARK: - CBCentralManagerDelegate & CBPeripheralDelegate

extension GuardBLEProvisioner: CBCentralManagerDelegate, CBPeripheralDelegate {
    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        Task { @MainActor in
            switch central.state {
            case .poweredOn:
                poweredOnContinuation?.resume()
                poweredOnContinuation = nil
            case .poweredOff:
                poweredOnContinuation?.resume(throwing: GuardBLEProvisionError.bluetoothUnavailable("Bluetooth is turned off."))
                poweredOnContinuation = nil
            case .unauthorized:
                poweredOnContinuation?.resume(throwing: GuardBLEProvisionError.bluetoothUnavailable("Bluetooth permission denied."))
                poweredOnContinuation = nil
            case .unsupported:
                poweredOnContinuation?.resume(throwing: GuardBLEProvisionError.bluetoothUnavailable("Bluetooth LE unsupported."))
                poweredOnContinuation = nil
            default:
                break
            }
        }
    }

    nonisolated func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        let svcData = advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data]
        let raw = svcData?[CBUUID(string: WoBLEConstants.serviceShortUUIDString)]
            ?? svcData?[CBUUID(string: WoBLEConstants.serviceUUIDString)]
        guard let raw, let info = WeaveProtocolHelpers.parseFEAFGuardInfo(raw) else { return }
        let localName = (advertisementData[CBAdvertisementDataLocalNameKey] as? String)
            ?? peripheral.name
            ?? "Nest Guard"
        let rssiVal = RSSI.intValue
        Task { @MainActor in
            peripheralsByID[peripheral.identifier] = peripheral
            let item = DiscoveredBLEGuard(
                id: peripheral.identifier,
                name: localName,
                nodeID: info.nodeID,
                nodeIDHex: info.nodeIDHex,
                rssi: rssiVal,
                statusFlags: info.statusFlags
            )
            if let idx = discoveredGuards.firstIndex(where: { $0.id == item.id }) {
                discoveredGuards[idx] = item
            } else {
                discoveredGuards.append(item)
            }
            discoveredGuards.sort { $0.rssi > $1.rssi }
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        Task { @MainActor in
            connectContinuation?.resume()
            connectContinuation = nil
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        let err = error ?? GuardBLEProvisionError.disconnected
        Task { @MainActor in
            connectContinuation?.resume(throwing: err)
            connectContinuation = nil
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        Task { @MainActor in
            if activePeripheral?.identifier == peripheral.identifier {
                activePeripheral = nil
                c1Char = nil
                c2Char = nil
                failAllWaiters(error ?? GuardBLEProvisionError.disconnected)
            }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        Task { @MainActor in
            if let error {
                servicesContinuation?.resume(throwing: error)
            } else {
                servicesContinuation?.resume()
            }
            servicesContinuation = nil
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        Task { @MainActor in
            if let error {
                characteristicsContinuation?.resume(throwing: error)
            } else {
                characteristicsContinuation?.resume()
            }
            characteristicsContinuation = nil
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        Task { @MainActor in
            if let error {
                notifyContinuation?.resume(throwing: error)
            } else {
                notifyContinuation?.resume()
            }
            notifyContinuation = nil
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        Task { @MainActor in
            if let error {
                writeContinuation?.resume(throwing: error)
            } else {
                writeContinuation?.resume()
            }
            writeContinuation = nil
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard error == nil, let value = characteristic.value else { return }
        Task { @MainActor in
            let res = framer.handleRxPacket(value)
            let acks = ackWaiters
            ackWaiters.removeAll()
            for a in acks { a.cont.resume(returning: true) }

            switch res.event {
            case .ready:
                readyContinuation?.resume()
                readyContinuation = nil
            case .frame:
                if let payload = res.payload {
                    if !rxWaiters.isEmpty {
                        let w = rxWaiters.removeFirst()
                        w.cont.resume(returning: payload)
                    } else {
                        rxQueue.append(payload)
                    }
                }
                scheduleDelayedAck(expectedSeq: framer.rxLastSeq)
            case .frag:
                if res.needsImmediateAck {
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        try? await self.sendAckNow()
                    }
                }
            case .ack:
                if framer.shouldScheduleAckForAckOnly {
                    scheduleDelayedAck(expectedSeq: framer.rxLastSeq)
                }
            }
        }
    }
}
