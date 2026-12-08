import Foundation

public enum ArmMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case disarmed = "DISARMED"
    case homeAndGuarding = "HOME_AND_GUARDING"
    case awayAndGuarding = "AWAY_AND_GUARDING"

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .disarmed: return "Off"
        case .homeAndGuarding: return "Home & Guarding"
        case .awayAndGuarding: return "Away & Guarding"
        }
    }

    public static func fromWire(_ value: String?) -> ArmMode {
        guard let value, let parsed = ArmMode(rawValue: value.uppercased()) else { return .disarmed }
        return parsed
    }
}

public enum ArmState: String, Codable, Sendable {
    case disarmed = "DISARMED"
    case arming = "ARMING"
    case armed = "ARMED"

    public static func fromWire(_ value: String?) -> ArmState {
        guard let value, let parsed = ArmState(rawValue: value.uppercased()) else { return .disarmed }
        return parsed
    }
}

public enum AlarmState: String, Codable, Sendable {
    case notAlarming = "NOT_ALARMING"
    case prealarming = "PREALARMING"
    case alarming = "ALARMING"

    public var urgency: Int {
        switch self {
        case .notAlarming: return 0
        case .prealarming: return 1
        case .alarming: return 2
        }
    }

    public static func fromWire(_ value: String?) -> AlarmState {
        guard let value, let parsed = AlarmState(rawValue: value.uppercased()) else { return .notAlarming }
        return parsed
    }
}

public enum HealthBadge: String, Codable, Sendable {
    case offline = "OFFLINE"
    case alarm = "ALARM"
    case prealarm = "PREALARM"
    case powerOut = "POWER_OUT"
    case issue = "ISSUE"

    public var label: String {
        switch self {
        case .offline: return "Offline"
        case .alarm: return "Alarm"
        case .prealarm: return "Entry Countdown"
        case .powerOut: return "Power Out"
        case .issue: return "Issue"
        }
    }

    public static func fromWire(_ value: String?) -> HealthBadge? {
        guard let value, !value.isEmpty else { return nil }
        return HealthBadge(rawValue: value.uppercased())
    }
}

public struct BlockingIssue: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(code ?? -1)-\(label)" }
    public var code: Int?
    public var label: String
    public var timestampMs: Int64?

    enum CodingKeys: String, CodingKey {
        case code, label
        case timestampMs = "timestamp_ms"
    }

    public init(code: Int? = nil, label: String = "", timestampMs: Int64? = nil) {
        self.code = code
        self.label = label
        self.timestampMs = timestampMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        code = try c.decodeIfPresent(Int.self, forKey: .code)
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        timestampMs = try c.decodeIfPresent(Int64.self, forKey: .timestampMs)
    }
}

public struct ActiveDisturbance: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(code ?? -1)-\(label)" }
    public var code: Int?
    public var label: String
    public var timestampMs: Int64?

    enum CodingKeys: String, CodingKey {
        case code, label
        case timestampMs = "timestamp_ms"
    }

    public init(code: Int? = nil, label: String = "", timestampMs: Int64? = nil) {
        self.code = code
        self.label = label
        self.timestampMs = timestampMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        code = try c.decodeIfPresent(Int.self, forKey: .code)
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        timestampMs = try c.decodeIfPresent(Int64.self, forKey: .timestampMs)
    }
}

public struct HealthAlert: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var kind: String
    public var severity: String
    public var title: String
    public var body: String

    public init(id: String = "", kind: String = "", severity: String = "warning", title: String = "", body: String = "") {
        self.id = id
        self.kind = kind
        self.severity = severity
        self.title = title
        self.body = body
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? ""
        severity = try c.decodeIfPresent(String.self, forKey: .severity) ?? "warning"
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        body = try c.decodeIfPresent(String.self, forKey: .body) ?? ""
    }
}

public struct GuardPower: Codable, Equatable, Sendable {
    public var acPresent: Bool
    public var batteryMv: Int?
    public var batteryPct: Int?
    public var batteryHealth: String
    public var charging: Bool

    enum CodingKeys: String, CodingKey {
        case acPresent = "ac_present"
        case batteryMv = "battery_mv"
        case batteryPct = "battery_pct"
        case batteryHealth = "battery_health"
        case charging
    }

    public init(
        acPresent: Bool = true,
        batteryMv: Int? = nil,
        batteryPct: Int? = nil,
        batteryHealth: String = "OK",
        charging: Bool = false
    ) {
        self.acPresent = acPresent
        self.batteryMv = batteryMv
        self.batteryPct = batteryPct
        self.batteryHealth = batteryHealth
        self.charging = charging
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        acPresent = try c.decodeIfPresent(Bool.self, forKey: .acPresent) ?? true
        batteryMv = try c.decodeIfPresent(Int.self, forKey: .batteryMv)
        batteryPct = try c.decodeIfPresent(Int.self, forKey: .batteryPct)
        batteryHealth = try c.decodeIfPresent(String.self, forKey: .batteryHealth) ?? "OK"
        charging = try c.decodeIfPresent(Bool.self, forKey: .charging) ?? false
    }
}

public struct CellularInfo: Codable, Equatable, Sendable {
    public var vendor: String?
    public var model: String?
    public var firmware: String?
    public var swBuild: String?
    public var country: String?

    enum CodingKeys: String, CodingKey {
        case vendor, model, firmware, country
        case swBuild = "sw_build"
    }
}

public struct GuardDeviceInfo: Codable, Equatable, Sendable {
    public var nodeId: String
    public var product: String
    public var modelLabel: String
    public var serialNumber: String?
    public var swVersion: String?
    public var hwRevision: Int?
    public var mfgDate: String?
    public var fabricId: String?
    public var guardRoom: String
    public var guardLabel: String
    public var whereId: Int?
    public var cellular: CellularInfo?

    enum CodingKeys: String, CodingKey {
        case nodeId = "node_id"
        case product
        case modelLabel = "model_label"
        case serialNumber = "serial_number"
        case swVersion = "sw_version"
        case hwRevision = "hw_revision"
        case mfgDate = "mfg_date"
        case fabricId = "fabric_id"
        case guardRoom = "guard_room"
        case guardLabel = "guard_label"
        case whereId = "where_id"
        case cellular
    }

    public init(
        nodeId: String = "",
        product: String = "Nest Guard (1st Generation)",
        modelLabel: String = "Nest Guard-1",
        serialNumber: String? = nil,
        swVersion: String? = nil,
        hwRevision: Int? = nil,
        mfgDate: String? = nil,
        fabricId: String? = nil,
        guardRoom: String = "",
        guardLabel: String = "Nest Guard",
        whereId: Int? = nil,
        cellular: CellularInfo? = nil
    ) {
        self.nodeId = nodeId
        self.product = product
        self.modelLabel = modelLabel
        self.serialNumber = serialNumber
        self.swVersion = swVersion
        self.hwRevision = hwRevision
        self.mfgDate = mfgDate
        self.fabricId = fabricId
        self.guardRoom = guardRoom
        self.guardLabel = guardLabel
        self.whereId = whereId
        self.cellular = cellular
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId) ?? ""
        product = try c.decodeIfPresent(String.self, forKey: .product) ?? "Nest Guard (1st Generation)"
        modelLabel = try c.decodeIfPresent(String.self, forKey: .modelLabel) ?? "Nest Guard-1"
        serialNumber = try c.decodeIfPresent(String.self, forKey: .serialNumber)
        swVersion = try c.decodeIfPresent(String.self, forKey: .swVersion)
        hwRevision = try c.decodeIfPresent(Int.self, forKey: .hwRevision)
        mfgDate = try c.decodeIfPresent(String.self, forKey: .mfgDate)
        fabricId = try c.decodeIfPresent(String.self, forKey: .fabricId)
        guardRoom = try c.decodeIfPresent(String.self, forKey: .guardRoom) ?? ""
        guardLabel = try c.decodeIfPresent(String.self, forKey: .guardLabel) ?? "Nest Guard"
        whereId = try c.decodeIfPresent(Int.self, forKey: .whereId)
        cellular = try c.decodeIfPresent(CellularInfo.self, forKey: .cellular)
    }
}

public struct GuardHardwareOptions: Codable, Equatable, Sendable {
    public var exitAllowanceSec: Int
    public var prealarmHomeSec: Int
    public var prealarmAwaySec: Int
    public var armingRequiresAuth: Bool
    public var motionDetectionEnabled: Bool
    public var petRejectionEnabled: Bool
    public var bypassFeatureEnabled: Bool
    public var homeMotionEnabled: Bool
    public var awayMotionEnabled: Bool
    public var homeGlassBreakEnabled: Bool
    public var awayGlassBreakEnabled: Bool
    public var microphoneEnabled: Bool
    public var whereId: Int?
    public var guardRoom: String
    public var guardLabel: String

    public static let exitDelayOptions: [Int] = [0, 10, 15, 30, 45, 60, 120, 180, 300]
    public static let prealarmDelayOptions: [Int] = [0, 15, 30, 45, 60, 120, 180, 300]

    public static func formatDelayLabel(_ seconds: Int) -> String {
        if seconds <= 0 { return "No delay" }
        if seconds < 60 { return "\(seconds) seconds" }
        if seconds == 60 { return "1 minute" }
        if seconds % 60 == 0 { return "\(seconds / 60) minutes" }
        return "\(seconds) seconds"
    }

    enum CodingKeys: String, CodingKey {
        case exitAllowanceSec = "exit_allowance_sec"
        case prealarmHomeSec = "prealarm_home_sec"
        case prealarmAwaySec = "prealarm_away_sec"
        case armingRequiresAuth = "arming_requires_auth"
        case motionDetectionEnabled = "motion_detection_enabled"
        case petRejectionEnabled = "pet_rejection_enabled"
        case bypassFeatureEnabled = "bypass_feature_enabled"
        case homeMotionEnabled = "home_motion_enabled"
        case awayMotionEnabled = "away_motion_enabled"
        case homeGlassBreakEnabled = "home_glass_break_enabled"
        case awayGlassBreakEnabled = "away_glass_break_enabled"
        case microphoneEnabled = "microphone_enabled"
        case whereId = "where_id"
        case guardRoom = "guard_room"
        case guardLabel = "guard_label"
    }

    public init(
        exitAllowanceSec: Int = 60,
        prealarmHomeSec: Int = 30,
        prealarmAwaySec: Int = 30,
        armingRequiresAuth: Bool = false,
        motionDetectionEnabled: Bool = true,
        petRejectionEnabled: Bool = false,
        bypassFeatureEnabled: Bool = true,
        homeMotionEnabled: Bool = false,
        awayMotionEnabled: Bool = true,
        homeGlassBreakEnabled: Bool = false,
        awayGlassBreakEnabled: Bool = true,
        microphoneEnabled: Bool = true,
        whereId: Int? = nil,
        guardRoom: String = "",
        guardLabel: String = "Nest Guard"
    ) {
        self.exitAllowanceSec = exitAllowanceSec
        self.prealarmHomeSec = prealarmHomeSec
        self.prealarmAwaySec = prealarmAwaySec
        self.armingRequiresAuth = armingRequiresAuth
        self.motionDetectionEnabled = motionDetectionEnabled
        self.petRejectionEnabled = petRejectionEnabled
        self.bypassFeatureEnabled = bypassFeatureEnabled
        self.homeMotionEnabled = homeMotionEnabled
        self.awayMotionEnabled = awayMotionEnabled
        self.homeGlassBreakEnabled = homeGlassBreakEnabled
        self.awayGlassBreakEnabled = awayGlassBreakEnabled
        self.microphoneEnabled = microphoneEnabled
        self.whereId = whereId
        self.guardRoom = guardRoom
        self.guardLabel = guardLabel
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        exitAllowanceSec = try c.decodeIfPresent(Int.self, forKey: .exitAllowanceSec) ?? 60
        prealarmHomeSec = try c.decodeIfPresent(Int.self, forKey: .prealarmHomeSec) ?? 30
        prealarmAwaySec = try c.decodeIfPresent(Int.self, forKey: .prealarmAwaySec) ?? 30
        armingRequiresAuth = try c.decodeIfPresent(Bool.self, forKey: .armingRequiresAuth) ?? false
        motionDetectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .motionDetectionEnabled) ?? true
        petRejectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .petRejectionEnabled) ?? false
        bypassFeatureEnabled = try c.decodeIfPresent(Bool.self, forKey: .bypassFeatureEnabled) ?? true
        homeMotionEnabled = try c.decodeIfPresent(Bool.self, forKey: .homeMotionEnabled) ?? false
        awayMotionEnabled = try c.decodeIfPresent(Bool.self, forKey: .awayMotionEnabled) ?? true
        homeGlassBreakEnabled = try c.decodeIfPresent(Bool.self, forKey: .homeGlassBreakEnabled) ?? false
        awayGlassBreakEnabled = try c.decodeIfPresent(Bool.self, forKey: .awayGlassBreakEnabled) ?? true
        microphoneEnabled = try c.decodeIfPresent(Bool.self, forKey: .microphoneEnabled) ?? true
        whereId = try c.decodeIfPresent(Int.self, forKey: .whereId)
        guardRoom = try c.decodeIfPresent(String.self, forKey: .guardRoom) ?? ""
        guardLabel = try c.decodeIfPresent(String.self, forKey: .guardLabel) ?? "Nest Guard"
    }
}

public struct PredefinedRoom: Identifiable, Hashable, Sendable {
    public let id: Int
    public let name: String

    public init(id: Int, name: String) {
        self.id = id
        self.name = name
    }

    public static let all: [PredefinedRoom] = [
        PredefinedRoom(id: 0, name: "Entryway"),
        PredefinedRoom(id: 1, name: "Basement"),
        PredefinedRoom(id: 2, name: "Hallway"),
        PredefinedRoom(id: 3, name: "Den"),
        PredefinedRoom(id: 4, name: "Attic"),
        PredefinedRoom(id: 5, name: "Master Bedroom"),
        PredefinedRoom(id: 6, name: "Downstairs"),
        PredefinedRoom(id: 7, name: "Garage"),
        PredefinedRoom(id: 8, name: "Kids Room"),
        PredefinedRoom(id: 9, name: "Bathroom"),
        PredefinedRoom(id: 10, name: "Kitchen"),
        PredefinedRoom(id: 11, name: "Family Room"),
        PredefinedRoom(id: 12, name: "Living Room"),
        PredefinedRoom(id: 13, name: "Bedroom"),
        PredefinedRoom(id: 14, name: "Office"),
        PredefinedRoom(id: 15, name: "Upstairs"),
        PredefinedRoom(id: 16, name: "Dining Room"),
        PredefinedRoom(id: 22, name: "Shed"),
    ]

    public static let customRoomTag = -1

    public static func name(for id: Int?) -> String? {
        guard let id else { return nil }
        return all.first(where: { $0.id == id })?.name
    }

    public static func id(forName name: String?) -> Int? {
        guard let cleaned = name?.trimmingCharacters(in: .whitespacesAndNewlines), !cleaned.isEmpty else {
            return nil
        }
        return all.first(where: { $0.name.caseInsensitiveCompare(cleaned) == .orderedSame })?.id
    }

    public static func resolvePickerSelection(whereId: Int, whereLabel: String) -> Int {
        let cleaned = whereLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        if let matched = id(forName: cleaned) {
            return matched
        }
        if !cleaned.isEmpty {
            return customRoomTag
        }
        if name(for: whereId) != nil {
            return whereId
        }
        return 0
    }
}

public struct SubscriptionInfo: Codable, Equatable, Sendable {
    public var fresh: Bool
    public var ageSeconds: Double?
    public var counterSubConfirmed: Bool
    public var notifyCount: Int
    public var keepaliveCount: Int
    public var lastNotifyUtc: String?
    public var lastKeepaliveUtc: String?
    public var timeoutSec: Int?
    public var keyId: String?
    public var serviceEndpointId: String?

    enum CodingKeys: String, CodingKey {
        case fresh
        case ageSeconds = "age_seconds"
        case counterSubConfirmed = "counter_sub_confirmed"
        case notifyCount = "notify_count"
        case keepaliveCount = "keepalive_count"
        case lastNotifyUtc = "last_notify_utc"
        case lastKeepaliveUtc = "last_keepalive_utc"
        case timeoutSec = "timeout_sec"
        case keyId = "key_id"
        case serviceEndpointId = "service_endpoint_id"
    }

    public init(
        fresh: Bool = false,
        ageSeconds: Double? = nil,
        counterSubConfirmed: Bool = false,
        notifyCount: Int = 0,
        keepaliveCount: Int = 0,
        lastNotifyUtc: String? = nil,
        lastKeepaliveUtc: String? = nil,
        timeoutSec: Int? = nil,
        keyId: String? = nil,
        serviceEndpointId: String? = nil
    ) {
        self.fresh = fresh
        self.ageSeconds = ageSeconds
        self.counterSubConfirmed = counterSubConfirmed
        self.notifyCount = notifyCount
        self.keepaliveCount = keepaliveCount
        self.lastNotifyUtc = lastNotifyUtc
        self.lastKeepaliveUtc = lastKeepaliveUtc
        self.timeoutSec = timeoutSec
        self.keyId = keyId
        self.serviceEndpointId = serviceEndpointId
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        fresh = try c.decodeIfPresent(Bool.self, forKey: .fresh) ?? false
        ageSeconds = try c.decodeIfPresent(Double.self, forKey: .ageSeconds)
        counterSubConfirmed = try c.decodeIfPresent(Bool.self, forKey: .counterSubConfirmed) ?? false
        notifyCount = try c.decodeIfPresent(Int.self, forKey: .notifyCount) ?? 0
        keepaliveCount = try c.decodeIfPresent(Int.self, forKey: .keepaliveCount) ?? 0
        lastNotifyUtc = try c.decodeIfPresent(String.self, forKey: .lastNotifyUtc)
        lastKeepaliveUtc = try c.decodeIfPresent(String.self, forKey: .lastKeepaliveUtc)
        timeoutSec = try c.decodeIfPresent(Int.self, forKey: .timeoutSec)
        keyId = try c.decodeIfPresent(String.self, forKey: .keyId)
        serviceEndpointId = try c.decodeIfPresent(String.self, forKey: .serviceEndpointId)
    }
}

public struct GuardSettingsSummary: Codable, Equatable, Sendable {
    public var timezoneName: String
    public var utcOffsetMinutes: Int
    public var guardRoom: String
    public var guardLabel: String
    public var userCount: Int

    enum CodingKeys: String, CodingKey {
        case timezoneName = "timezone_name"
        case utcOffsetMinutes = "utc_offset_minutes"
        case guardRoom = "guard_room"
        case guardLabel = "guard_label"
        case userCount = "user_count"
    }

    public init(
        timezoneName: String = "UTC",
        utcOffsetMinutes: Int = 0,
        guardRoom: String = "",
        guardLabel: String = "Nest Guard",
        userCount: Int = 1
    ) {
        self.timezoneName = timezoneName
        self.utcOffsetMinutes = utcOffsetMinutes
        self.guardRoom = guardRoom
        self.guardLabel = guardLabel
        self.userCount = userCount
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        timezoneName = try c.decodeIfPresent(String.self, forKey: .timezoneName) ?? "UTC"
        utcOffsetMinutes = try c.decodeIfPresent(Int.self, forKey: .utcOffsetMinutes) ?? 0
        guardRoom = try c.decodeIfPresent(String.self, forKey: .guardRoom) ?? ""
        guardLabel = try c.decodeIfPresent(String.self, forKey: .guardLabel) ?? "Nest Guard"
        userCount = try c.decodeIfPresent(Int.self, forKey: .userCount) ?? 1
    }
}

public enum DetectPlacement: String, CaseIterable, Codable, Sendable, Identifiable {
    case door = "DOOR"
    case window = "WINDOW"
    case wall = "WALL"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .door: return "Door"
        case .window: return "Window"
        case .wall: return "Wall (Motion Only)"
        }
    }
    public var majorType: Int {
        switch self {
        case .door: return 1
        case .window: return 2
        case .wall: return 3
        }
    }
    public var defaultMinor: Int {
        switch self {
        case .door: return 2
        case .window, .wall: return 1
        }
    }

    public static func fromWire(_ value: String?) -> DetectPlacement {
        guard let value, let parsed = DetectPlacement(rawValue: value.uppercased()) else { return .door }
        return parsed
    }
}

public enum DetectPathlight: String, CaseIterable, Codable, Sendable, Identifiable {
    case off = "OFF"
    case low = "LOW"
    case medium = "MEDIUM"
    case high = "HIGH"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .off: return "Off"
        case .low: return "Low"
        case .medium: return "Medium"
        case .high: return "High"
        }
    }

    public static func fromWire(_ value: String?) -> DetectPathlight {
        guard let value, let parsed = DetectPathlight(rawValue: value.uppercased()) else { return .low }
        return parsed
    }
}

public enum DetectChime: String, CaseIterable, Codable, Sendable, Identifiable {
    case off = "OFF"
    case single = "SINGLE"
    case double = "DOUBLE"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .off: return "Off"
        case .single: return "Single"
        case .double: return "Double"
        }
    }

    public static func fromWire(_ value: String?) -> DetectChime {
        guard let value, let parsed = DetectChime(rawValue: value.uppercased()) else { return .single }
        return parsed
    }
}

public struct DetectSensor: Codable, Equatable, Sendable, Identifiable {
    public var id: String { nodeId }
    public var nodeId: String
    public var placement: String
    public var majorFixtureType: Int
    public var minorFixtureType: Int
    public var whereId: Int
    public var whereLabel: String
    public var fixtureLabel: String
    public var quietOpenEnabled: Bool
    public var pathlightBrightness: Int
    public var pathlightMode: String
    public var chimeSound: Int
    public var chimeMode: String
    public var motionEnabled: Bool
    public var homeEnabled: Bool
    public var awayEnabled: Bool
    public var online: Bool
    public var paired: Bool
    public var openCloseState: String
    public var tamperState: String
    public var motionDetected: Bool
    public var lastMotionUtc: String?
    public var batteryStatus: String
    public var batteryHealth: String
    public var batteryDegraded: Bool
    public var batteryHealthReason: String?
    public var batteryVoltageV: Double?
    public var batteryTempCompV: Double?
    public var batteryResistanceOhm: Double?
    public var batteryTemperatureC: Double?
    public var batteryMeasuredUtc: String?
    public var buttonState: String
    public var buttonPresses: Int
    public var serialNumber: String?
    public var swVersion: String?
    public var hwRevision: Int?
    public var lastSeenUtc: String?
    public var counterSubConfirmed: Bool
    public var settingsAckCode: String?

    enum CodingKeys: String, CodingKey {
        case nodeId = "node_id"
        case placement
        case majorFixtureType = "major_fixture_type"
        case minorFixtureType = "minor_fixture_type"
        case whereId = "where_id"
        case whereLabel = "where_label"
        case fixtureLabel = "fixture_label"
        case quietOpenEnabled = "quiet_open_enabled"
        case pathlightBrightness = "pathlight_brightness"
        case pathlightMode = "pathlight_mode"
        case chimeSound = "chime_sound"
        case chimeMode = "chime_mode"
        case motionEnabled = "motion_enabled"
        case homeEnabled = "home_enabled"
        case awayEnabled = "away_enabled"
        case online, paired
        case openCloseState = "open_close_state"
        case tamperState = "tamper_state"
        case motionDetected = "motion_detected"
        case lastMotionUtc = "last_motion_utc"
        case batteryStatus = "battery_status"
        case batteryHealth = "battery_health"
        case batteryDegraded = "battery_degraded"
        case batteryHealthReason = "battery_health_reason"
        case batteryVoltageV = "battery_voltage_v"
        case batteryTempCompV = "battery_temp_comp_v"
        case batteryResistanceOhm = "battery_resistance_ohm"
        case batteryTemperatureC = "battery_temperature_c"
        case batteryMeasuredUtc = "battery_measured_utc"
        case buttonState = "button_state"
        case buttonPresses = "button_presses"
        case serialNumber = "serial_number"
        case swVersion = "sw_version"
        case hwRevision = "hw_revision"
        case lastSeenUtc = "last_seen_utc"
        case counterSubConfirmed = "counter_sub_confirmed"
        case settingsAckCode = "settings_ack_code"
    }

    public var placementEnum: DetectPlacement { DetectPlacement.fromWire(placement) }
    public var pathlightEnum: DetectPathlight { DetectPathlight.fromWire(pathlightMode) }
    public var chimeEnum: DetectChime { DetectChime.fromWire(chimeMode) }

    public var effectiveBatteryHealth: String {
        if !batteryHealth.isEmpty && batteryHealth.uppercased() != "OK" {
            return batteryHealth.uppercased()
        }
        if batteryDegraded { return "DEGRADED" }
        if !batteryStatus.isEmpty && batteryStatus.uppercased() != "OK" {
            return batteryStatus.uppercased()
        }
        return "OK"
    }

    public var hasBatteryIssue: Bool { effectiveBatteryHealth != "OK" }
    public var isOpen: Bool { placementEnum != .wall && openCloseState.uppercased() == "OPEN" }

    public init(
        nodeId: String = "",
        placement: String = "DOOR",
        majorFixtureType: Int = 1,
        minorFixtureType: Int = 2,
        whereId: Int = 0,
        whereLabel: String = "Entryway",
        fixtureLabel: String = "Door Sensor",
        quietOpenEnabled: Bool = true,
        pathlightBrightness: Int = 2,
        pathlightMode: String = "LOW",
        chimeSound: Int = 1,
        chimeMode: String = "SINGLE",
        motionEnabled: Bool = true,
        homeEnabled: Bool = true,
        awayEnabled: Bool = true,
        online: Bool = false,
        paired: Bool = true,
        openCloseState: String = "UNKNOWN",
        tamperState: String = "CLEAR",
        motionDetected: Bool = false,
        lastMotionUtc: String? = nil,
        batteryStatus: String = "OK",
        batteryHealth: String = "OK",
        batteryDegraded: Bool = false,
        batteryHealthReason: String? = nil,
        batteryVoltageV: Double? = nil,
        batteryTempCompV: Double? = nil,
        batteryResistanceOhm: Double? = nil,
        batteryTemperatureC: Double? = nil,
        batteryMeasuredUtc: String? = nil,
        buttonState: String = "UP",
        buttonPresses: Int = 0,
        serialNumber: String? = nil,
        swVersion: String? = nil,
        hwRevision: Int? = nil,
        lastSeenUtc: String? = nil,
        counterSubConfirmed: Bool = false,
        settingsAckCode: String? = nil
    ) {
        self.nodeId = nodeId
        self.placement = placement
        self.majorFixtureType = majorFixtureType
        self.minorFixtureType = minorFixtureType
        self.whereId = whereId
        self.whereLabel = whereLabel
        self.fixtureLabel = fixtureLabel
        self.quietOpenEnabled = quietOpenEnabled
        self.pathlightBrightness = pathlightBrightness
        self.pathlightMode = pathlightMode
        self.chimeSound = chimeSound
        self.chimeMode = chimeMode
        self.motionEnabled = motionEnabled
        self.homeEnabled = homeEnabled
        self.awayEnabled = awayEnabled
        self.online = online
        self.paired = paired
        self.openCloseState = openCloseState
        self.tamperState = tamperState
        self.motionDetected = motionDetected
        self.lastMotionUtc = lastMotionUtc
        self.batteryStatus = batteryStatus
        self.batteryHealth = batteryHealth
        self.batteryDegraded = batteryDegraded
        self.batteryHealthReason = batteryHealthReason
        self.batteryVoltageV = batteryVoltageV
        self.batteryTempCompV = batteryTempCompV
        self.batteryResistanceOhm = batteryResistanceOhm
        self.batteryTemperatureC = batteryTemperatureC
        self.batteryMeasuredUtc = batteryMeasuredUtc
        self.buttonState = buttonState
        self.buttonPresses = buttonPresses
        self.serialNumber = serialNumber
        self.swVersion = swVersion
        self.hwRevision = hwRevision
        self.lastSeenUtc = lastSeenUtc
        self.counterSubConfirmed = counterSubConfirmed
        self.settingsAckCode = settingsAckCode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId) ?? ""
        placement = try c.decodeIfPresent(String.self, forKey: .placement) ?? "DOOR"
        majorFixtureType = try c.decodeIfPresent(Int.self, forKey: .majorFixtureType) ?? 1
        minorFixtureType = try c.decodeIfPresent(Int.self, forKey: .minorFixtureType) ?? 2
        whereId = try c.decodeIfPresent(Int.self, forKey: .whereId) ?? 0
        whereLabel = try c.decodeIfPresent(String.self, forKey: .whereLabel) ?? "Entryway"
        fixtureLabel = try c.decodeIfPresent(String.self, forKey: .fixtureLabel) ?? "Door Sensor"
        quietOpenEnabled = try c.decodeIfPresent(Bool.self, forKey: .quietOpenEnabled) ?? true
        pathlightBrightness = try c.decodeIfPresent(Int.self, forKey: .pathlightBrightness) ?? 2
        pathlightMode = try c.decodeIfPresent(String.self, forKey: .pathlightMode) ?? "LOW"
        chimeSound = try c.decodeIfPresent(Int.self, forKey: .chimeSound) ?? 1
        chimeMode = try c.decodeIfPresent(String.self, forKey: .chimeMode) ?? "SINGLE"
        motionEnabled = try c.decodeIfPresent(Bool.self, forKey: .motionEnabled) ?? true
        homeEnabled = try c.decodeIfPresent(Bool.self, forKey: .homeEnabled) ?? true
        awayEnabled = try c.decodeIfPresent(Bool.self, forKey: .awayEnabled) ?? true
        online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        paired = try c.decodeIfPresent(Bool.self, forKey: .paired) ?? true
        openCloseState = try c.decodeIfPresent(String.self, forKey: .openCloseState) ?? "UNKNOWN"
        tamperState = try c.decodeIfPresent(String.self, forKey: .tamperState) ?? "CLEAR"
        motionDetected = try c.decodeIfPresent(Bool.self, forKey: .motionDetected) ?? false
        lastMotionUtc = try c.decodeIfPresent(String.self, forKey: .lastMotionUtc)
        batteryStatus = try c.decodeIfPresent(String.self, forKey: .batteryStatus) ?? "OK"
        batteryHealth = try c.decodeIfPresent(String.self, forKey: .batteryHealth) ?? "OK"
        batteryDegraded = try c.decodeIfPresent(Bool.self, forKey: .batteryDegraded) ?? false
        batteryHealthReason = try c.decodeIfPresent(String.self, forKey: .batteryHealthReason)
        batteryVoltageV = try c.decodeIfPresent(Double.self, forKey: .batteryVoltageV)
        batteryTempCompV = try c.decodeIfPresent(Double.self, forKey: .batteryTempCompV)
        batteryResistanceOhm = try c.decodeIfPresent(Double.self, forKey: .batteryResistanceOhm)
        batteryTemperatureC = try c.decodeIfPresent(Double.self, forKey: .batteryTemperatureC)
        batteryMeasuredUtc = try c.decodeIfPresent(String.self, forKey: .batteryMeasuredUtc)
        buttonState = try c.decodeIfPresent(String.self, forKey: .buttonState) ?? "UP"
        buttonPresses = try c.decodeIfPresent(Int.self, forKey: .buttonPresses) ?? 0
        serialNumber = try c.decodeIfPresent(String.self, forKey: .serialNumber)
        swVersion = try c.decodeIfPresent(String.self, forKey: .swVersion)
        hwRevision = try c.decodeIfPresent(Int.self, forKey: .hwRevision)
        lastSeenUtc = try c.decodeIfPresent(String.self, forKey: .lastSeenUtc)
        counterSubConfirmed = try c.decodeIfPresent(Bool.self, forKey: .counterSubConfirmed) ?? false
        settingsAckCode = try c.decodeIfPresent(String.self, forKey: .settingsAckCode)
    }
}

public struct DetectSettingsUpdate: Codable, Sendable {
    public var placement: String?
    public var majorFixtureType: Int?
    public var minorFixtureType: Int?
    public var whereId: Int?
    public var whereLabel: String?
    public var fixtureLabel: String?
    public var quietOpenEnabled: Bool?
    public var pathlightMode: String?
    public var chimeMode: String?
    public var motionEnabled: Bool?
    public var homeEnabled: Bool?
    public var awayEnabled: Bool?

    enum CodingKeys: String, CodingKey {
        case placement
        case majorFixtureType = "major_fixture_type"
        case minorFixtureType = "minor_fixture_type"
        case whereId = "where_id"
        case whereLabel = "where_label"
        case fixtureLabel = "fixture_label"
        case quietOpenEnabled = "quiet_open_enabled"
        case pathlightMode = "pathlight_mode"
        case chimeMode = "chime_mode"
        case motionEnabled = "motion_enabled"
        case homeEnabled = "home_enabled"
        case awayEnabled = "away_enabled"
    }

    public init(
        placement: String? = nil,
        majorFixtureType: Int? = nil,
        minorFixtureType: Int? = nil,
        whereId: Int? = nil,
        whereLabel: String? = nil,
        fixtureLabel: String? = nil,
        quietOpenEnabled: Bool? = nil,
        pathlightMode: String? = nil,
        chimeMode: String? = nil,
        motionEnabled: Bool? = nil,
        homeEnabled: Bool? = nil,
        awayEnabled: Bool? = nil
    ) {
        self.placement = placement
        self.majorFixtureType = majorFixtureType
        self.minorFixtureType = minorFixtureType
        self.whereId = whereId
        self.whereLabel = whereLabel
        self.fixtureLabel = fixtureLabel
        self.quietOpenEnabled = quietOpenEnabled
        self.pathlightMode = pathlightMode
        self.chimeMode = chimeMode
        self.motionEnabled = motionEnabled
        self.homeEnabled = homeEnabled
        self.awayEnabled = awayEnabled
    }
}

public struct GuardStatus: Codable, Equatable, Sendable {
    public var online: Bool
    public var armModeRaw: String
    public var armStateRaw: String
    public var alarmStateRaw: String
    public var panicStateRaw: String
    public var installationMode: String
    public var combinedAlarmStateRaw: String
    public var activeDisturbances: [ActiveDisturbance]
    public var exitAllowanceSec: Int
    public var expectedArmTimeMs: Int64?
    public var prealarmDurationSec: Int
    public var prealarmEndTimeMs: Int64?
    public var triggerSummary: String?
    public var tamperState: String
    public var ambientMotionDetected: Bool
    public var blockingIssues: [BlockingIssue]
    public var healthAlerts: [HealthAlert]
    public var healthBadgeRaw: String
    public var remoteControlSupported: Bool
    public var power: GuardPower
    public var device: GuardDeviceInfo
    public var subscription: SubscriptionInfo
    public var settings: GuardSettingsSummary
    public var guardOptions: GuardHardwareOptions
    public var detects: [DetectSensor]
    public var serverTsUtc: String

    enum CodingKeys: String, CodingKey {
        case online
        case armModeRaw = "arm_mode"
        case armStateRaw = "arm_state"
        case alarmStateRaw = "alarm_state"
        case panicStateRaw = "panic_state"
        case installationMode = "installation_mode"
        case combinedAlarmStateRaw = "combined_alarm_state"
        case activeDisturbances = "active_disturbances"
        case exitAllowanceSec = "exit_allowance_sec"
        case expectedArmTimeMs = "expected_arm_time_ms"
        case prealarmDurationSec = "prealarm_duration_sec"
        case prealarmEndTimeMs = "prealarm_end_time_ms"
        case triggerSummary = "trigger_summary"
        case tamperState = "tamper_state"
        case ambientMotionDetected = "ambient_motion_detected"
        case blockingIssues = "blocking_issues"
        case healthAlerts = "health_alerts"
        case healthBadgeRaw = "health_badge"
        case remoteControlSupported = "remote_control_supported"
        case power, device, subscription, settings
        case guardOptions = "guard_options"
        case detects
        case serverTsUtc = "server_ts_utc"
    }

    public var armMode: ArmMode { ArmMode.fromWire(armModeRaw) }
    public var armState: ArmState { ArmState.fromWire(armStateRaw) }
    public var alarmState: AlarmState { AlarmState.fromWire(alarmStateRaw) }
    public var panicState: AlarmState { AlarmState.fromWire(panicStateRaw) }
    public var effectiveAlarmState: AlarmState {
        if !combinedAlarmStateRaw.isEmpty {
            return AlarmState.fromWire(combinedAlarmStateRaw)
        }
        return panicState.urgency > alarmState.urgency ? panicState : alarmState
    }

    public var healthBadge: HealthBadge? {
        if let badge = HealthBadge.fromWire(healthBadgeRaw) { return badge }
        if !online { return .offline }
        if effectiveAlarmState == .alarming { return .alarm }
        if effectiveAlarmState == .prealarming { return .prealarm }
        if !power.acPresent { return .powerOut }
        if !blockingIssues.isEmpty || tamperState == "TAMPERED" || ["LOW", "VERY_LOW"].contains(power.batteryHealth) {
            return .issue
        }
        return nil
    }

    public init(
        online: Bool = false,
        armModeRaw: String = "DISARMED",
        armStateRaw: String = "DISARMED",
        alarmStateRaw: String = "NOT_ALARMING",
        panicStateRaw: String = "NOT_ALARMING",
        installationMode: String = "IDLE",
        combinedAlarmStateRaw: String = "",
        activeDisturbances: [ActiveDisturbance] = [],
        exitAllowanceSec: Int = 60,
        expectedArmTimeMs: Int64? = nil,
        prealarmDurationSec: Int = 30,
        prealarmEndTimeMs: Int64? = nil,
        triggerSummary: String? = nil,
        tamperState: String = "CLEAR",
        ambientMotionDetected: Bool = false,
        blockingIssues: [BlockingIssue] = [],
        healthAlerts: [HealthAlert] = [],
        healthBadgeRaw: String = "",
        remoteControlSupported: Bool = true,
        power: GuardPower = GuardPower(),
        device: GuardDeviceInfo = GuardDeviceInfo(),
        subscription: SubscriptionInfo = SubscriptionInfo(),
        settings: GuardSettingsSummary = GuardSettingsSummary(),
        guardOptions: GuardHardwareOptions = GuardHardwareOptions(),
        detects: [DetectSensor] = [],
        serverTsUtc: String = ""
    ) {
        self.online = online
        self.armModeRaw = armModeRaw
        self.armStateRaw = armStateRaw
        self.alarmStateRaw = alarmStateRaw
        self.panicStateRaw = panicStateRaw
        self.installationMode = installationMode
        self.combinedAlarmStateRaw = combinedAlarmStateRaw
        self.activeDisturbances = activeDisturbances
        self.exitAllowanceSec = exitAllowanceSec
        self.expectedArmTimeMs = expectedArmTimeMs
        self.prealarmDurationSec = prealarmDurationSec
        self.prealarmEndTimeMs = prealarmEndTimeMs
        self.triggerSummary = triggerSummary
        self.tamperState = tamperState
        self.ambientMotionDetected = ambientMotionDetected
        self.blockingIssues = blockingIssues
        self.healthAlerts = healthAlerts
        self.healthBadgeRaw = healthBadgeRaw
        self.remoteControlSupported = remoteControlSupported
        self.power = power
        self.device = device
        self.subscription = subscription
        self.settings = settings
        self.guardOptions = guardOptions
        self.detects = detects
        self.serverTsUtc = serverTsUtc
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        armModeRaw = try c.decodeIfPresent(String.self, forKey: .armModeRaw) ?? "DISARMED"
        armStateRaw = try c.decodeIfPresent(String.self, forKey: .armStateRaw) ?? "DISARMED"
        alarmStateRaw = try c.decodeIfPresent(String.self, forKey: .alarmStateRaw) ?? "NOT_ALARMING"
        panicStateRaw = try c.decodeIfPresent(String.self, forKey: .panicStateRaw) ?? "NOT_ALARMING"
        installationMode = try c.decodeIfPresent(String.self, forKey: .installationMode) ?? "IDLE"
        combinedAlarmStateRaw = try c.decodeIfPresent(String.self, forKey: .combinedAlarmStateRaw) ?? ""
        activeDisturbances = try c.decodeIfPresent([ActiveDisturbance].self, forKey: .activeDisturbances) ?? []
        exitAllowanceSec = try c.decodeIfPresent(Int.self, forKey: .exitAllowanceSec) ?? 60
        expectedArmTimeMs = try c.decodeIfPresent(Int64.self, forKey: .expectedArmTimeMs)
        prealarmDurationSec = try c.decodeIfPresent(Int.self, forKey: .prealarmDurationSec) ?? 30
        prealarmEndTimeMs = try c.decodeIfPresent(Int64.self, forKey: .prealarmEndTimeMs)
        triggerSummary = try c.decodeIfPresent(String.self, forKey: .triggerSummary)
        tamperState = try c.decodeIfPresent(String.self, forKey: .tamperState) ?? "CLEAR"
        ambientMotionDetected = try c.decodeIfPresent(Bool.self, forKey: .ambientMotionDetected) ?? false
        blockingIssues = try c.decodeIfPresent([BlockingIssue].self, forKey: .blockingIssues) ?? []
        healthAlerts = try c.decodeIfPresent([HealthAlert].self, forKey: .healthAlerts) ?? []
        healthBadgeRaw = try c.decodeIfPresent(String.self, forKey: .healthBadgeRaw) ?? ""
        remoteControlSupported = try c.decodeIfPresent(Bool.self, forKey: .remoteControlSupported) ?? true
        power = try c.decodeIfPresent(GuardPower.self, forKey: .power) ?? GuardPower()
        device = try c.decodeIfPresent(GuardDeviceInfo.self, forKey: .device) ?? GuardDeviceInfo()
        subscription = try c.decodeIfPresent(SubscriptionInfo.self, forKey: .subscription) ?? SubscriptionInfo()
        settings = try c.decodeIfPresent(GuardSettingsSummary.self, forKey: .settings) ?? GuardSettingsSummary()
        guardOptions = try c.decodeIfPresent(GuardHardwareOptions.self, forKey: .guardOptions) ?? GuardHardwareOptions()
        detects = try c.decodeIfPresent([DetectSensor].self, forKey: .detects) ?? []
        serverTsUtc = try c.decodeIfPresent(String.self, forKey: .serverTsUtc) ?? ""
    }
}

public struct GuardEvent: Codable, Equatable, Sendable, Identifiable {
    public var id: Int64
    public var tsMs: Int64
    public var tsUtc: String
    public var profileId: String
    public var kind: String
    public var title: String
    public var subtitle: String
    public var actor: String
    public var severity: String
    public var deviceId: String
    public var deviceName: String

    enum CodingKeys: String, CodingKey {
        case id
        case tsMs = "ts_ms"
        case tsUtc = "ts_utc"
        case profileId = "profile_id"
        case kind, title, subtitle, actor, severity
        case deviceId = "device_id"
        case deviceName = "device_name"
    }

    public init(
        id: Int64 = 0,
        tsMs: Int64 = 0,
        tsUtc: String = "",
        profileId: String = "",
        kind: String = "",
        title: String = "",
        subtitle: String = "",
        actor: String = "",
        severity: String = "info",
        deviceId: String = "",
        deviceName: String = ""
    ) {
        self.id = id
        self.tsMs = tsMs
        self.tsUtc = tsUtc
        self.profileId = profileId
        self.kind = kind
        self.title = title
        self.subtitle = subtitle
        self.actor = actor
        self.severity = severity
        self.deviceId = deviceId
        self.deviceName = deviceName
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(Int64.self, forKey: .id) ?? 0
        tsMs = try c.decodeIfPresent(Int64.self, forKey: .tsMs) ?? 0
        tsUtc = try c.decodeIfPresent(String.self, forKey: .tsUtc) ?? ""
        profileId = try c.decodeIfPresent(String.self, forKey: .profileId) ?? ""
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? ""
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        subtitle = try c.decodeIfPresent(String.self, forKey: .subtitle) ?? ""
        actor = try c.decodeIfPresent(String.self, forKey: .actor) ?? ""
        severity = try c.decodeIfPresent(String.self, forKey: .severity) ?? "info"
        deviceId = try c.decodeIfPresent(String.self, forKey: .deviceId) ?? ""
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName) ?? ""
    }
}

public struct UserSchedule: Codable, Equatable, Sendable {
    public var mode: String
    public var days: [Int]
    public var startMin: Int
    public var endMin: Int
    public var startDate: String?
    public var endDate: String?

    enum CodingKeys: String, CodingKey {
        case mode, days
        case startMin = "start_min"
        case endMin = "end_min"
        case startDate = "start_date"
        case endDate = "end_date"
    }

    public init(
        mode: String = "always",
        days: [Int] = [1, 2, 3, 4, 5, 6, 7],
        startMin: Int = 540,
        endMin: Int = 1020,
        startDate: String? = nil,
        endDate: String? = nil
    ) {
        self.mode = mode
        self.days = days
        self.startMin = startMin
        self.endMin = endMin
        self.startDate = startDate
        self.endDate = endDate
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "always"
        days = try c.decodeIfPresent([Int].self, forKey: .days) ?? [1, 2, 3, 4, 5, 6, 7]
        startMin = try c.decodeIfPresent(Int.self, forKey: .startMin) ?? 540
        endMin = try c.decodeIfPresent(Int.self, forKey: .endMin) ?? 1020
        startDate = try c.decodeIfPresent(String.self, forKey: .startDate)
        endDate = try c.decodeIfPresent(String.self, forKey: .endDate)
    }
}

public struct GuardUser: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var dictKey: Int
    public var userId: String
    public var name: String
    public var role: String
    public var enabled: Bool
    public var pinLength: Int
    public var scheduleLabel: String
    public var scheduleActive: Bool
    public var schedule: UserSchedule

    enum CodingKeys: String, CodingKey {
        case id
        case dictKey = "dict_key"
        case userId = "user_id"
        case name, role, enabled
        case pinLength = "pin_length"
        case scheduleLabel = "schedule_label"
        case scheduleActive = "schedule_active"
        case schedule
    }

    public init(
        id: String,
        dictKey: Int = 1,
        userId: String = "",
        name: String,
        role: String = "resident",
        enabled: Bool = true,
        pinLength: Int = 4,
        scheduleLabel: String = "Always active",
        scheduleActive: Bool = true,
        schedule: UserSchedule = UserSchedule()
    ) {
        self.id = id
        self.dictKey = dictKey
        self.userId = userId
        self.name = name
        self.role = role
        self.enabled = enabled
        self.pinLength = pinLength
        self.scheduleLabel = scheduleLabel
        self.scheduleActive = scheduleActive
        self.schedule = schedule
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        dictKey = try c.decodeIfPresent(Int.self, forKey: .dictKey) ?? 1
        userId = try c.decodeIfPresent(String.self, forKey: .userId) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        role = try c.decodeIfPresent(String.self, forKey: .role) ?? "resident"
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        pinLength = try c.decodeIfPresent(Int.self, forKey: .pinLength) ?? 4
        scheduleLabel = try c.decodeIfPresent(String.self, forKey: .scheduleLabel) ?? "Always active"
        scheduleActive = try c.decodeIfPresent(Bool.self, forKey: .scheduleActive) ?? true
        schedule = try c.decodeIfPresent(UserSchedule.self, forKey: .schedule) ?? UserSchedule()
    }
}

public struct NfcTag: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var tokenId: String
    public var serial: String
    public var label: String
    public var userId: String
    public var personName: String
    public var enabled: Bool
    public var active: Bool
    public var addedUtc: String

    enum CodingKeys: String, CodingKey {
        case id
        case tokenId = "token_id"
        case serial, label
        case userId = "user_id"
        case personName = "person_name"
        case enabled, active
        case addedUtc = "added_utc"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        tokenId = try c.decodeIfPresent(String.self, forKey: .tokenId) ?? id
        serial = try c.decodeIfPresent(String.self, forKey: .serial) ?? ""
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? "Nest Tag"
        userId = try c.decodeIfPresent(String.self, forKey: .userId) ?? ""
        personName = try c.decodeIfPresent(String.self, forKey: .personName) ?? ""
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        active = try c.decodeIfPresent(Bool.self, forKey: .active) ?? true
        addedUtc = try c.decodeIfPresent(String.self, forKey: .addedUtc) ?? ""
    }
}

public struct EmergencyContact: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var phone: String

    public init(id: String = UUID().uuidString, name: String, phone: String) {
        self.id = id
        self.name = name
        self.phone = phone
    }
}

public struct AlarmPayload: Codable, Equatable, Sendable {
    public var level: String
    public var source: String
    public var prealarmDurationSec: Int
    public var armMode: String
    public var test: Bool

    enum CodingKeys: String, CodingKey {
        case level, source
        case prealarmDurationSec = "prealarm_duration_sec"
        case armMode = "arm_mode"
        case test
    }

    public init(
        level: String = "ALARMING",
        source: String = "Motion detected at Nest Guard",
        prealarmDurationSec: Int = 30,
        armMode: String = "AWAY_AND_GUARDING",
        test: Bool = false
    ) {
        self.level = level
        self.source = source
        self.prealarmDurationSec = prealarmDurationSec
        self.armMode = armMode
        self.test = test
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        level = try c.decodeIfPresent(String.self, forKey: .level) ?? "ALARMING"
        source = try c.decodeIfPresent(String.self, forKey: .source) ?? "Nest Guard"
        prealarmDurationSec = try c.decodeIfPresent(Int.self, forKey: .prealarmDurationSec) ?? 30
        armMode = try c.decodeIfPresent(String.self, forKey: .armMode) ?? "AWAY_AND_GUARDING"
        test = try c.decodeIfPresent(Bool.self, forKey: .test) ?? false
    }
}

public struct HealthResponse: Codable, Equatable, Sendable {
    public var ok: Bool
    public var guardConnected: Bool
    public var product: String

    enum CodingKeys: String, CodingKey {
        case ok
        case guardConnected = "guard_connected"
        case product
    }

    public init(ok: Bool = false, guardConnected: Bool = false, product: String = "Nest Guard (1st Generation)") {
        self.ok = ok
        self.guardConnected = guardConnected
        self.product = product
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        guardConnected = try c.decodeIfPresent(Bool.self, forKey: .guardConnected) ?? false
        product = try c.decodeIfPresent(String.self, forKey: .product) ?? "Nest Guard (1st Generation)"
    }
}

public struct CommandResult: Codable, Equatable, Sendable {
    public var id: String
    public var ok: Bool
    public var outcome: String
    public var detail: String
    public var actor: String?
    public var statusCode: String?
    public var blockingIssues: [BlockingIssue]
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case id, ok, outcome, detail, actor, error
        case statusCode = "status_code"
        case blockingIssues = "blocking_issues"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        outcome = try c.decodeIfPresent(String.self, forKey: .outcome) ?? ""
        detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? ""
        actor = try c.decodeIfPresent(String.self, forKey: .actor)
        statusCode = try c.decodeIfPresent(String.self, forKey: .statusCode)
        blockingIssues = try c.decodeIfPresent([BlockingIssue].self, forKey: .blockingIssues) ?? []
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct DetectPairResult: Codable, Equatable, Sendable {
    public var ok: Bool
    public var paired: Bool
    public var detect: DetectSensor?
    public var error: String?

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        paired = try c.decodeIfPresent(Bool.self, forKey: .paired) ?? false
        detect = try c.decodeIfPresent(DetectSensor.self, forKey: .detect)
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct HomeKitAccessorySummary: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(kind)-\(nodeId ?? name)" }
    public var kind: String
    public var nodeId: String?
    public var name: String
    public var placement: String?
    public var services: [String]

    enum CodingKeys: String, CodingKey {
        case kind
        case nodeId = "node_id"
        case name, placement, services
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "detect"
        nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        placement = try c.decodeIfPresent(String.self, forKey: .placement)
        services = try c.decodeIfPresent([String].self, forKey: .services) ?? []
    }
}

public struct HomeKitStatus: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var running: Bool
    public var hapAvailable: Bool
    public var paired: Bool
    public var allowDisarm: Bool
    public var bridgeName: String
    public var port: Int
    public var setupCode: String?
    public var setupId: String?
    public var setupUri: String?
    public var error: String?
    public var accessories: [HomeKitAccessorySummary]

    enum CodingKeys: String, CodingKey {
        case enabled, running, paired, port, error, accessories
        case hapAvailable = "hap_available"
        case allowDisarm = "allow_disarm"
        case bridgeName = "bridge_name"
        case setupCode = "setup_code"
        case setupId = "setup_id"
        case setupUri = "setup_uri"
    }

    public init(
        enabled: Bool = false,
        running: Bool = false,
        hapAvailable: Bool = false,
        paired: Bool = false,
        allowDisarm: Bool = true,
        bridgeName: String = "Nest Secure Bridge",
        port: Int = 51826,
        setupCode: String? = nil,
        setupId: String? = nil,
        setupUri: String? = nil,
        error: String? = nil,
        accessories: [HomeKitAccessorySummary] = []
    ) {
        self.enabled = enabled
        self.running = running
        self.hapAvailable = hapAvailable
        self.paired = paired
        self.allowDisarm = allowDisarm
        self.bridgeName = bridgeName
        self.port = port
        self.setupCode = setupCode
        self.setupId = setupId
        self.setupUri = setupUri
        self.error = error
        self.accessories = accessories
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        hapAvailable = try c.decodeIfPresent(Bool.self, forKey: .hapAvailable) ?? false
        paired = try c.decodeIfPresent(Bool.self, forKey: .paired) ?? false
        allowDisarm = try c.decodeIfPresent(Bool.self, forKey: .allowDisarm) ?? true
        bridgeName = try c.decodeIfPresent(String.self, forKey: .bridgeName) ?? "Nest Secure Bridge"
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 51826
        setupCode = try c.decodeIfPresent(String.self, forKey: .setupCode)
        setupId = try c.decodeIfPresent(String.self, forKey: .setupId)
        setupUri = try c.decodeIfPresent(String.self, forKey: .setupUri)
        error = try c.decodeIfPresent(String.self, forKey: .error)
        accessories = try c.decodeIfPresent([HomeKitAccessorySummary].self, forKey: .accessories) ?? []
    }
}

public struct DiagnosticCheck: Identifiable, Equatable, Sendable {
    public enum Status: String, Sendable { case pass, warn, fail }
    public let id = UUID()
    public let label: String
    public let detail: String
    public let status: Status

    public init(label: String, detail: String, status: Status) {
        self.label = label
        self.detail = detail
        self.status = status
    }
}

public struct ServerConfig: Equatable, Sendable {
    public var baseUrl: String
    public var apiToken: String
    public var homeName: String
    public var passcodeToArm: Bool
    public var preAlarmPhoneAlert: Bool
    public var powerAndOfflineAlerts: Bool
    public var emergencyContacts: [EmergencyContact]

    public var isConfigured: Bool {
        !baseUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !apiToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public init(
        baseUrl: String = "",
        apiToken: String = "",
        homeName: String = "Home",
        passcodeToArm: Bool = false,
        preAlarmPhoneAlert: Bool = true,
        powerAndOfflineAlerts: Bool = true,
        emergencyContacts: [EmergencyContact] = []
    ) {
        self.baseUrl = baseUrl
        self.apiToken = apiToken
        self.homeName = homeName
        self.passcodeToArm = passcodeToArm
        self.preAlarmPhoneAlert = preAlarmPhoneAlert
        self.powerAndOfflineAlerts = powerAndOfflineAlerts
        self.emergencyContacts = emergencyContacts
    }
}

public struct NestTagScanResult: Equatable, Sendable {
    public var deviceId: String?
    public var serial: String?
    public var publicKeyHex: String?
    public var challengeHex: String?
    public var signatureHex: String?
    public var error: String?

    public var isReady: Bool {
        error == nil &&
        !(deviceId ?? "").isEmpty &&
        !(publicKeyHex ?? "").isEmpty &&
        !(challengeHex ?? "").isEmpty &&
        !(signatureHex ?? "").isEmpty
    }

    public init(
        deviceId: String? = nil,
        serial: String? = nil,
        publicKeyHex: String? = nil,
        challengeHex: String? = nil,
        signatureHex: String? = nil,
        error: String? = nil
    ) {
        self.deviceId = deviceId
        self.serial = serial
        self.publicKeyHex = publicKeyHex
        self.challengeHex = challengeHex
        self.signatureHex = signatureHex
        self.error = error
    }
}
