import Foundation

public enum ServerURLPolicy {
    public static func isCGNATHost(_ value: String) -> Bool {
        var host = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let slash = host.firstIndex(of: "/") {
            host = String(host[..<slash])
        }
        if host.hasPrefix("[") {
            host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        } else if let colon = host.firstIndex(of: ":") {
            host = String(host[..<colon])
        }
        let parts = host.split(separator: ".")
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { Int($0) }
        guard octets.count == 4, octets.allSatisfy({ (0...255).contains($0) }) else { return false }
        return octets[0] == 100 && (64...127).contains(octets[1])
    }

    public static func isPrivateHost(_ value: String) -> Bool {
        var host = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let slash = host.firstIndex(of: "/") {
            host = String(host[..<slash])
        }
        if host.hasPrefix("[") {
            host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        } else if let colon = host.firstIndex(of: ":") {
            host = String(host[..<colon])
        }
        if host == "localhost" || host == "::1" || host.hasSuffix(".local") {
            return true
        }
        let parts = host.split(separator: ".")
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { Int($0) }
        guard octets.count == 4, octets.allSatisfy({ (0...255).contains($0) }) else { return false }
        return octets[0] == 10 ||
            octets[0] == 127 ||
            (octets[0] == 172 && (16...31).contains(octets[1])) ||
            (octets[0] == 192 && octets[1] == 168) ||
            (octets[0] == 100 && (64...127).contains(octets[1])) ||
            (octets[0] == 169 && octets[1] == 254)
    }

    public static func normalizeURL(_ raw: String) -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty else { return "" }
        let lower = trimmed.lowercased()
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            return trimmed
        }
        return isPrivateHost(trimmed) ? "http://\(trimmed)" : "https://\(trimmed)"
    }

    public static func isCleartextAllowed(_ url: String) -> Bool {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("https://") { return true }
        guard lower.hasPrefix("http://"), let parsed = URL(string: trimmed), let host = parsed.host else {
            return false
        }
        return !host.isEmpty && isPrivateHost(host)
    }
}

public struct PairingQRPayload: Equatable, Sendable {
    public let baseUrl: String
    public let apiToken: String
    public let homeName: String

    public init(baseUrl: String, apiToken: String, homeName: String = "Home") {
        self.baseUrl = baseUrl
        self.apiToken = apiToken
        self.homeName = homeName
    }
}

public enum PairingQRParseError: LocalizedError, Equatable, Sendable {
    case unrecognizedFormat
    case missingFields
    case cleartextNotAllowed

    public var errorDescription: String? {
        switch self {
        case .unrecognizedFormat:
            return "That QR code isn't a Nest Secure Resurrection pairing code."
        case .missingFields:
            return "The pairing QR code is missing a server address or access key."
        case .cleartextNotAllowed:
            return "HTTPS is required for non-local server addresses."
        }
    }
}

public enum PairingQRParser {
    /// Parse `nsr://connect?url=...&token=...&name=...` or JSON `{"url":"...","token":"...","name":"..."}`.
    public static func parse(_ raw: String) throws -> PairingQRPayload {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw PairingQRParseError.unrecognizedFormat }

        var rawUrl = ""
        var rawToken = ""
        var rawName = "Home"

        if trimmed.lowercased().hasPrefix("nsr://") {
            guard let comps = URLComponents(string: trimmed) else {
                throw PairingQRParseError.unrecognizedFormat
            }
            for item in comps.queryItems ?? [] {
                switch item.name.lowercased() {
                case "url", "server", "base_url": rawUrl = item.value ?? ""
                case "token", "key", "api_token": rawToken = item.value ?? ""
                case "name", "home", "home_name": rawName = item.value ?? "Home"
                default: break
                }
            }
        } else if trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            rawUrl = (obj["url"] as? String) ?? (obj["base_url"] as? String) ?? ""
            rawToken = (obj["token"] as? String) ?? (obj["api_token"] as? String) ?? ""
            rawName = (obj["name"] as? String) ?? (obj["home_name"] as? String) ?? "Home"
        } else {
            throw PairingQRParseError.unrecognizedFormat
        }

        let normalizedUrl = ServerURLPolicy.normalizeURL(rawUrl)
        let cleanToken = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanName = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedUrl.isEmpty, !cleanToken.isEmpty else {
            throw PairingQRParseError.missingFields
        }
        guard ServerURLPolicy.isCleartextAllowed(normalizedUrl) else {
            throw PairingQRParseError.cleartextNotAllowed
        }
        return PairingQRPayload(
            baseUrl: normalizedUrl,
            apiToken: cleanToken,
            homeName: cleanName.isEmpty ? "Home" : cleanName
        )
    }
}

public enum ScheduleFormatHelper {
    private static let dayNames: [Int: String] = [
        1: "Mon", 2: "Tue", 3: "Wed", 4: "Thu", 5: "Fri", 6: "Sat", 7: "Sun",
    ]

    public static func formatMinutes(_ minutes: Int) -> String {
        let clamped = max(0, min(1439, minutes))
        let h24 = clamped / 60
        let min = clamped % 60
        let amPm = h24 < 12 ? "AM" : "PM"
        let h12 = (h24 % 12 == 0) ? 12 : (h24 % 12)
        return String(format: "%d:%02d %@", h12, min, amPm)
    }

    public static func formatSummary(_ schedule: UserSchedule) -> String {
        guard schedule.mode == "scheduled" else { return "Always active" }
        let sortedDays = Array(Set(schedule.days)).sorted()
        let dayStr: String
        switch sortedDays {
        case [1, 2, 3, 4, 5, 6, 7]: dayStr = "Daily"
        case [1, 2, 3, 4, 5]: dayStr = "Mon–Fri"
        case [6, 7]: dayStr = "Weekends"
        default:
            let mapped = sortedDays.compactMap { dayNames[$0] }.joined(separator: ", ")
            dayStr = mapped.isEmpty ? "Daily" : mapped
        }
        let window = "\(formatMinutes(schedule.startMin)) – \(formatMinutes(schedule.endMin))"
        if !(schedule.startDate ?? "").isEmpty || !(schedule.endDate ?? "").isEmpty {
            return "\(dayStr) • \(window) (\(schedule.startDate ?? "…") to \(schedule.endDate ?? "…"))"
        }
        return "\(dayStr) • \(window)"
    }
}

public enum CountdownHelper {
    public static func remainingSeconds(targetEpochOrSeconds: Int64?, nowMs: Int64, fallbackTotalSec: Int) -> Int {
        guard let target = targetEpochOrSeconds, target > 0 else {
            return max(0, fallbackTotalSec)
        }
        let targetMs = target < 10_000_000_000 ? target * 1000 : target
        let diff = ((targetMs - nowMs) + 999) / 1000
        return max(0, min(600, Int(diff)))
    }

    public static func formatMmSs(_ seconds: Int) -> String {
        let s = max(0, seconds)
        return String(format: "%d:%02d", s / 60, s % 60)
    }

    public static func formatEventClock(_ tsMs: Int64) -> String {
        guard tsMs > 0 else { return "" }
        let date = Date(timeIntervalSince1970: Double(tsMs) / 1000.0)
        let formatter = DateFormatter()
        formatter.dateFormat = "h:mm a"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .current
        return formatter.string(from: date)
    }

    public static func formatDayHeading(_ tsMs: Int64, now: Date = Date()) -> String {
        guard tsMs > 0 else { return "Recent" }
        let date = Date(timeIntervalSince1970: Double(tsMs) / 1000.0)
        let cal = Calendar.current
        if cal.isDate(date, inSameDayAs: now) { return "Today" }
        if let yesterday = cal.date(byAdding: .day, value: -1, to: now), cal.isDate(date, inSameDayAs: yesterday) {
            return "Yesterday"
        }
        let formatter = DateFormatter()
        formatter.dateFormat = "EEE, MMM d"
        return formatter.string(from: date)
    }
}

public enum LastContactHelper {
    public static func formatLastContact(_ sub: SubscriptionInfo, online: Bool) -> String {
        if online, (sub.ageSeconds == nil || (sub.ageSeconds ?? 0) < 60.0) {
            return "Less than a minute ago"
        }
        if let age = sub.ageSeconds {
            let sec = max(0, Int(age))
            if sec < 60 { return "Less than a minute ago" }
            if sec < 3600 { return "\(sec / 60)m ago" }
            return "\(sec / 3600)h ago"
        }
        return sub.lastNotifyUtc ?? sub.lastKeepaliveUtc ?? "Unknown"
    }
}

public enum TimelineSegmentState: Sendable, Equatable {
    case off, guarding, prealarm, alarm
}

public struct TimelineSegment: Identifiable, Equatable, Sendable {
    public let id = UUID()
    public var weight: Double
    public var state: TimelineSegmentState

    public init(weight: Double, state: TimelineSegmentState) {
        self.weight = weight
        self.state = state
    }
}

public enum HistoryTimelineHelper {
    public static func buildDaySegments(_ dayEvents: [GuardEvent]) -> [TimelineSegment] {
        guard !dayEvents.isEmpty else {
            return [TimelineSegment(weight: 1, state: .off)]
        }
        let chronological = dayEvents.sorted { $0.tsMs < $1.tsMs }
        var segments: [TimelineSegment] = []
        for ev in chronological {
            let state: TimelineSegmentState
            switch ev.kind {
            case "ALARM", "TAMPER", "PANIC": state = .alarm
            case "PREALARM": state = .prealarm
            case "ARMED_HOME", "ARMED_AWAY": state = .guarding
            default: state = .off
            }
            if let last = segments.last, last.state == state {
                segments[segments.count - 1].weight += 1
            } else {
                segments.append(TimelineSegment(weight: 1, state: state))
            }
        }
        return segments
    }
}

/// Incremental Server-Sent Events (SSE) parser for `/api/v1/events`.
public struct SSEFrame: Equatable, Sendable {
    public let event: String
    public let data: String
    public let id: String?

    public init(event: String, data: String, id: String? = nil) {
        self.event = event
        self.data = data
        self.id = id
    }
}

public struct SSELineParser: Sendable {
    private var currentEvent: String = "message"
    private var currentId: String?
    private var dataLines: [String] = []

    public init() {}

    public mutating func feedLine(_ rawLine: String) -> SSEFrame? {
        let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : rawLine
        if line.isEmpty {
            guard !dataLines.isEmpty else {
                currentEvent = "message"
                currentId = nil
                return nil
            }
            let frame = SSEFrame(
                event: currentEvent,
                data: dataLines.joined(separator: "\n"),
                id: currentId
            )
            currentEvent = "message"
            currentId = nil
            dataLines.removeAll(keepingCapacity: true)
            return frame
        }
        if line.hasPrefix(":") {
            return nil
        }
        if line.hasPrefix("event:") {
            currentEvent = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
        } else if line.hasPrefix("data:") {
            var payload = String(line.dropFirst(5))
            if payload.hasPrefix(" ") { payload.removeFirst() }
            dataLines.append(payload)
        } else if line.hasPrefix("id:") {
            currentId = line.dropFirst(3).trimmingCharacters(in: .whitespaces)
        }
        return nil
    }
}

public enum RequestErrorHelper {
    /// Returns `true` when `error` represents cooperative Swift task cancellation
    /// or a cancelled `URLSession` request (`URLError.cancelled` / `NSURLErrorCancelled`),
    /// which should not be surfaced to the user as an error banner.
    public static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError {
            return true
        }
        if let urlError = error as? URLError, urlError.code == .cancelled {
            return true
        }
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
            return true
        }
        if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? Error {
            return isCancellation(underlying)
        }
        return false
    }

    /// Returns `true` when a Nest Detect test-mode command failure is likely transient
    /// (for example, the battery-powered Detect is asleep and timed out with HTTP 502/504
    /// or a network timeout), meaning retrying after a short delay is appropriate.
    public static func isRetryableDetectCommandError(_ error: Error) -> Bool {
        if isCancellation(error) {
            return false
        }
        if let apiErr = error as? GuardAPIError {
            switch apiErr {
            case .httpError(let code, _):
                return code == 408 || code == 429 || code >= 500 || code == 0
            case .invalidURL, .cleartextDisallowed, .atsBlocked, .decodingError:
                return false
            }
        }
        return true
    }
}
