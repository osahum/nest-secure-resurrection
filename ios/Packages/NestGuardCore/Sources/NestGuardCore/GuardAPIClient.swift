import Foundation

public enum GuardAPIError: LocalizedError, Sendable {
    case invalidURL
    case cleartextDisallowed
    case atsBlocked(String)
    case httpError(Int, String)
    case decodingError(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Invalid server URL"
        case .cleartextDisallowed:
            return "HTTPS is required for non-local server addresses"
        case .atsBlocked(let host):
            if ServerURLPolicy.isCGNATHost(host) {
                return "iOS App Transport Security blocks plain HTTP to Tailscale/CGNAT addresses (\(host)). Use HTTPS instead (for example: 'tailscale serve --bg 8420' for an https://*.ts.net URL) or connect over your local LAN."
            }
            return "iOS App Transport Security requires HTTPS for this server address. Use an https:// URL or a local LAN IP."
        case .httpError(let code, let message):
            return message.isEmpty ? "HTTP \(code)" : message
        case .decodingError(let msg):
            return "Unable to read server response: \(msg)"
        }
    }
}

public enum GuardStreamEvent: Sendable {
    case connected
    case disconnected(String?)
    case state(GuardStatus)
    case alarm(AlarmPayload)
    case armChange(GuardStatus)
}

public final class GuardAPIClient: Sendable {
    private let session: URLSession
    private let pairSession: URLSession
    private let streamSession: URLSession

    public init(session: URLSession? = nil) {
        if let session {
            self.session = session
            self.pairSession = session
            self.streamSession = session
        } else {
            let cfg = URLSessionConfiguration.default
            cfg.timeoutIntervalForRequest = 20
            cfg.timeoutIntervalForResource = 30
            self.session = URLSession(configuration: cfg)

            let pairCfg = URLSessionConfiguration.default
            pairCfg.timeoutIntervalForRequest = 95
            pairCfg.timeoutIntervalForResource = 105
            self.pairSession = URLSession(configuration: pairCfg)

            let sseCfg = URLSessionConfiguration.default
            sseCfg.timeoutIntervalForRequest = 300
            sseCfg.timeoutIntervalForResource = 60 * 60 * 24
            sseCfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            self.streamSession = URLSession(configuration: sseCfg)
        }
    }

    // MARK: - Health & Status

    public func fetchHealth(baseUrl: String) async throws -> HealthResponse {
        let normalized = ServerURLPolicy.normalizeURL(baseUrl)
        guard ServerURLPolicy.isCleartextAllowed(normalized) else { throw GuardAPIError.cleartextDisallowed }
        guard let url = URL(string: "\(normalized)/api/v1/health") else { throw GuardAPIError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        return try await executeJSON(req)
    }

    public func fetchStatus(config: ServerConfig) async throws -> GuardStatus {
        let req = try authedRequest(config: config, path: "/api/v1/status", method: "GET")
        return try await executeJSON(req)
    }

    public func fetchHistory(
        config: ServerConfig,
        limit: Int = 300,
        days: Int = 10,
        deviceId: String? = nil,
        category: String? = nil
    ) async throws -> [GuardEvent] {
        var qs = "/api/v1/history?limit=\(limit)&days=\(days)"
        if let deviceId, !deviceId.isEmpty {
            qs += "&device_id=\(deviceId.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? deviceId)"
        }
        if let category, !category.isEmpty, category != "all" {
            qs += "&category=\(category.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? category)"
        }
        struct Resp: Codable { let events: [GuardEvent] }
        let req = try authedRequest(config: config, path: qs, method: "GET")
        return try await executeJSON(req, as: Resp.self).events
    }

    // MARK: - Commands

    public func armGuard(config: ServerConfig, mode: ArmMode, pin: String? = nil) async throws -> CommandResult {
        struct Req: Encodable { let mode: String; let pin: String? }
        let req = try authedJSONRequest(config: config, path: "/api/v1/command/arm", method: "POST", body: Req(mode: mode.rawValue, pin: pin))
        return try await executeJSON(req)
    }

    public func disarmGuard(config: ServerConfig, pin: String) async throws -> CommandResult {
        struct Req: Encodable { let pin: String }
        let req = try authedJSONRequest(config: config, path: "/api/v1/command/disarm", method: "POST", body: Req(pin: pin))
        return try await executeJSON(req)
    }

    public func sendPanic(config: ServerConfig, trigger: Bool, pin: String? = nil) async throws -> CommandResult {
        struct Req: Encodable { let action: String; let pin: String? }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/command/panic",
            method: "POST",
            body: Req(action: trigger ? "TRIGGER" : "END", pin: pin)
        )
        return try await executeJSON(req)
    }

    public func setMotionTestMode(config: ServerConfig, enabled: Bool) async throws -> CommandResult {
        struct Req: Encodable { let enabled: Bool }
        let req = try authedJSONRequest(config: config, path: "/api/v1/command/motion-test", method: "POST", body: Req(enabled: enabled))
        return try await executeJSON(req)
    }

    public func triggerTestAlarm(config: ServerConfig, level: String = "ALARMING") async throws {
        struct Req: Encodable { let level: String }
        let req = try authedJSONRequest(config: config, path: "/api/v1/test-alarm", method: "POST", body: Req(level: level))
        _ = try await executeData(req)
    }

    // MARK: - Guard Options & Settings

    public func updateGuardOptions(config: ServerConfig, options: GuardHardwareOptions) async throws -> GuardHardwareOptions {
        struct Resp: Codable {
            let guard_options: GuardHardwareOptions
        }
        let req = try authedJSONRequest(config: config, path: "/api/v1/guard-options", method: "PUT", body: options)
        return try await executeJSON(req, as: Resp.self).guard_options
    }

    public func resetGuardOptions(config: ServerConfig) async throws -> GuardHardwareOptions {
        struct Empty: Encodable {}
        struct Resp: Codable { let guard_options: GuardHardwareOptions }
        let req = try authedJSONRequest(config: config, path: "/api/v1/guard-options/reset", method: "POST", body: Empty())
        return try await executeJSON(req, as: Resp.self).guard_options
    }

    public func updateSettings(
        config: ServerConfig,
        timezoneName: String? = nil,
        utcOffsetMinutes: Int? = nil,
        guardRoom: String? = nil,
        guardLabel: String? = nil
    ) async throws {
        struct Req: Encodable {
            let timezone_name: String?
            let utc_offset_minutes: Int?
            let guard_room: String?
            let guard_label: String?
        }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/settings",
            method: "PUT",
            body: Req(
                timezone_name: timezoneName,
                utc_offset_minutes: utcOffsetMinutes,
                guard_room: guardRoom,
                guard_label: guardLabel
            )
        )
        _ = try await executeData(req)
    }

    // MARK: - Detects

    public func fetchDetects(config: ServerConfig) async throws -> [DetectSensor] {
        struct Resp: Codable { let detects: [DetectSensor] }
        let req = try authedRequest(config: config, path: "/api/v1/detects", method: "GET")
        return try await executeJSON(req, as: Resp.self).detects
    }

    public func updateDetectSettings(config: ServerConfig, nodeId: String, update: DetectSettingsUpdate) async throws -> DetectSensor {
        struct Resp: Codable { let detect: DetectSensor }
        let req = try authedJSONRequest(config: config, path: "/api/v1/detects/\(nodeId)/settings", method: "PUT", body: update)
        return try await executeJSON(req, as: Resp.self).detect
    }

    public func setDetectTestMode(config: ServerConfig, nodeId: String, mode: String) async throws -> CommandResult {
        struct Req: Encodable { let mode: String }
        let req = try authedJSONRequest(config: config, path: "/api/v1/detects/\(nodeId)/test-mode", method: "POST", body: Req(mode: mode))
        return try await executeJSON(req)
    }

    public func pairDetect(
        config: ServerConfig,
        setupCode: String,
        placement: String = "DOOR",
        whereId: Int = 0,
        whereLabel: String = "Entryway",
        fixtureLabel: String = "Front Door"
    ) async throws -> DetectPairResult {
        struct Req: Encodable {
            let setup_code: String
            let placement: String
            let where_id: Int
            let where_label: String
            let fixture_label: String
        }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/detects/pair",
            method: "POST",
            body: Req(
                setup_code: setupCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
                placement: placement,
                where_id: whereId,
                where_label: whereLabel,
                fixture_label: fixtureLabel
            )
        )
        return try await executeJSON(req, using: pairSession)
    }

    public func deleteDetect(config: ServerConfig, nodeId: String) async throws {
        let req = try authedRequest(config: config, path: "/api/v1/detects/\(nodeId)", method: "DELETE")
        _ = try await executeData(req)
    }

    // MARK: - Users & Passcodes

    public func fetchUsers(config: ServerConfig) async throws -> [GuardUser] {
        struct Resp: Codable { let users: [GuardUser] }
        let req = try authedRequest(config: config, path: "/api/v1/users", method: "GET")
        return try await executeJSON(req, as: Resp.self).users
    }

    public func createUser(
        config: ServerConfig,
        name: String,
        role: String,
        pin: String,
        schedule: UserSchedule = UserSchedule(),
        authPin: String? = nil
    ) async throws -> GuardUser {
        struct Req: Encodable {
            let name: String
            let role: String
            let pin: String
            let enabled: Bool
            let schedule: UserSchedule
            let auth_pin: String?
        }
        struct Resp: Codable { let user: GuardUser }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/users",
            method: "POST",
            body: Req(name: name, role: role, pin: pin, enabled: true, schedule: schedule, auth_pin: authPin)
        )
        return try await executeJSON(req, as: Resp.self).user
    }

    public func updateUser(
        config: ServerConfig,
        userId: String,
        name: String? = nil,
        role: String? = nil,
        pin: String? = nil,
        enabled: Bool? = nil,
        schedule: UserSchedule? = nil,
        authPin: String? = nil
    ) async throws -> GuardUser {
        struct Req: Encodable {
            let name: String?
            let role: String?
            let pin: String?
            let enabled: Bool?
            let schedule: UserSchedule?
            let auth_pin: String?
        }
        struct Resp: Codable { let user: GuardUser }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/users/\(userId)",
            method: "PUT",
            body: Req(name: name, role: role, pin: pin, enabled: enabled, schedule: schedule, auth_pin: authPin)
        )
        return try await executeJSON(req, as: Resp.self).user
    }

    public func deleteUser(config: ServerConfig, userId: String, authPin: String? = nil) async throws {
        var req = try authedRequest(config: config, path: "/api/v1/users/\(userId)", method: "DELETE")
        if let authPin, !authPin.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            req.setValue(authPin.trimmingCharacters(in: .whitespacesAndNewlines), forHTTPHeaderField: "X-Auth-Pin")
        }
        _ = try await executeData(req)
    }

    // MARK: - NFC Nest Tags

    public func fetchNfcTags(config: ServerConfig) async throws -> [NfcTag] {
        struct Resp: Codable { let tags: [NfcTag] }
        let req = try authedRequest(config: config, path: "/api/v1/nfc-tags", method: "GET")
        return try await executeJSON(req, as: Resp.self).tags
    }

    public func registerNfcTag(
        config: ServerConfig,
        tokenId: String,
        publicKeyHex: String,
        serial: String,
        label: String,
        userId: String,
        challengeHex: String,
        signatureHex: String
    ) async throws -> (NfcTag?, [NfcTag]) {
        struct Req: Encodable {
            let token_id: String
            let public_key_hex: String
            let serial: String
            let label: String
            let user_id: String
            let challenge_hex: String
            let signature_hex: String
        }
        struct Resp: Codable { let tag: NfcTag?; let tags: [NfcTag] }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/nfc-tags",
            method: "POST",
            body: Req(
                token_id: tokenId,
                public_key_hex: publicKeyHex,
                serial: serial,
                label: label,
                user_id: userId,
                challenge_hex: challengeHex,
                signature_hex: signatureHex
            )
        )
        let resp = try await executeJSON(req, as: Resp.self)
        return (resp.tag, resp.tags)
    }

    public func updateNfcTag(
        config: ServerConfig,
        tokenId: String,
        label: String? = nil,
        userId: String? = nil,
        enabled: Bool? = nil
    ) async throws -> [NfcTag] {
        struct Req: Encodable { let label: String?; let user_id: String?; let enabled: Bool? }
        struct Resp: Codable { let tags: [NfcTag] }
        let req = try authedJSONRequest(
            config: config,
            path: "/api/v1/nfc-tags/\(tokenId)",
            method: "PUT",
            body: Req(label: label, user_id: userId, enabled: enabled)
        )
        return try await executeJSON(req, as: Resp.self).tags
    }

    public func deleteNfcTag(config: ServerConfig, tokenId: String) async throws -> [NfcTag] {
        struct Resp: Codable { let tags: [NfcTag] }
        let req = try authedRequest(config: config, path: "/api/v1/nfc-tags/\(tokenId)", method: "DELETE")
        return try await executeJSON(req, as: Resp.self).tags
    }

    // MARK: - Apple HomeKit Bridge

    public func fetchHomeKitStatus(config: ServerConfig) async throws -> HomeKitStatus {
        let req = try authedRequest(config: config, path: "/api/v1/homekit/status", method: "GET")
        return try await executeJSON(req)
    }

    public func resetHomeKitPairing(config: ServerConfig) async throws -> HomeKitStatus {
        let req = try authedRequest(config: config, path: "/api/v1/homekit/reset-pairing", method: "POST")
        return try await executeJSON(req)
    }

    // MARK: - Live SSE Event Stream

    public func eventStream(config: ServerConfig) -> AsyncStream<GuardStreamEvent> {
        AsyncStream { continuation in
            let task = Task {
                do {
                    var req = try authedRequest(config: config, path: "/api/v1/events", method: "GET")
                    req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                    let (bytes, response) = try await streamSession.bytes(for: req)
                    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                        continuation.yield(.disconnected("HTTP \(code)"))
                        continuation.finish()
                        return
                    }
                    continuation.yield(.connected)
                    var parser = SSELineParser()
                    let decoder = JSONDecoder()
                    for try await line in bytes.lines {
                        if Task.isCancelled { break }
                        if let frame = parser.feedLine(line), let payloadData = frame.data.data(using: .utf8) {
                            switch frame.event {
                            case "state":
                                if let st = try? decoder.decode(GuardStatus.self, from: payloadData) {
                                    continuation.yield(.state(st))
                                }
                            case "alarm":
                                if let al = try? decoder.decode(AlarmPayload.self, from: payloadData) {
                                    continuation.yield(.alarm(al))
                                }
                            case "arm_change":
                                if let st = try? decoder.decode(GuardStatus.self, from: payloadData) {
                                    continuation.yield(.armChange(st))
                                }
                            default:
                                break
                            }
                        }
                    }
                    continuation.yield(.disconnected("Stream closed"))
                } catch let err as URLError where err.code == .appTransportSecurityRequiresSecureConnection {
                    if !Task.isCancelled {
                        let host = URL(string: ServerURLPolicy.normalizeURL(config.baseUrl))?.host ?? ""
                        continuation.yield(.disconnected(GuardAPIError.atsBlocked(host).localizedDescription))
                    }
                } catch {
                    if !Task.isCancelled && !RequestErrorHelper.isCancellation(error) {
                        continuation.yield(.disconnected(error.localizedDescription))
                    }
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in
                task.cancel()
            }
        }
    }

    // MARK: - Helpers

    private func authedRequest(config: ServerConfig, path: String, method: String) throws -> URLRequest {
        let normalized = ServerURLPolicy.normalizeURL(config.baseUrl)
        guard ServerURLPolicy.isCleartextAllowed(normalized) else { throw GuardAPIError.cleartextDisallowed }
        guard let url = URL(string: "\(normalized)\(path)") else { throw GuardAPIError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("Bearer \(config.apiToken.trimmingCharacters(in: .whitespacesAndNewlines))", forHTTPHeaderField: "Authorization")
        return req
    }

    private func authedJSONRequest<T: Encodable>(config: ServerConfig, path: String, method: String, body: T) throws -> URLRequest {
        var req = try authedRequest(config: config, path: path, method: method)
        req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        return req
    }

    private func executeData(_ request: URLRequest, using customSession: URLSession? = nil) async throws -> Data {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await (customSession ?? session).data(for: request)
        } catch let err as URLError where err.code == .appTransportSecurityRequiresSecureConnection {
            throw GuardAPIError.atsBlocked(request.url?.host ?? "")
        }
        guard let http = response as? HTTPURLResponse else {
            throw GuardAPIError.httpError(0, "Invalid server response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let msg = extractErrorMessage(from: data) ?? "HTTP \(http.statusCode)"
            throw GuardAPIError.httpError(http.statusCode, msg)
        }
        return data
    }

    private func executeJSON<T: Decodable>(_ request: URLRequest, as type: T.Type = T.self, using customSession: URLSession? = nil) async throws -> T {
        let data = try await executeData(request, using: customSession)
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw GuardAPIError.decodingError(error.localizedDescription)
        }
    }

    private func extractErrorMessage(from data: Data) -> String? {
        struct ErrBody: Decodable { let error: String?; let detail: String? }
        if let parsed = try? JSONDecoder().decode(ErrBody.self, from: data) {
            return parsed.error ?? parsed.detail
        }
        let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return raw.isEmpty ? nil : String(raw.prefix(140))
    }
}
