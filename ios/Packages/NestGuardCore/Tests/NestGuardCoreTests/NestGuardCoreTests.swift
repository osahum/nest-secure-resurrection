import XCTest
@testable import NestGuardCore

final class NestGuardCoreTests: XCTestCase {
    func testServerURLCleartextPolicy() {
        XCTAssertTrue(ServerURLPolicy.isCleartextAllowed("http://192.168.1.50:8420"))
        XCTAssertTrue(ServerURLPolicy.isCleartextAllowed("http://10.0.0.15:8420"))
        XCTAssertTrue(ServerURLPolicy.isCleartextAllowed("http://100.80.10.2:8420"))
        XCTAssertTrue(ServerURLPolicy.isCleartextAllowed("http://nest-hub.local:8420"))
        XCTAssertTrue(ServerURLPolicy.isCleartextAllowed("https://guard.example.com"))

        // Public cleartext HTTP must be rejected
        XCTAssertFalse(ServerURLPolicy.isCleartextAllowed("http://guard.example.com"))
        XCTAssertFalse(ServerURLPolicy.isCleartextAllowed("http://8.8.8.8:8420"))

        XCTAssertEqual(ServerURLPolicy.normalizeURL("192.168.1.50:8420/"), "http://192.168.1.50:8420")
        XCTAssertEqual(ServerURLPolicy.normalizeURL("guard.example.com/"), "https://guard.example.com")
    }

    func testDecodeGuardStatusAndHomeKitStatus() throws {
        let statusJSON = """
        {
          "online": true,
          "arm_mode": "HOME_AND_GUARDING",
          "arm_state": "ARMED",
          "alarm_state": "NOT_ALARMING",
          "panic_state": "NOT_ALARMING",
          "combined_alarm_state": "NOT_ALARMING",
          "power": {"ac_present": true, "battery_pct": 95, "battery_health": "OK", "charging": false},
          "device": {"node_id": "18b4300000000001", "guard_label": "Hallway Guard"},
          "detects": [
            {
              "node_id": "18b4300000000002",
              "placement": "DOOR",
              "fixture_label": "Front Door",
              "open_close_state": "OPEN",
              "online": true,
              "battery_health": "DEGRADED",
              "battery_degraded": true
            }
          ]
        }
        """.data(using: .utf8)!
        let status = try JSONDecoder().decode(GuardStatus.self, from: statusJSON)
        XCTAssertTrue(status.online)
        XCTAssertEqual(status.armMode, .homeAndGuarding)
        XCTAssertEqual(status.armState, .armed)
        XCTAssertEqual(status.effectiveAlarmState, .notAlarming)
        XCTAssertEqual(status.detects.count, 1)
        XCTAssertTrue(status.detects[0].isOpen)
        XCTAssertTrue(status.detects[0].hasBatteryIssue)

        let hkJSON = """
        {
          "enabled": true,
          "running": true,
          "hap_available": true,
          "paired": false,
          "allow_disarm": true,
          "bridge_name": "Nest Secure Bridge",
          "port": 51826,
          "setup_code": "031-45-154",
          "setup_id": "ABCD",
          "setup_uri": "X-HM://0023ISYWYABCD",
          "accessories": [
            {"kind": "guard", "name": "Hallway Guard", "services": ["SecuritySystem", "MotionSensor"]}
          ]
        }
        """.data(using: .utf8)!
        let hk = try JSONDecoder().decode(HomeKitStatus.self, from: hkJSON)
        XCTAssertTrue(hk.enabled)
        XCTAssertTrue(hk.running)
        XCTAssertEqual(hk.setupCode, "031-45-154")
        XCTAssertEqual(hk.setupUri, "X-HM://0023ISYWYABCD")
        XCTAssertEqual(hk.accessories.count, 1)
    }

    func testSSELineParser() {
        var parser = SSELineParser()
        XCTAssertNil(parser.feedLine(": keepalive"))
        XCTAssertNil(parser.feedLine("event: state"))
        XCTAssertNil(parser.feedLine("id: 42"))
        XCTAssertNil(parser.feedLine("data: {\"online\":true}"))
        let frame = parser.feedLine("")
        XCTAssertEqual(frame, SSEFrame(event: "state", data: "{\"online\":true}", id: "42"))
    }

    func testScheduleAndCountdownHelpers() {
        let sched = UserSchedule(mode: "scheduled", days: [1, 2, 3, 4, 5], startMin: 540, endMin: 1020)
        XCTAssertEqual(ScheduleFormatHelper.formatSummary(sched), "Mon–Fri • 9:00 AM – 5:00 PM")
        XCTAssertEqual(CountdownHelper.formatMmSs(95), "1:35")
        XCTAssertEqual(
            CountdownHelper.remainingSeconds(targetEpochOrSeconds: 1_700_000_045, nowMs: 1_700_000_000_000, fallbackTotalSec: 30),
            45
        )
    }

    func testPairingQRParser() throws {
        let uri = "nsr://connect?url=http%3A%2F%2F192.168.1.50%3A8420&token=abcdef123456&name=My%20Home"
        let parsed = try PairingQRParser.parse(uri)
        XCTAssertEqual(parsed.baseUrl, "http://192.168.1.50:8420")
        XCTAssertEqual(parsed.apiToken, "abcdef123456")
        XCTAssertEqual(parsed.homeName, "My Home")

        let jsonPayload = #"{"url":"https://alarm.example.com/","token":"tok999","name":"Lake House"}"#
        let parsedJson = try PairingQRParser.parse(jsonPayload)
        XCTAssertEqual(parsedJson.baseUrl, "https://alarm.example.com")
        XCTAssertEqual(parsedJson.apiToken, "tok999")
        XCTAssertEqual(parsedJson.homeName, "Lake House")

        XCTAssertThrowsError(try PairingQRParser.parse("nsr://connect?url=http%3A%2F%2Falarm.example.com&token=tok")) { err in
            XCTAssertEqual(err as? PairingQRParseError, .cleartextNotAllowed)
        }
        XCTAssertThrowsError(try PairingQRParser.parse("https://example.com")) { err in
            XCTAssertEqual(err as? PairingQRParseError, .unrecognizedFormat)
        }
    }

    private func hexToData(_ hex: String) -> Data {
        var out = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            out.append(UInt8(hex[idx..<next], radix: 16)!)
            idx = next
        }
        return out
    }

    private func dataToHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    func testAES128ECBAndWeaveCTRAndHKDFVectors() throws {
        let key = hexToData("000102030405060708090a0b0c0d0e0f")
        let pt = hexToData("00112233445566778899aabbccddeeff")
        let expected = hexToData("69c4e0d86a7b0430d8cdb78070b4c55a")
        XCTAssertEqual(try WeavePASECrypto.aes128ECBBlock(key16: key, block16: pt), expected)

        let msg = Data("hello nest guard!".utf8)
        let ct = try WeavePASECrypto.weaveAES128CTR(key16: key, srcNode: 0x99, msgID: 101, data: msg)
        XCTAssertEqual(dataToHex(ct), "b6c2ec24303521cb3fe2c17e94f20c8ba4")
        XCTAssertEqual(try WeavePASECrypto.weaveAES128CTR(key16: key, srcNode: 0x99, msgID: 101, data: ct), msg)

        let hkdf = WeavePASECrypto.hkdfSHA1(salt: Data("salt1234".utf8), ikm: Data("ikm-secret".utf8), length: 56)
        XCTAssertEqual(
            dataToHex(hkdf),
            "00f5c3558236de5c355305eb41828c79263f084559eb30a26bead5e076ef01f757a9e13c17c6276038ee0ab0ddde81e0ff1845d11c32a2e0"
        )
        XCTAssertEqual(dataToHex(WeavePASECrypto.bignumSHA1(.zero)), "1489f923c4dca729178b3e3233458550d8dddf29")
        XCTAssertEqual(dataToHex(WeavePASECrypto.bignumSHA1(WeavePASECrypto.G)), "c6ad43795b9f84f09d574419cd12741003362972")
        XCTAssertEqual(
            WeavePASECrypto.jpakeZKPHash(
                zkpg: WeavePASECrypto.G,
                gr: WeaveBigUInt(0x123456),
                gx: WeaveBigUInt(0xABCDEF),
                name: "I,0000000000000099"
            ),
            WeaveBigUInt(hex: "e25e5c3c01687e9f4f806936e344593d5dfbc4f8")!
        )
    }

    func testJPAKEZKPAndKeyAgreementRoundtrip() throws {
        let p = WeavePASECrypto.P
        let q = WeavePASECrypto.Q
        let g = WeavePASECrypto.G
        XCTAssertEqual(g.modPow(exponent: q, modulus: p), .one)

        let xa = WeaveBigUInt.randomBelow(q)
        let xb = WeaveBigUInt.one + WeaveBigUInt.randomBelow(q - .one)
        let xc = WeaveBigUInt.randomBelow(q)
        let xd = WeaveBigUInt.one + WeaveBigUInt.randomBelow(q - .one)

        let initCtx = "I,0000000000000099,18B4300000000001,2001,1,1,T,235A0001,00"
        let respCtx = "R,18B4300000000001,0000000000000099,2001,1,1,T,235A0001,00"

        let zA = WeavePASECrypto.jpakeGenZKP(x: xa, zkpg: g, name: initCtx)
        let zB = WeavePASECrypto.jpakeGenZKP(x: xb, zkpg: g, name: initCtx)
        let zC = WeavePASECrypto.jpakeGenZKP(x: xc, zkpg: g, name: respCtx)
        let zD = WeavePASECrypto.jpakeGenZKP(x: xd, zkpg: g, name: respCtx)

        XCTAssertTrue(WeavePASECrypto.jpakeVerifyZKP(gx: zA.gx, gr: zA.gr, b: zA.b, zkpg: g, peerName: initCtx))
        XCTAssertTrue(WeavePASECrypto.jpakeVerifyZKP(gx: zC.gx, gr: zC.gr, b: zC.b, zkpg: g, peerName: respCtx))
        XCTAssertFalse(WeavePASECrypto.jpakeVerifyZKP(gx: zA.gx, gr: zA.gr, b: zA.b, zkpg: g, peerName: respCtx))

        let secret = WeaveBigUInt(bigEndianData: Data("ABC123".utf8))
        let baseInit = zA.gx.modMul(zC.gx, modulus: p).modMul(zD.gx, modulus: p)
        let baseResp = zC.gx.modMul(zA.gx, modulus: p).modMul(zB.gx, modulus: p)

        let zInit = WeavePASECrypto.jpakeGenZKP(x: (xb * secret) % q, zkpg: baseInit, name: initCtx)
        let zResp = WeavePASECrypto.jpakeGenZKP(x: (xd * secret) % q, zkpg: baseResp, name: respCtx)

        let sharedInit = zResp.gx.modMul(zD.gx.modPow(exponent: xb, modulus: p).modPow(exponent: q - secret, modulus: p), modulus: p).modPow(exponent: xb, modulus: p)
        let sharedResp = zInit.gx.modMul(zB.gx.modPow(exponent: xd, modulus: p).modPow(exponent: q - secret, modulus: p), modulus: p).modPow(exponent: xd, modulus: p)
        XCTAssertEqual(sharedInit, sharedResp)
    }

    func testWoBLEFramerFEAFWeaveSessionAndWiFiTLV() throws {
        // FEAF advertisement parsing
        let rawFeaf = hexToData("100100025a230c00010000000030b41800")
        let info = WeaveProtocolHelpers.parseFEAFGuardInfo(rawFeaf)
        XCTAssertNotNil(info)
        XCTAssertEqual(info?.nodeID, 0x18B4300000000001)
        XCTAssertEqual(info?.nodeIDHex, "18b4300000000001")
        XCTAssertEqual(info?.statusFlags, 0)
        XCTAssertNil(WeaveProtocolHelpers.parseFEAFGuardInfo(hexToData("1303c36369f920265ed7e97378cc3590cba50189")))

        // WoBLE fragment & reassemble
        let tx = WoBLEFramer(maxFrag: 24)
        let rx = WoBLEFramer(maxFrag: 24)
        let hs = rx.handleRxPacket(Data([0x6E, 0x6C, 0x03, 0xF7, 0x00, 0x06]))
        XCTAssertEqual(hs.event, .ready)
        XCTAssertTrue(rx.ready)
        XCTAssertEqual(rx.remoteWin, 6)
        XCTAssertEqual(rx.maxFrag, 247)
        XCTAssertTrue(rx.hasUnackedRx)
        XCTAssertEqual(rx.rxLastSeq, 0)
        XCTAssertEqual(rx.rxUnacked, 1)

        let payload = Data((0..<60).map { UInt8($0) })
        let frags = tx.encodeWeaveFrame(payload)
        XCTAssertGreaterThan(frags.count, 2)
        var assembled: Data?
        for (idx, item) in frags.enumerated() {
            let res = rx.handleRxPacket(item.packet)
            if idx < frags.count - 1 {
                XCTAssertEqual(res.event, .frag)
                XCTAssertTrue(res.needsImmediateAck)
            } else {
                XCTAssertEqual(res.event, .frame)
                assembled = res.payload
            }
        }
        XCTAssertEqual(assembled, payload)

        // WeaveSession encrypt/decrypt roundtrip
        let client = WeaveSession(localNode: 0x99, peerNode: 0x18B4300000000001, sessionKeyID: 0x2001)
        let guardSess = WeaveSession(localNode: 0x18B4300000000001, peerNode: 0x99, sessionKeyID: 0x2001)
        let dk = Data(repeating: 0x11, count: 16)
        let ik = Data(repeating: 0x22, count: 20)
        client.dataKey = dk; guardSess.dataKey = dk
        client.integrityKey = ik; guardSess.integrityKey = ik

        let frame = try client.encodeEncrypted(profile: 0x00000003, messageType: 14, payload: Data("test-payload".utf8), eid: 0x1005)
        let decoded = try guardSess.decodeAuthenticated(frame, expectedEID: 0x1005)
        XCTAssertTrue(decoded.micOk)
        XCTAssertEqual(decoded.prof, 0x00000003)
        XCTAssertEqual(decoded.mtype, 14)
        XCTAssertEqual(decoded.body, Data("test-payload".utf8))

        // Wi-Fi TLV & IdentifyResponse parser
        let tlv = try WeaveProtocolHelpers.buildWiFiNetworkInfo(ssid: "HomeWiFi", password: "supersecretpass")
        XCTAssertEqual(
            dataToHex(tlv),
            "d5000003002000c400000300220001cc00000300400008486f6d6557694669c400000300410002c400000300420001c400000300430004d00000030044000f73757065727365637265747061737318"
        )
        XCTAssertThrowsError(try WeaveProtocolHelpers.buildWiFiNetworkInfo(ssid: "HomeWiFi", password: "short"))

        var ident = hexToData("d500000e000100")
        ident.append(contentsOf: [0x27, 11])
        var fid: UInt64 = UInt64(0x0011223344556677).littleEndian
        withUnsafeBytes(of: &fid) { ident.append(contentsOf: $0) }
        ident.append(0x18)
        XCTAssertEqual(try WeaveProtocolHelpers.parseIdentifyFabricID(ident), 0x0011223344556677)
    }

    func testIdentifyRequestPayloadMatches16ByteOpenWeaveSpec() {
        XCTAssertEqual(WoBLEConstants.identifyReqPayload.count, 16)
        XCTAssertEqual(dataToHex(WoBLEConstants.identifyReqPayload), "ffffffffffffffff00000000ffffffff")
    }

    func testWoBLEHandshakeHonorsNegotiatedFragSizeAndAcksSeqZero() {
        let framer = WoBLEFramer(maxFrag: 120)
        // Guard 1.4-7 capabilities response: ver=3, sel_frag=0x0080 (128), window=3
        let hs = framer.handleRxPacket(Data([0x6E, 0x6C, 0x03, 0x80, 0x00, 0x03]))
        XCTAssertEqual(hs.event, .ready)
        XCTAssertEqual(framer.maxFrag, 128)
        XCTAssertEqual(framer.remoteWin, 3)
        XCTAssertTrue(framer.hasUnackedRx)
        XCTAssertEqual(framer.rxLastSeq, 0)
        XCTAssertEqual(framer.rxUnacked, 1)

        let ack = framer.buildStandaloneAck()
        XCTAssertEqual(ack.seq, 0)
        XCTAssertEqual(dataToHex(ack.packet), "080000")
        XCTAssertFalse(framer.hasUnackedRx)
        XCTAssertEqual(framer.rxUnacked, 0)
        XCTAssertEqual(framer.txSeq, 1)
    }

    func testWoBLELazyBuildFragmentPiggybacksAckOnContinuationFragments() {
        let tx = WoBLEFramer(maxFrag: 24)
        let rx = WoBLEFramer(maxFrag: 24)

        _ = tx.handleRxPacket(Data([0x6E, 0x6C, 0x03, 0x18, 0x00, 0x03]))
        _ = tx.buildStandaloneAck() // txSeq -> 1

        let payload = Data((0..<60).map { UInt8(($0 * 3) & 0xFF) })
        let msg = tx.prepareWeaveMessage(payload)

        // First fragment has no unacked RX -> no ACK flag (0x08).
        let f0 = tx.buildFragment(msg: msg, offset: 0)
        XCTAssertEqual(f0.packet[0], 0x01)
        XCTAssertEqual(f0.seq, 1)
        _ = rx.handleRxPacket(f0.packet)

        // Simulate Guard sending an ack-only packet (flags=0x08, ack=1, seq=1).
        let ackRes = tx.handleRxPacket(Data([0x08, 0x01, 0x01]))
        XCTAssertEqual(ackRes.event, .ack)
        XCTAssertEqual(tx.lastAckedTx, 1)
        XCTAssertTrue(tx.hasUnackedRx)
        XCTAssertEqual(tx.rxLastSeq, 1)
        XCTAssertEqual(tx.rxUnacked, 1)
        XCTAssertFalse(tx.shouldScheduleAckForAckOnly)

        // Second (continuation!) fragment MUST piggyback ACK for Guard's seq 1!
        let f1 = tx.buildFragment(msg: msg, offset: f0.consumed)
        XCTAssertEqual(f1.packet[0], 0x0A) // 0x02 (continue) | 0x08 (ack)
        XCTAssertEqual(f1.packet[1], 1) // ackNum = 1
        XCTAssertEqual(f1.packet[2], 2) // txSeq = 2
        XCTAssertFalse(tx.hasUnackedRx)
        XCTAssertEqual(tx.rxUnacked, 0)
        _ = rx.handleRxPacket(f1.packet)

        // Finish remaining fragments and verify full reassembly.
        var off = f0.consumed + f1.consumed
        var assembled: Data?
        while off < msg.count {
            let f = tx.buildFragment(msg: msg, offset: off)
            off += f.consumed
            let res = rx.handleRxPacket(f.packet)
            if res.event == .frame {
                assembled = res.payload
            }
        }
        XCTAssertEqual(assembled, payload)
    }

    func testWoBLEAckOnlyThresholdAndSendWindowWrapAround() {
        let framer = WoBLEFramer(maxFrag: 128)
        _ = framer.handleRxPacket(Data([0x6E, 0x6C, 0x03, 0x80, 0x00, 0x03]))
        _ = framer.buildStandaloneAck() // txSeq=1, rxUnacked=0, lastAckedTx=-1

        // Initial window check (remoteWin=3, lastAckedTx=-1): seq 0,1 allowed; seq 2 blocks
        XCTAssertTrue(framer.canSendNext(seq: 0))
        XCTAssertTrue(framer.canSendNext(seq: 1))
        XCTAssertFalse(framer.canSendNext(seq: 2))

        // 1st ack-only packet (ack=0, seq=1): opens seq 2, does not yet fill remoteWin-1=2
        _ = framer.handleRxPacket(Data([0x08, 0x00, 0x01]))
        XCTAssertTrue(framer.canSendNext(seq: 2))
        XCTAssertFalse(framer.canSendNext(seq: 3))
        XCTAssertFalse(framer.shouldScheduleAckForAckOnly)

        // 2nd ack-only packet (ack=1, seq=2): rxUnacked == 2 >= remoteWin-1 -> schedule delayed ACK
        _ = framer.handleRxPacket(Data([0x08, 0x01, 0x02]))
        XCTAssertTrue(framer.shouldScheduleAckForAckOnly)

        // Sending standalone ACK resets rxUnacked and stops ping-pong
        _ = framer.buildStandaloneAck()
        XCTAssertFalse(framer.shouldScheduleAckForAckOnly)
        XCTAssertEqual(framer.rxUnacked, 0)

        // Wrap-around check: peer ACKs 254 -> seq 255 (diff 1) and seq 0 (diff 2) allowed, seq 1 (diff 3) blocked
        _ = framer.handleRxPacket(Data([0x08, 254, 0x03]))
        XCTAssertEqual(framer.lastAckedTx, 254)
        XCTAssertTrue(framer.canSendNext(seq: 255))
        XCTAssertTrue(framer.canSendNext(seq: 0))
        XCTAssertFalse(framer.canSendNext(seq: 1))
    }

    func testCGNATHostDetectionAndATSBlockedErrorMessage() {
        XCTAssertTrue(ServerURLPolicy.isCGNATHost("100.80.10.2"))
        XCTAssertTrue(ServerURLPolicy.isCGNATHost("100.64.0.1:8420"))
        XCTAssertFalse(ServerURLPolicy.isCGNATHost("192.168.1.50"))
        XCTAssertFalse(ServerURLPolicy.isCGNATHost("100.128.0.1"))

        let tsErr = GuardAPIError.atsBlocked("100.80.10.2").errorDescription ?? ""
        XCTAssertTrue(tsErr.contains("tailscale serve --bg 8420"))
        let otherErr = GuardAPIError.atsBlocked("guard.example.com").errorDescription ?? ""
        XCTAssertTrue(otherErr.contains("App Transport Security"))
    }

    func testRequestErrorCancellationAndRetryClassification() {
        XCTAssertTrue(RequestErrorHelper.isCancellation(CancellationError()))
        XCTAssertTrue(RequestErrorHelper.isCancellation(URLError(.cancelled)))
        XCTAssertTrue(
            RequestErrorHelper.isCancellation(
                NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
            )
        )
        let wrapped = NSError(
            domain: "com.osahum.test",
            code: 1,
            userInfo: [NSUnderlyingErrorKey: URLError(.cancelled)]
        )
        XCTAssertTrue(RequestErrorHelper.isCancellation(wrapped))

        // Non-cancellation errors must still surface to users
        XCTAssertFalse(RequestErrorHelper.isCancellation(URLError(.timedOut)))
        XCTAssertFalse(RequestErrorHelper.isCancellation(URLError(.cannotConnectToHost)))
        XCTAssertFalse(RequestErrorHelper.isCancellation(GuardAPIError.httpError(502, "Bad Gateway")))
        XCTAssertFalse(RequestErrorHelper.isCancellation(GuardAPIError.invalidURL))

        // Retry classification for sleepy Detect test-mode commands
        XCTAssertFalse(RequestErrorHelper.isRetryableDetectCommandError(CancellationError()))
        XCTAssertFalse(RequestErrorHelper.isRetryableDetectCommandError(URLError(.cancelled)))
        XCTAssertTrue(RequestErrorHelper.isRetryableDetectCommandError(URLError(.timedOut)))
        XCTAssertTrue(RequestErrorHelper.isRetryableDetectCommandError(GuardAPIError.httpError(502, "Timeout")))
        XCTAssertTrue(RequestErrorHelper.isRetryableDetectCommandError(GuardAPIError.httpError(504, "Gateway Timeout")))
        XCTAssertFalse(RequestErrorHelper.isRetryableDetectCommandError(GuardAPIError.httpError(400, "Invalid test mode")))
        XCTAssertFalse(RequestErrorHelper.isRetryableDetectCommandError(GuardAPIError.httpError(401, "Unauthorized")))
        XCTAssertFalse(RequestErrorHelper.isRetryableDetectCommandError(GuardAPIError.invalidURL))
    }

    func testDetectCalibrationHelpersAndOutcomes() {
        XCTAssertTrue(DetectCalibrationHelper.requiresCalibration(placement: .door))
        XCTAssertTrue(DetectCalibrationHelper.requiresCalibration(placement: .window))
        XCTAssertFalse(DetectCalibrationHelper.requiresCalibration(placement: .wall))

        let wallDetect = DetectSensor(nodeId: "18b4300000000009", placement: "WALL", fixtureLabel: "Hallway Motion")
        let windowDetect = DetectSensor(nodeId: "18b430000000000a", placement: "WINDOW", fixtureLabel: "Kitchen Window")
        XCTAssertFalse(DetectCalibrationHelper.requiresCalibration(detect: wallDetect))
        XCTAssertTrue(DetectCalibrationHelper.requiresCalibration(detect: windowDetect))

        XCTAssertEqual(DetectCalibrationHelper.fixtureNoun(for: .door), "door")
        XCTAssertEqual(DetectCalibrationHelper.fixtureNoun(for: .window), "window")
        XCTAssertEqual(DetectCalibrationHelper.normalizedOpenCloseState("  closed "), "CLOSED")
        XCTAssertEqual(DetectCalibrationHelper.normalizedOpenCloseState(nil), "UNKNOWN")
        XCTAssertTrue(DetectCalibrationHelper.matchesTarget("open", target: .open))
        XCTAssertFalse(DetectCalibrationHelper.matchesTarget("OPEN", target: .closed))

        // Freshly reset Detect stuck at OPEN requires explicit user confirmation before polling OPEN
        XCTAssertTrue(DetectCalibrationHelper.needsManualConfirmationBeforePolling(currentRawState: "OPEN", target: .open))
        XCTAssertFalse(DetectCalibrationHelper.needsManualConfirmationBeforePolling(currentRawState: "CLOSED", target: .open))
        XCTAssertFalse(DetectCalibrationHelper.needsManualConfirmationBeforePolling(currentRawState: "OPEN", target: .closed))

        // Outcome evaluation matches reference sequence rules
        let passed = DetectCalibrationHelper.evaluateOutcome(finalRawState: "CLOSED", passedChecks: 4, totalChecks: 4)
        XCTAssertEqual(passed, .passed(passedChecks: 4, totalChecks: 4))
        XCTAssertTrue(passed.isSuccess)

        let passedThree = DetectCalibrationHelper.evaluateOutcome(finalRawState: "closed", passedChecks: 3, totalChecks: 4)
        XCTAssertEqual(passedThree, .passed(passedChecks: 3, totalChecks: 4))

        let slow = DetectCalibrationHelper.evaluateOutcome(finalRawState: "CLOSED", passedChecks: 2, totalChecks: 4)
        XCTAssertEqual(slow, .passedWithWarning(passedChecks: 2, totalChecks: 4))
        XCTAssertTrue(slow.isSuccess)

        let stuckOpen = DetectCalibrationHelper.evaluateOutcome(finalRawState: "OPEN", passedChecks: 2, totalChecks: 4)
        XCTAssertEqual(stuckOpen, .needsRecalibration(reportedState: "OPEN", passedChecks: 2, totalChecks: 4))
        XCTAssertFalse(stuckOpen.isSuccess)

        // Stage progress numbering
        XCTAssertEqual(DetectCalibrationHelper.stepNumber(for: .intro), 1)
        XCTAssertEqual(DetectCalibrationHelper.stepNumber(for: .placementSettling(remainingSeconds: 10, totalSeconds: 25)), 1)
        XCTAssertEqual(DetectCalibrationHelper.stepNumber(for: .openCloseWaiting(round: 1, totalRounds: 2, expected: .open, elapsedSeconds: 4, timeoutSeconds: 30)), 2)
        XCTAssertEqual(DetectCalibrationHelper.stepNumber(for: .sendingIdle(attempt: 1, maxAttempts: 5)), 3)
        XCTAssertEqual(DetectCalibrationHelper.stepNumber(for: .finished(passed)), 3)
    }

    func testPredefinedRoomPickerSelection() {
        // Predefined room saved with mismatched where_id=0 (from older Web Portal) resolves by label
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 0, whereLabel: "Master Bedroom"), 5)
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 0, whereLabel: "office"), 14)
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 0, whereLabel: "Entryway"), 0)

        // Custom room name not in preset list gets customRoomTag instead of falling back to Entryway
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 0, whereLabel: "Living Room Door"), PredefinedRoom.customRoomTag)
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 0, whereLabel: "Sunroom"), PredefinedRoom.customRoomTag)

        // Blank label falls back to valid whereId, or 0 if unknown
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 12, whereLabel: ""), 12)
        XCTAssertEqual(PredefinedRoom.resolvePickerSelection(whereId: 999, whereLabel: ""), 0)
    }
}
