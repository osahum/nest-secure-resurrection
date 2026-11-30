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
}
