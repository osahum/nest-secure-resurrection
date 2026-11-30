import Foundation
import NestGuardCore
import Security

enum KeychainHelper {
    private static let service = "com.osahum.nestguard.keychain"
    private static let tokenAccount = "api_token_v1"

    static func saveToken(_ token: String) {
        let clean = token.trimmingCharacters(in: .whitespacesAndNewlines)
        deleteToken()
        guard !clean.isEmpty, let data = clean.data(using: .utf8) else { return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tokenAccount,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        SecItemAdd(query as CFDictionary, nil)
    }

    static func loadToken() -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tokenAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data, let str = String(data: data, encoding: .utf8) else {
            return ""
        }
        return str.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func deleteToken() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tokenAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

final class SettingsStore {
    private let defaults = UserDefaults.standard

    private enum Keys {
        static let baseUrl = "nsr.base_url"
        static let homeName = "nsr.home_name"
        static let passcodeToArm = "nsr.passcode_to_arm"
        static let preAlarmAlert = "nsr.prealarm_alert"
        static let powerOfflineAlerts = "nsr.power_offline_alerts"
        static let emergencyContacts = "nsr.emergency_contacts"
    }

    func load() -> ServerConfig {
        let contacts: [EmergencyContact]
        if let raw = defaults.data(forKey: Keys.emergencyContacts),
           let decoded = try? JSONDecoder().decode([EmergencyContact].self, from: raw) {
            contacts = decoded
        } else {
            contacts = []
        }
        let hasPreAlarmKey = defaults.object(forKey: Keys.preAlarmAlert) != nil
        let hasPowerKey = defaults.object(forKey: Keys.powerOfflineAlerts) != nil
        return ServerConfig(
            baseUrl: ServerURLPolicy.normalizeURL(defaults.string(forKey: Keys.baseUrl) ?? ""),
            apiToken: KeychainHelper.loadToken(),
            homeName: (defaults.string(forKey: Keys.homeName) ?? "Home").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Home" : (defaults.string(forKey: Keys.homeName) ?? "Home"),
            passcodeToArm: defaults.bool(forKey: Keys.passcodeToArm),
            preAlarmPhoneAlert: hasPreAlarmKey ? defaults.bool(forKey: Keys.preAlarmAlert) : true,
            powerAndOfflineAlerts: hasPowerKey ? defaults.bool(forKey: Keys.powerOfflineAlerts) : true,
            emergencyContacts: contacts
        )
    }

    func save(_ config: ServerConfig) {
        defaults.set(ServerURLPolicy.normalizeURL(config.baseUrl), forKey: Keys.baseUrl)
        defaults.set(config.homeName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Home" : config.homeName, forKey: Keys.homeName)
        defaults.set(config.passcodeToArm, forKey: Keys.passcodeToArm)
        defaults.set(config.preAlarmPhoneAlert, forKey: Keys.preAlarmAlert)
        defaults.set(config.powerAndOfflineAlerts, forKey: Keys.powerOfflineAlerts)
        if let data = try? JSONEncoder().encode(config.emergencyContacts) {
            defaults.set(data, forKey: Keys.emergencyContacts)
        }
        KeychainHelper.saveToken(config.apiToken)
    }
}
