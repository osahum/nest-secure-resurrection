package com.osahum.nestguard.data

import android.content.Context
import com.osahum.nestguard.BuildConfig
import com.osahum.nestguard.model.EmergencyContact
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

data class ServerConfig(
    val baseUrl: String = DEFAULT_URL,
    val apiToken: String = DEFAULT_TOKEN,
    val homeName: String = "Home",
    val backgroundMonitorEnabled: Boolean = true,
    val passcodeToArm: Boolean = false,
    val preAlarmPhoneAlert: Boolean = true,
    val powerAndOfflineAlerts: Boolean = true,
    val remindMeEnabled: Boolean = false,
    val remindMeTimeMinutes: Int = 22 * 60 + 30,
    val emergencyContacts: List<EmergencyContact> = emptyList(),
) {
    val isConfigured: Boolean get() = baseUrl.isNotBlank() && apiToken.isNotBlank()

    fun resetAlarmOptionsToDefaults(): ServerConfig = copy(
        passcodeToArm = false,
        preAlarmPhoneAlert = true,
        powerAndOfflineAlerts = true,
        remindMeEnabled = false,
        remindMeTimeMinutes = 22 * 60 + 30,
    )

    companion object {
        val DEFAULT_URL: String = BuildConfig.DEFAULT_SERVER_URL
        val DEFAULT_TOKEN: String = BuildConfig.DEFAULT_API_TOKEN
    }
}

class SettingsPrefs(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    private fun migrateDefaultsOnce() {
        if (prefs.getBoolean(KEY_DEFAULTS_SEEDED, false)) return
        val edit = prefs.edit()
        val savedUrl = prefs.getString(KEY_BASE_URL, null)?.trim().orEmpty().trimEnd('/')
        if (savedUrl.isEmpty() && ServerConfig.DEFAULT_URL.isNotBlank()) {
            edit.putString(KEY_BASE_URL, ServerConfig.DEFAULT_URL)
        }
        val savedToken = prefs.getString(KEY_API_TOKEN, null)?.trim().orEmpty()
        if (savedToken.isEmpty() && ServerConfig.DEFAULT_TOKEN.isNotBlank()) {
            edit.putString(KEY_API_TOKEN, ServerConfig.DEFAULT_TOKEN)
        }
        edit.putBoolean(KEY_DEFAULTS_SEEDED, true).apply()
    }

    fun load(): ServerConfig {
        migrateDefaultsOnce()
        val contactsRaw = prefs.getString(KEY_EMERGENCY_CONTACTS, null)
        val contacts = if (!contactsRaw.isNullOrBlank()) {
            try {
                json.decodeFromString(ListSerializer(EmergencyContact.serializer()), contactsRaw)
            } catch (_: Exception) {
                emptyList()
            }
        } else {
            emptyList()
        }
        return ServerConfig(
            baseUrl = normalizeUrl(prefs.getString(KEY_BASE_URL, ServerConfig.DEFAULT_URL) ?: ServerConfig.DEFAULT_URL),
            apiToken = (prefs.getString(KEY_API_TOKEN, ServerConfig.DEFAULT_TOKEN) ?: ServerConfig.DEFAULT_TOKEN).trim(),
            homeName = (prefs.getString(KEY_HOME_NAME, "Home") ?: "Home").trim().ifEmpty { "Home" },
            backgroundMonitorEnabled = prefs.getBoolean(KEY_BG_MONITOR, true),
            passcodeToArm = prefs.getBoolean(KEY_PASSCODE_TO_ARM, false),
            preAlarmPhoneAlert = prefs.getBoolean(KEY_PREALARM_ALERT, true),
            powerAndOfflineAlerts = prefs.getBoolean(KEY_POWER_OFFLINE_ALERTS, true),
            remindMeEnabled = prefs.getBoolean(KEY_REMIND_ME_ENABLED, false),
            remindMeTimeMinutes = prefs.getInt(KEY_REMIND_ME_MIN, 22 * 60 + 30),
            emergencyContacts = contacts,
        )
    }

    fun save(config: ServerConfig) {
        val contactsJson = json.encodeToString(ListSerializer(EmergencyContact.serializer()), config.emergencyContacts)
        prefs.edit()
            .putString(KEY_BASE_URL, normalizeUrl(config.baseUrl))
            .putString(KEY_API_TOKEN, config.apiToken.trim())
            .putString(KEY_HOME_NAME, config.homeName.trim().ifEmpty { "Home" })
            .putBoolean(KEY_BG_MONITOR, config.backgroundMonitorEnabled)
            .putBoolean(KEY_PASSCODE_TO_ARM, config.passcodeToArm)
            .putBoolean(KEY_PREALARM_ALERT, config.preAlarmPhoneAlert)
            .putBoolean(KEY_POWER_OFFLINE_ALERTS, config.powerAndOfflineAlerts)
            .putBoolean(KEY_REMIND_ME_ENABLED, config.remindMeEnabled)
            .putInt(KEY_REMIND_ME_MIN, config.remindMeTimeMinutes.coerceIn(0, 1439))
            .putString(KEY_EMERGENCY_CONTACTS, contactsJson)
            .apply()
    }

    fun getLastRemindDayKey(): String = prefs.getString(KEY_LAST_REMIND_DAY, "") ?: ""

    fun setLastRemindDayKey(dayKey: String) {
        prefs.edit().putString(KEY_LAST_REMIND_DAY, dayKey).apply()
    }

    companion object {
        private const val PREFS_NAME = "nest_guard_prefs"
        private const val KEY_BASE_URL = "base_url"
        private const val KEY_API_TOKEN = "api_token"
        private const val KEY_DEFAULTS_SEEDED = "defaults_seeded_v1"
        private const val KEY_HOME_NAME = "home_name"
        private const val KEY_BG_MONITOR = "bg_monitor"
        private const val KEY_PASSCODE_TO_ARM = "passcode_to_arm"
        private const val KEY_PREALARM_ALERT = "prealarm_phone_alert"
        private const val KEY_POWER_OFFLINE_ALERTS = "power_offline_alerts"
        private const val KEY_REMIND_ME_ENABLED = "remind_me_enabled"
        private const val KEY_REMIND_ME_MIN = "remind_me_min"
        private const val KEY_LAST_REMIND_DAY = "last_remind_day"
        private const val KEY_EMERGENCY_CONTACTS = "emergency_contacts"

        private fun isPrivateHost(value: String): Boolean {
            val host = value.substringBefore('/').substringBefore(':')
            return host == "localhost" ||
                host.endsWith(".local") ||
                Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host)
        }

        fun normalizeUrl(raw: String): String {
            val trimmed = raw.trim().trimEnd('/')
            return when {
                trimmed.isEmpty() -> ServerConfig.DEFAULT_URL
                trimmed.startsWith("http://") || trimmed.startsWith("https://") -> trimmed
                isPrivateHost(trimmed) -> "http://$trimmed"
                else -> "https://$trimmed"
            }
        }
    }
}
