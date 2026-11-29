package com.osahum.nestguard.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.osahum.nestguard.BuildConfig
import com.osahum.nestguard.model.EmergencyContact
import java.net.URI
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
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

    private fun getOrCreateSecretKey(): SecretKey? {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            (ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey) ?: run {
                val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
                val spec = KeyGenParameterSpec.Builder(
                    KEYSTORE_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
                gen.init(spec)
                gen.generateKey()
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun encryptToken(plain: String): String? {
        if (plain.isEmpty()) return ""
        val key = getOrCreateSecretKey() ?: return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
            val ct = Base64.encodeToString(cipher.doFinal(plain.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
            "$iv:$ct"
        } catch (_: Throwable) {
            null
        }
    }

    private fun decryptToken(encoded: String): String? {
        if (encoded.isEmpty()) return ""
        val parts = encoded.split(':')
        if (parts.size != 2) return null
        val key = getOrCreateSecretKey() ?: return null
        return try {
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val ct = Base64.decode(parts[1], Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }
    }

    private fun storeApiToken(edit: android.content.SharedPreferences.Editor, token: String) {
        val clean = token.trim()
        val encrypted = encryptToken(clean)
        if (encrypted != null) {
            edit.putString(KEY_API_TOKEN_ENC, encrypted)
            edit.remove(KEY_API_TOKEN)
        } else {
            edit.putString(KEY_API_TOKEN, clean)
        }
    }

    private fun readApiToken(): String {
        val enc = prefs.getString(KEY_API_TOKEN_ENC, null)
        if (!enc.isNullOrBlank()) {
            val dec = decryptToken(enc)
            if (dec != null) return dec.trim()
        }
        val legacyPlain = prefs.getString(KEY_API_TOKEN, null)?.trim().orEmpty()
        if (legacyPlain.isNotEmpty()) {
            // Transparently migrate plaintext SharedPreferences token to Android Keystore encryption
            val encrypted = encryptToken(legacyPlain)
            if (encrypted != null) {
                prefs.edit().putString(KEY_API_TOKEN_ENC, encrypted).remove(KEY_API_TOKEN).apply()
            }
            return legacyPlain
        }
        return ServerConfig.DEFAULT_TOKEN.trim()
    }

    private fun migrateDefaultsOnce() {
        if (prefs.getBoolean(KEY_DEFAULTS_SEEDED, false)) return
        val edit = prefs.edit()
        val savedUrl = prefs.getString(KEY_BASE_URL, null)?.trim().orEmpty().trimEnd('/')
        if (savedUrl.isEmpty() && ServerConfig.DEFAULT_URL.isNotBlank()) {
            edit.putString(KEY_BASE_URL, ServerConfig.DEFAULT_URL)
        }
        val savedToken = readApiToken()
        if (savedToken.isEmpty() && ServerConfig.DEFAULT_TOKEN.isNotBlank()) {
            storeApiToken(edit, ServerConfig.DEFAULT_TOKEN)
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
            apiToken = readApiToken(),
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
        val edit = prefs.edit()
            .putString(KEY_BASE_URL, normalizeUrl(config.baseUrl))
            .putString(KEY_HOME_NAME, config.homeName.trim().ifEmpty { "Home" })
            .putBoolean(KEY_BG_MONITOR, config.backgroundMonitorEnabled)
            .putBoolean(KEY_PASSCODE_TO_ARM, config.passcodeToArm)
            .putBoolean(KEY_PREALARM_ALERT, config.preAlarmPhoneAlert)
            .putBoolean(KEY_POWER_OFFLINE_ALERTS, config.powerAndOfflineAlerts)
            .putBoolean(KEY_REMIND_ME_ENABLED, config.remindMeEnabled)
            .putInt(KEY_REMIND_ME_MIN, config.remindMeTimeMinutes.coerceIn(0, 1439))
            .putString(KEY_EMERGENCY_CONTACTS, contactsJson)
        storeApiToken(edit, config.apiToken)
        edit.apply()
    }

    fun getLastRemindDayKey(): String = prefs.getString(KEY_LAST_REMIND_DAY, "") ?: ""

    fun setLastRemindDayKey(dayKey: String) {
        prefs.edit().putString(KEY_LAST_REMIND_DAY, dayKey).apply()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "nest_guard_api_token_v1"
        private const val PREFS_NAME = "nest_guard_prefs"
        private const val KEY_BASE_URL = "base_url"
        private const val KEY_API_TOKEN = "api_token"
        private const val KEY_API_TOKEN_ENC = "api_token_enc"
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

        fun isPrivateHost(value: String): Boolean {
            val host = value.trim().lowercase().substringBefore('/').substringBefore(':').trim('[', ']')
            if (host == "localhost" || host == "::1" || host.endsWith(".local")) return true
            val parts = host.split('.')
            if (parts.size != 4) return false
            val octets = parts.map { it.toIntOrNull() ?: return false }
            if (octets.any { it < 0 || it > 255 }) return false
            return octets[0] == 10 ||
                octets[0] == 127 ||
                (octets[0] == 172 && octets[1] in 16..31) ||
                (octets[0] == 192 && octets[1] == 168) ||
                (octets[0] == 100 && octets[1] in 64..127) ||
                (octets[0] == 169 && octets[1] == 254)
        }

        fun isCleartextAllowed(url: String): Boolean {
            val trimmed = url.trim()
            if (trimmed.startsWith("https://", ignoreCase = true)) return true
            if (!trimmed.startsWith("http://", ignoreCase = true)) return false
            val host = try {
                URI(trimmed).host.orEmpty()
            } catch (_: Exception) {
                ""
            }
            return host.isNotEmpty() && isPrivateHost(host)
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
