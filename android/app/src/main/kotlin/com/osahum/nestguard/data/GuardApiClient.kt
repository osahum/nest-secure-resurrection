package com.osahum.nestguard.data

import com.osahum.nestguard.model.AlarmPayload
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.CommandResult
import com.osahum.nestguard.model.DetectPairResult
import com.osahum.nestguard.model.DetectSensor
import com.osahum.nestguard.model.DetectSettingsUpdate
import com.osahum.nestguard.model.DetectsResponse
import com.osahum.nestguard.model.GuardEvent
import com.osahum.nestguard.model.GuardHardwareOptions
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.model.GuardUser
import com.osahum.nestguard.model.HealthResponse
import com.osahum.nestguard.model.HistoryResponse
import com.osahum.nestguard.model.NfcTag
import com.osahum.nestguard.model.NfcTagsResponse
import com.osahum.nestguard.model.UserSchedule
import com.osahum.nestguard.model.UsersResponse
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.sse.EventSource
import okhttp3.sse.EventSourceListener
import okhttp3.sse.EventSources

class GuardApiClient {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val optionsJson = Json(json) { encodeDefaults = true }
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    private val sseClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        // Server emits SSE keepalive comments every ~50s; a 120s read timeout detects
        // silently dropped sockets without waking the radio every 25s via HTTP/2 pings.
        .readTimeout(120, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    private val pairClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(95, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    suspend fun fetchHealth(baseUrl: String): HealthResponse = withContext(Dispatchers.IO) {
        val normalized = SettingsPrefs.normalizeUrl(baseUrl)
        if (!SettingsPrefs.isCleartextAllowed(normalized)) {
            throw IOException("HTTPS is required for non-local server addresses")
        }
        val req = Request.Builder().url("$normalized/api/v1/health").get().build()
        executeJson(req)
    }

    suspend fun fetchStatus(cfg: ServerConfig): GuardStatus = withContext(Dispatchers.IO) {
        executeJson(authedBuilder(cfg, "/api/v1/status").get().build())
    }

    suspend fun fetchHistory(
        cfg: ServerConfig,
        limit: Int = 300,
        days: Int = 10,
        deviceId: String? = null,
        category: String? = null,
    ): List<GuardEvent> = withContext(Dispatchers.IO) {
        val qs = buildString {
            append("/api/v1/history?limit=").append(limit).append("&days=").append(days)
            if (!deviceId.isNullOrBlank()) append("&device_id=").append(deviceId)
            if (!category.isNullOrBlank() && category != "all") append("&category=").append(category)
        }
        val res: HistoryResponse = executeJson(authedBuilder(cfg, qs).get().build())
        res.events
    }

    suspend fun fetchUsers(cfg: ServerConfig): List<GuardUser> = withContext(Dispatchers.IO) {
        val res: UsersResponse = executeJson(authedBuilder(cfg, "/api/v1/users").get().build())
        res.users
    }

    suspend fun createUser(
        cfg: ServerConfig,
        name: String,
        role: String,
        pin: String,
        schedule: UserSchedule = UserSchedule(),
        authPin: String? = null,
    ): GuardUser = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(
            val name: String,
            val role: String,
            val pin: String,
            val enabled: Boolean = true,
            val schedule: UserSchedule,
            val auth_pin: String? = null,
        )
        @Serializable
        data class Resp(val user: GuardUser)
        val body = json.encodeToString(Req.serializer(), Req(name, role, pin, true, schedule, authPin)).toRequestBody(jsonMedia)
        executeJson<Resp>(authedBuilder(cfg, "/api/v1/users").post(body).build()).user
    }

    suspend fun updateUser(
        cfg: ServerConfig,
        userId: String,
        name: String? = null,
        role: String? = null,
        pin: String? = null,
        enabled: Boolean? = null,
        schedule: UserSchedule? = null,
        authPin: String? = null,
    ): GuardUser = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(
            val name: String? = null,
            val role: String? = null,
            val pin: String? = null,
            val enabled: Boolean? = null,
            val schedule: UserSchedule? = null,
            val auth_pin: String? = null,
        )
        @Serializable
        data class Resp(val user: GuardUser)
        val body = json.encodeToString(Req.serializer(), Req(name, role, pin, enabled, schedule, authPin)).toRequestBody(jsonMedia)
        executeJson<Resp>(authedBuilder(cfg, "/api/v1/users/$userId").put(body).build()).user
    }

    suspend fun deleteUser(cfg: ServerConfig, userId: String, authPin: String? = null) = withContext(Dispatchers.IO) {
        val builder = authedBuilder(cfg, "/api/v1/users/$userId")
        val cleanAuth = authPin?.trim().orEmpty()
        if (cleanAuth.isNotEmpty()) {
            builder.header("X-Auth-Pin", cleanAuth)
        }
        executeRaw(builder.delete().build())
    }

    suspend fun updateSettings(
        cfg: ServerConfig,
        timezoneName: String? = null,
        utcOffsetMinutes: Int? = null,
        guardRoom: String? = null,
        guardLabel: String? = null,
    ) = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(
            val timezone_name: String? = null,
            val utc_offset_minutes: Int? = null,
            val guard_room: String? = null,
            val guard_label: String? = null,
        )
        val body = json.encodeToString(
            Req.serializer(),
            Req(timezoneName, utcOffsetMinutes, guardRoom, guardLabel),
        ).toRequestBody(jsonMedia)
        executeRaw(authedBuilder(cfg, "/api/v1/settings").put(body).build())
    }

    suspend fun armGuard(cfg: ServerConfig, mode: ArmMode, pin: String? = null): CommandResult = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(val mode: String, val pin: String? = null)
        val body = json.encodeToString(Req.serializer(), Req(mode.wireName, pin)).toRequestBody(jsonMedia)
        executeJson(authedBuilder(cfg, "/api/v1/command/arm").post(body).build())
    }

    suspend fun disarmGuard(cfg: ServerConfig, pin: String): CommandResult = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(val pin: String)
        val body = json.encodeToString(Req.serializer(), Req(pin)).toRequestBody(jsonMedia)
        executeJson(authedBuilder(cfg, "/api/v1/command/disarm").post(body).build())
    }

    suspend fun triggerTestAlarm(cfg: ServerConfig, level: String = "ALARMING") = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(val level: String)
        val body = json.encodeToString(Req.serializer(), Req(level)).toRequestBody(jsonMedia)
        executeRaw(authedBuilder(cfg, "/api/v1/test-alarm").post(body).build())
    }

    internal fun encodeGuardOptions(options: GuardHardwareOptions): String =
        optionsJson.encodeToString(GuardHardwareOptions.serializer(), options)

    suspend fun updateGuardOptions(cfg: ServerConfig, options: GuardHardwareOptions): GuardHardwareOptions =
        withContext(Dispatchers.IO) {
            @Serializable
            data class Resp(val guard_options: GuardHardwareOptions)
            val body = encodeGuardOptions(options).toRequestBody(jsonMedia)
            executeJson<Resp>(authedBuilder(cfg, "/api/v1/guard-options").put(body).build()).guard_options
        }

    suspend fun resetGuardOptions(cfg: ServerConfig): GuardHardwareOptions = withContext(Dispatchers.IO) {
        @Serializable
        data class Resp(val guard_options: GuardHardwareOptions)
        val body = "{}".toRequestBody(jsonMedia)
        executeJson<Resp>(authedBuilder(cfg, "/api/v1/guard-options/reset").post(body).build()).guard_options
    }

    suspend fun sendPanicCommand(cfg: ServerConfig, trigger: Boolean, pin: String? = null): CommandResult =
        withContext(Dispatchers.IO) {
            @Serializable
            data class Req(val action: String, val pin: String? = null)
            val body = json.encodeToString(Req.serializer(), Req(if (trigger) "TRIGGER" else "END", pin))
                .toRequestBody(jsonMedia)
            executeJson(authedBuilder(cfg, "/api/v1/command/panic").post(body).build())
        }

    suspend fun setMotionTestMode(cfg: ServerConfig, enabled: Boolean): CommandResult = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(val enabled: Boolean)
        val body = json.encodeToString(Req.serializer(), Req(enabled)).toRequestBody(jsonMedia)
        executeJson(authedBuilder(cfg, "/api/v1/command/motion-test").post(body).build())
    }

    suspend fun fetchDetects(cfg: ServerConfig): List<DetectSensor> = withContext(Dispatchers.IO) {
        val res: DetectsResponse = executeJson(authedBuilder(cfg, "/api/v1/detects").get().build())
        res.detects
    }

    suspend fun updateDetectSettings(
        cfg: ServerConfig,
        nodeId: String,
        update: DetectSettingsUpdate,
    ): DetectSensor = withContext(Dispatchers.IO) {
        @Serializable
        data class Resp(val detect: DetectSensor)
        val body = json.encodeToString(DetectSettingsUpdate.serializer(), update).toRequestBody(jsonMedia)
        executeJson<Resp>(authedBuilder(cfg, "/api/v1/detects/$nodeId/settings").put(body).build()).detect
    }

    suspend fun setDetectTestMode(cfg: ServerConfig, nodeId: String, mode: String): CommandResult =
        withContext(Dispatchers.IO) {
            @Serializable
            data class Req(val mode: String)
            val body = json.encodeToString(Req.serializer(), Req(mode)).toRequestBody(jsonMedia)
            executeJson(authedBuilder(cfg, "/api/v1/detects/$nodeId/test-mode").post(body).build())
        }

    suspend fun pairDetect(
        cfg: ServerConfig,
        setupCode: String,
        placement: String = "DOOR",
        whereId: Int = 0,
        whereLabel: String = "Entryway",
        fixtureLabel: String = "Front Door",
    ): DetectPairResult = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(
            val setup_code: String,
            val placement: String,
            val where_id: Int,
            val where_label: String,
            val fixture_label: String,
        )
        val body = json.encodeToString(
            Req.serializer(),
            Req(setupCode.trim().uppercase(), placement, whereId, whereLabel, fixtureLabel),
        ).toRequestBody(jsonMedia)
        val req = authedBuilder(cfg, "/api/v1/detects/pair").post(body).build()
        pairClient.newCall(req).execute().use { resp ->
            val text = resp.body?.string() ?: ""
            if (!resp.isSuccessful) {
                val msg = extractErrorMessage(text) ?: "HTTP ${resp.code}"
                throw IOException(msg)
            }
            json.decodeFromString(DetectPairResult.serializer(), text)
        }
    }

    suspend fun fetchNfcTags(cfg: ServerConfig): List<NfcTag> = withContext(Dispatchers.IO) {
        val res: NfcTagsResponse = executeJson(authedBuilder(cfg, "/api/v1/nfc-tags").get().build())
        res.tags
    }

    suspend fun registerNfcTag(
        cfg: ServerConfig,
        tokenId: String,
        publicKeyHex: String,
        serial: String,
        label: String,
        userId: String,
        challengeHex: String,
        signatureHex: String,
    ): Pair<NfcTag?, List<NfcTag>> = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(
            val token_id: String,
            val public_key_hex: String,
            val serial: String,
            val label: String,
            val user_id: String,
            val challenge_hex: String,
            val signature_hex: String,
        )
        @Serializable
        data class Resp(val tag: NfcTag? = null, val tags: List<NfcTag> = emptyList())
        val body = json.encodeToString(
            Req.serializer(),
            Req(tokenId, publicKeyHex, serial, label, userId, challengeHex, signatureHex),
        ).toRequestBody(jsonMedia)
        val res = executeJson<Resp>(authedBuilder(cfg, "/api/v1/nfc-tags").post(body).build())
        res.tag to res.tags
    }

    suspend fun updateNfcTag(
        cfg: ServerConfig,
        tokenId: String,
        label: String? = null,
        userId: String? = null,
        enabled: Boolean? = null,
    ): List<NfcTag> = withContext(Dispatchers.IO) {
        @Serializable
        data class Req(
            val label: String? = null,
            val user_id: String? = null,
            val enabled: Boolean? = null,
        )
        @Serializable
        data class Resp(val tags: List<NfcTag> = emptyList())
        val body = json.encodeToString(Req.serializer(), Req(label, userId, enabled)).toRequestBody(jsonMedia)
        executeJson<Resp>(authedBuilder(cfg, "/api/v1/nfc-tags/$tokenId").put(body).build()).tags
    }

    suspend fun deleteNfcTag(cfg: ServerConfig, tokenId: String): List<NfcTag> = withContext(Dispatchers.IO) {
        @Serializable
        data class Resp(val tags: List<NfcTag> = emptyList())
        executeJson<Resp>(authedBuilder(cfg, "/api/v1/nfc-tags/$tokenId").delete().build()).tags
    }

    suspend fun deleteDetect(cfg: ServerConfig, nodeId: String) = withContext(Dispatchers.IO) {
        executeRaw(authedBuilder(cfg, "/api/v1/detects/$nodeId").delete().build())
    }

    fun openEventStream(
        cfg: ServerConfig,
        monitorMode: Boolean = false,
        onState: (GuardStatus) -> Unit,
        onAlarm: (AlarmPayload) -> Unit,
        onArmChange: (GuardStatus) -> Unit,
        onConnectionChanged: (Boolean, String?) -> Unit,
    ): EventSource {
        val streamPath = if (monitorMode) "/api/v1/events?mode=monitor" else "/api/v1/events"
        val req = authedBuilder(cfg, streamPath)
            .header("Accept", "text/event-stream")
            .get()
            .build()
        return EventSources.createFactory(sseClient).newEventSource(
            req,
            object : EventSourceListener() {
                override fun onOpen(eventSource: EventSource, response: Response) {
                    onConnectionChanged(true, null)
                }

                override fun onEvent(eventSource: EventSource, id: String?, type: String?, data: String) {
                    try {
                        when (type) {
                            "state" -> onState(json.decodeFromString(GuardStatus.serializer(), data))
                            "alarm" -> onAlarm(json.decodeFromString(AlarmPayload.serializer(), data))
                            "arm_change" -> onArmChange(json.decodeFromString(GuardStatus.serializer(), data))
                        }
                    } catch (_: Exception) {
                    }
                }

                override fun onFailure(eventSource: EventSource, t: Throwable?, response: Response?) {
                    onConnectionChanged(false, t?.message ?: response?.message ?: "Connection lost")
                }

                override fun onClosed(eventSource: EventSource) {
                    onConnectionChanged(false, "Stream closed")
                }
            },
        )
    }

    private fun authedBuilder(cfg: ServerConfig, path: String): Request.Builder {
        val normalized = SettingsPrefs.normalizeUrl(cfg.baseUrl)
        if (!SettingsPrefs.isCleartextAllowed(normalized)) {
            throw IOException("HTTPS is required for non-local server addresses")
        }
        return Request.Builder()
            .url("$normalized$path")
            .header("Authorization", "Bearer ${cfg.apiToken.trim()}")
    }

    private inline fun <reified T> executeJson(request: Request): T {
        val bodyText = executeRaw(request)
        return json.decodeFromString(bodyText)
    }

    private fun executeRaw(request: Request): String {
        client.newCall(request).execute().use { resp ->
            val text = resp.body?.string() ?: ""
            if (!resp.isSuccessful) {
                val msg = extractErrorMessage(text) ?: "HTTP ${resp.code}"
                throw IOException(msg)
            }
            return text
        }
    }

    private fun extractErrorMessage(body: String): String? {
        if (body.isBlank()) return null
        return try {
            @Serializable
            data class ErrBody(val error: String? = null, val detail: String? = null)
            val parsed = json.decodeFromString(ErrBody.serializer(), body)
            parsed.error ?: parsed.detail
        } catch (_: Exception) {
            body.take(140)
        }
    }
}
