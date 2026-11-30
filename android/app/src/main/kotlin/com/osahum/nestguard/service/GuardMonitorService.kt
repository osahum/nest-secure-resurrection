package com.osahum.nestguard.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import com.osahum.nestguard.alarm.AlarmNotificationManager
import com.osahum.nestguard.alarm.AlarmSoundPlayer
import com.osahum.nestguard.data.GuardApiClient
import com.osahum.nestguard.data.ServerConfig
import com.osahum.nestguard.data.SettingsPrefs
import com.osahum.nestguard.model.AlarmPayload
import com.osahum.nestguard.model.AlarmState
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.ArmState
import com.osahum.nestguard.model.GuardStatus
import com.osahum.nestguard.ui.alarm.AlarmAlertActivity
import java.util.Calendar
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import okhttp3.sse.EventSource

class GuardMonitorService : Service() {
    private val apiClient = GuardApiClient()
    private val scheduler = Executors.newSingleThreadScheduledExecutor()
    @Volatile
    private var eventSource: EventSource? = null
    @Volatile
    private var reconnectFuture: ScheduledFuture<*>? = null
    @Volatile
    private var remindMeFuture: ScheduledFuture<*>? = null
    @Volatile
    private var cachedConfig: ServerConfig? = null
    @Volatile
    private var stopped = false
    @Volatile
    private var backoffSeconds = 3L
    @Volatile
    private var latestStatus: GuardStatus? = null
    private var lastAlarmState: AlarmState? = null
    private var lastArmMode: ArmMode? = null
    private var lastTamper: String? = null
    private var lastAcPresent: Boolean? = null
    private var lastOnline: Boolean? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val prefs = SettingsPrefs(this)
        val cfg = prefs.load()
        cachedConfig = cfg
        if (!cfg.backgroundMonitorEnabled || !cfg.isConfigured) {
            stopSelf()
            return START_NOT_STICKY
        }

        AlarmNotificationManager.ensureChannels(this)
        val notif = AlarmNotificationManager.buildMonitorNotification(
            this,
            "Monitoring ${cfg.homeName} security live",
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                AlarmNotificationManager.NOTIF_MONITOR_ID,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(AlarmNotificationManager.NOTIF_MONITOR_ID, notif)
        }

        stopped = false
        backoffSeconds = 3L
        connectStream()
        registerNetworkCallback()
        // Only run the bedtime reminder timer when actually enabled (and every 5 min, not 60s),
        // cancelling any previously scheduled timer so repeated onStartCommand calls never stack.
        remindMeFuture?.cancel(false)
        remindMeFuture = if (cfg.remindMeEnabled) {
            scheduler.scheduleAtFixedRate({ checkRemindMe() }, 60L, 300L, TimeUnit.SECONDS)
        } else {
            null
        }
        return START_STICKY
    }

    private fun registerNetworkCallback() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // Wi-Fi <-> mobile handoff: reconnect the live stream right away.
                backoffSeconds = 2L
                if (!stopped) scheduler.execute { connectStream() }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun connectStream() {
        if (stopped) return
        val cfg = cachedConfig ?: SettingsPrefs(this).load().also { cachedConfig = it }
        if (!cfg.isConfigured) return

        reconnectFuture?.cancel(false)
        reconnectFuture = null
        eventSource?.cancel()
        // Standby monitor mode only wakes the phone for alert-worthy changes (alarm, prealarm,
        // arm/disarm, tamper, power out, offline) — ignoring routine sensor keepalives/motion chatter.
        eventSource = apiClient.openEventStream(
            cfg = cfg,
            monitorMode = true,
            onState = { status ->
                backoffSeconds = 3L
                latestStatus = status
                handleStateUpdate(status)
            },
            onAlarm = { alarm ->
                val cfgNow = cachedConfig ?: SettingsPrefs(this).load().also { cachedConfig = it }
                if (alarm.level == "ALARMING" || alarm.test || cfgNow.preAlarmPhoneAlert) {
                    triggerAlarmAlert(alarm)
                }
            },
            onArmChange = { status ->
                latestStatus = status
                handleArmNotification(status)
            },
            onConnectionChanged = { connected, _ ->
                if (!connected && !stopped) {
                    val delay = backoffSeconds
                    backoffSeconds = (backoffSeconds * 2L).coerceAtMost(120L)
                    reconnectFuture?.cancel(false)
                    reconnectFuture = scheduler.schedule({ connectStream() }, delay, TimeUnit.SECONDS)
                }
            },
        )
    }

    private fun checkRemindMe() {
        if (stopped) return
        val cfg = cachedConfig ?: return
        if (!cfg.remindMeEnabled || !cfg.isConfigured) return
        val st = latestStatus ?: return
        if (st.armMode != ArmMode.DISARMED || st.armState != ArmState.DISARMED) return

        val cal = Calendar.getInstance()
        val nowMin = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)
        if (nowMin !in cfg.remindMeTimeMinutes..(cfg.remindMeTimeMinutes + 10)) return

        val prefs = SettingsPrefs(this)
        val dayKey = "%04d-%03d".format(Locale.US, cal.get(Calendar.YEAR), cal.get(Calendar.DAY_OF_YEAR))
        if (prefs.getLastRemindDayKey() == dayKey) return
        prefs.setLastRemindDayKey(dayKey)
        AlarmNotificationManager.showActivityNotification(
            this,
            "Remind Me — Security is Off",
            "${cfg.homeName} security is still Off. Open Nest Guard to arm for the night.",
        )
    }

    private fun handleStateUpdate(status: GuardStatus) {
        val cfg = cachedConfig ?: SettingsPrefs(this).load().also { cachedConfig = it }
        val effAlarm = status.effectiveAlarmState
        val prevAlarm = lastAlarmState
        lastAlarmState = effAlarm
        if (prevAlarm != null && effAlarm != prevAlarm) {
            when (effAlarm) {
                AlarmState.ALARMING -> triggerAlarmAlert(
                    AlarmPayload(
                        level = "ALARMING",
                        source = status.triggerSummary ?: "Intrusion detected at Nest Guard",
                        prealarmDurationSec = status.prealarmDurationSec,
                        armMode = status.armMode.wireName,
                    ),
                )
                AlarmState.PREALARMING -> if (cfg.preAlarmPhoneAlert) {
                    triggerAlarmAlert(
                        AlarmPayload(
                            level = "PREALARMING",
                            source = status.triggerSummary ?: "Entry countdown active",
                            prealarmDurationSec = status.prealarmDurationSec,
                            armMode = status.armMode.wireName,
                        ),
                    )
                }
                AlarmState.NOT_ALARMING -> {
                    AlarmSoundPlayer.stopAlarm()
                    AlarmNotificationManager.cancelAlarmNotification(this)
                }
            }
        }

        val prevTamper = lastTamper
        lastTamper = status.tamperState
        if (prevTamper != null && prevTamper != "TAMPERED" && status.tamperState == "TAMPERED") {
            AlarmNotificationManager.showActivityNotification(
                this,
                "Tamper Alert — Nest Guard",
                "Nest Guard tamper sensor triggered",
            )
        }

        if (cfg.powerAndOfflineAlerts) {
            val prevAc = lastAcPresent
            lastAcPresent = status.power.acPresent
            if (prevAc == true && !status.power.acPresent) {
                AlarmNotificationManager.showActivityNotification(
                    this,
                    "Power Outage — Nest Guard",
                    "Switched to backup battery (${status.power.batteryPct ?: 100}%)",
                )
            } else if (prevAc == false && status.power.acPresent) {
                AlarmNotificationManager.showActivityNotification(
                    this,
                    "Mains Power Restored — Nest Guard",
                    "Nest Guard is back on wall power",
                )
            }

            val prevOnline = lastOnline
            lastOnline = status.online
            if (prevOnline == true && !status.online) {
                AlarmNotificationManager.showActivityNotification(
                    this,
                    "Nest Guard Offline",
                    "Lost connection to your Home Hub",
                )
            }
        } else {
            lastAcPresent = status.power.acPresent
            lastOnline = status.online
        }
    }

    private fun handleArmNotification(status: GuardStatus) {
        val prev = lastArmMode
        lastArmMode = status.armMode
        if (prev != null && prev != status.armMode) {
            val title = when (status.armMode) {
                ArmMode.DISARMED -> "Security set to Off"
                ArmMode.HOME_AND_GUARDING -> "Home & Guarding"
                ArmMode.AWAY_AND_GUARDING -> "Away & Guarding"
            }
            val body = if (status.armState == ArmState.ARMING) {
                "Exit countdown (${status.exitAllowanceSec}s) active"
            } else {
                "Nest Guard security mode updated"
            }
            AlarmNotificationManager.showActivityNotification(this, title, body)
        }
    }

    private fun triggerAlarmAlert(alarm: AlarmPayload) {
        val urgent = alarm.level == "ALARMING"
        AlarmSoundPlayer.startAlarm(this, urgent = urgent)
        AlarmNotificationManager.showAlarmNotification(this, alarm)
        try {
            val launch = Intent(this, AlarmAlertActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(AlarmAlertActivity.EXTRA_LEVEL, alarm.level)
                putExtra(AlarmAlertActivity.EXTRA_SOURCE, alarm.source)
                putExtra(AlarmAlertActivity.EXTRA_PREALARM_SEC, alarm.prealarmDurationSec)
                putExtra(AlarmAlertActivity.EXTRA_ARM_MODE, alarm.armMode)
                putExtra(AlarmAlertActivity.EXTRA_IS_TEST, alarm.test)
            }
            startActivity(launch)
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        stopped = true
        reconnectFuture?.cancel(false)
        remindMeFuture?.cancel(false)
        networkCallback?.let {
            try {
                (getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager)?.unregisterNetworkCallback(it)
            } catch (_: Exception) {
            }
        }
        eventSource?.cancel()
        scheduler.shutdownNow()
        super.onDestroy()
    }

    companion object {
        fun syncServiceState(context: Context) {
            val cfg = SettingsPrefs(context).load()
            val intent = Intent(context, GuardMonitorService::class.java)
            if (cfg.backgroundMonitorEnabled && cfg.isConfigured) {
                context.startForegroundService(intent)
            } else {
                context.stopService(intent)
            }
        }
    }
}
