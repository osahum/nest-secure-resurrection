package com.osahum.nestguard.alarm

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.provider.Settings
import androidx.core.app.NotificationCompat
import com.osahum.nestguard.MainActivity
import com.osahum.nestguard.model.AlarmPayload
import com.osahum.nestguard.ui.alarm.AlarmAlertActivity

object AlarmNotificationManager {
    const val CHANNEL_MONITOR = "guard_monitor_service"
    const val CHANNEL_ALARM_CRITICAL = "guard_alarm_critical"
    const val CHANNEL_PREALARM = "guard_prealarm"
    const val CHANNEL_ACTIVITY = "guard_activity"

    const val NOTIF_MONITOR_ID = 1001
    const val NOTIF_ALARM_ID = 2001
    const val NOTIF_ACTIVITY_ID = 3001

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val monitor = NotificationChannel(
            CHANNEL_MONITOR,
            "Nest Guard Live Connection",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps live security monitoring active over your local home server"
            setShowBadge(false)
        }

        val alarmAttrs = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_ALARM)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()

        val critical = NotificationChannel(
            CHANNEL_ALARM_CRITICAL,
            "Intrusion & Critical Alarms",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Full-screen urgent intrusion and tamper alerts"
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 400, 180, 400, 400)
            setBypassDnd(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            setSound(Settings.System.DEFAULT_ALARM_ALERT_URI, alarmAttrs)
        }

        val prealarm = NotificationChannel(
            CHANNEL_PREALARM,
            "Entry Countdown Warnings",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Alerts when someone enters and the disarm countdown starts"
            enableVibration(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }

        val activity = NotificationChannel(
            CHANNEL_ACTIVITY,
            "Arm, Disarm & Power Updates",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Status updates when security mode or AC power changes"
        }

        nm.createNotificationChannels(listOf(monitor, critical, prealarm, activity))
    }

    fun buildMonitorNotification(context: Context, subtitle: String): Notification {
        ensureChannels(context)
        val openIntent = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(context, CHANNEL_MONITOR)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Nest Guard")
            .setContentText(subtitle)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .build()
    }

    fun showAlarmNotification(context: Context, alarm: AlarmPayload) {
        ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val fullScreenIntent = Intent(context, AlarmAlertActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(AlarmAlertActivity.EXTRA_LEVEL, alarm.level)
            putExtra(AlarmAlertActivity.EXTRA_SOURCE, alarm.source)
            putExtra(AlarmAlertActivity.EXTRA_PREALARM_SEC, alarm.prealarmDurationSec)
            putExtra(AlarmAlertActivity.EXTRA_ARM_MODE, alarm.armMode)
            putExtra(AlarmAlertActivity.EXTRA_IS_TEST, alarm.test)
        }
        val fullScreenPending = PendingIntent.getActivity(
            context,
            2001,
            fullScreenIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val isCritical = alarm.level == "ALARMING"
        val channelId = if (isCritical) CHANNEL_ALARM_CRITICAL else CHANNEL_PREALARM
        val title = if (isCritical) "ALARM — Security Triggered" else "Entry Countdown Active"
        val body = if (isCritical) {
            "${alarm.source}. Tap to enter PIN and turn off alarm."
        } else {
            "${alarm.source} • ${alarm.prealarmDurationSec}s to disarm"
        }

        val notif = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(false)
            .setOngoing(isCritical)
            .setContentIntent(fullScreenPending)
            .setFullScreenIntent(fullScreenPending, true)
            .build()

        nm.notify(NOTIF_ALARM_ID, notif)
    }

    fun cancelAlarmNotification(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(NOTIF_ALARM_ID)
    }

    fun showActivityNotification(context: Context, title: String, body: String) {
        ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val openIntent = PendingIntent.getActivity(
            context,
            3001,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(context, CHANNEL_ACTIVITY)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        nm.notify(NOTIF_ACTIVITY_ID, notif)
    }
}
