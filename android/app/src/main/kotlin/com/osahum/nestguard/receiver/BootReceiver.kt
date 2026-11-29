package com.osahum.nestguard.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.osahum.nestguard.service.GuardMonitorService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            GuardMonitorService.syncServiceState(context)
        }
    }
}
