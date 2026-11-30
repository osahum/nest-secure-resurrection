package com.osahum.nestguard.ui

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.osahum.nestguard.data.GuardBleDiscovery
import com.osahum.nestguard.data.GuardBleProvisionResult
import com.osahum.nestguard.data.GuardBleProvisionStage
import com.osahum.nestguard.data.GuardBleProvisioner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Holds BLE Wi-Fi provisioning state across configuration changes (e.g. screen rotation)
 * so an active Bluetooth session or finished Node/Fabric ID result is never lost.
 */
class GuardWifiSetupViewModel(app: Application) : AndroidViewModel(app) {
    private val provisioner = GuardBleProvisioner(app.applicationContext)

    var scanning by mutableStateOf(false)
        private set
    var discovered by mutableStateOf<List<GuardBleDiscovery>>(emptyList())
        private set
    var selectedGuard by mutableStateOf<GuardBleDiscovery?>(null)

    var entryKey by mutableStateOf("")
    var wifiSsid by mutableStateOf("")
    var wifiPassword by mutableStateOf("")
    var revealWifiPass by mutableStateOf(false)

    var provisioning by mutableStateOf(false)
        private set
    var activeStage by mutableStateOf<GuardBleProvisionStage?>(null)
        private set
    var result by mutableStateOf<GuardBleProvisionResult?>(null)
        private set
    var errorMessage by mutableStateOf<String?>(null)
    var copiedHint by mutableStateOf<String?>(null)

    private var activeJob: Job? = null

    fun startScan() {
        activeJob?.cancel()
        errorMessage = null
        scanning = true
        discovered = emptyList()
        activeJob = viewModelScope.launch {
            try {
                val found = withContext(Dispatchers.IO) {
                    provisioner.scanForGuards(durationMs = 10_000L) { live ->
                        viewModelScope.launch(Dispatchers.Main) {
                            discovered = live
                        }
                    }
                }
                discovered = found
                if (found.size == 1 && selectedGuard == null) {
                    selectedGuard = found.first()
                } else if (found.isEmpty()) {
                    errorMessage = "No Nest Guard found over Bluetooth. Make sure it is plugged in, nearby, and press its center button to wake it up."
                }
            } catch (_: TimeoutCancellationException) {
                errorMessage = "Bluetooth scan timed out. Make sure Bluetooth is enabled and stay near your Nest Guard."
            } catch (_: CancellationException) {
                // User cancelled or restarted scan.
            } catch (e: Exception) {
                errorMessage = e.message ?: "Bluetooth scan failed."
            } finally {
                scanning = false
            }
        }
    }

    fun startProvisioning() {
        val target = selectedGuard ?: return
        activeJob?.cancel()
        errorMessage = null
        result = null
        provisioning = true
        activeStage = GuardBleProvisionStage.CONNECTING
        activeJob = viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    provisioner.provisionWifi(
                        deviceAddress = target.address,
                        peerNodeId = target.nodeId,
                        entryKey = entryKey,
                        ssid = wifiSsid,
                        wifiPassword = wifiPassword,
                        onStage = { st ->
                            viewModelScope.launch(Dispatchers.Main) { activeStage = st }
                        },
                    )
                }
                result = res
            } catch (_: TimeoutCancellationException) {
                errorMessage = "Timed out waiting for Nest Guard over Bluetooth. Move closer, press its center Info button to wake it, and try again."
            } catch (_: CancellationException) {
                // User tapped Cancel or navigated back.
            } catch (e: Exception) {
                errorMessage = e.message ?: "Could not provision Wi-Fi on Nest Guard."
            } finally {
                provisioning = false
            }
        }
    }

    fun cancelActive() {
        activeJob?.cancel()
        activeJob = null
        scanning = false
        provisioning = false
        activeStage = null
    }

    fun resetSelection() {
        cancelActive()
        selectedGuard = null
        result = null
        errorMessage = null
    }

    override fun onCleared() {
        super.onCleared()
        activeJob?.cancel()
    }
}
