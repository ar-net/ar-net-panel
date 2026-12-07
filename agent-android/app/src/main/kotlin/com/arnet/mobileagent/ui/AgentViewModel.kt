package com.arnet.mobileagent.ui

import android.app.Application
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.os.Build
import android.provider.Settings
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.arnet.mobileagent.AgentConfig
import com.arnet.mobileagent.admin.DeviceAdminReceiver
import com.arnet.mobileagent.api.EnrollRequest
import com.arnet.mobileagent.api.InventoryScanRequest
import com.arnet.mobileagent.api.MdmApi
import com.arnet.mobileagent.api.MdmApiException
import com.arnet.mobileagent.data.EnrollmentState
import com.arnet.mobileagent.data.EnrollmentStore
import com.arnet.mobileagent.data.runHeartbeatOnce
import com.arnet.mobileagent.work.HeartbeatForegroundService
import com.arnet.mobileagent.work.HeartbeatWorker
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.util.UUID

class AgentViewModel(app: Application) : AndroidViewModel(app) {
    private val store = EnrollmentStore(app)
    val state = store.state.stateIn(viewModelScope, SharingStarted.Eagerly, EnrollmentState())

    fun setServerUrl(url: String) {
        viewModelScope.launch { store.setServerUrl(url) }
    }

    fun enroll(token: String, onResult: (String?) -> Unit) {
        viewModelScope.launch {
            val server = state.value.serverBaseUrl.trim()
            if (server.isBlank()) {
                onResult("Podaj URL panelu (np. https://panel.example.com).")
                return@launch
            }
            if (token.isBlank()) {
                onResult("Token rejestracji jest wymagany.")
                return@launch
            }
            val deviceId = store.ensureDeviceId { stableDeviceId() }
            try {
                val api = MdmApi(server)
                val resp = api.enroll(
                    EnrollRequest(
                        enrollmentToken = token.trim(),
                        deviceId = deviceId,
                        platform = AgentConfig.PLATFORM,
                        model = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
                        osVersion = Build.VERSION.RELEASE.orEmpty(),
                        agentVersion = AgentConfig.AGENT_VERSION,
                    ),
                )
                store.saveEnrollment(server, resp.deviceId, resp.tenantId, resp.id)
                onResult(null)
            } catch (e: MdmApiException) {
                onResult(e.message)
            } catch (e: Exception) {
                onResult(e.message ?: "enroll failed")
            }
        }
    }

    fun startHeartbeat(useForeground: Boolean) {
        viewModelScope.launch {
            if (!state.value.enrolled) return@launch
            store.setHeartbeatRunning(true)
            if (useForeground) {
                HeartbeatForegroundService.start(getApplication())
            } else {
                HeartbeatWorker.startLoop(getApplication())
            }
        }
    }

    fun stopHeartbeat() {
        viewModelScope.launch {
            store.setHeartbeatRunning(false)
            HeartbeatWorker.cancel(getApplication())
            HeartbeatForegroundService.stop(getApplication())
        }
    }

    fun heartbeatNow(onResult: (String?) -> Unit) {
        viewModelScope.launch {
            try {
                val n = runHeartbeatOnce(getApplication())
                onResult("OK, pending_commands=$n")
            } catch (e: Exception) {
                onResult(e.message)
            }
        }
    }

    fun resetEnrollment() {
        viewModelScope.launch {
            stopHeartbeat()
            store.clearEnrollment()
        }
    }

    fun submitInventoryScan(barcode: String, auditLabel: String, onResult: (String?) -> Unit) {
        viewModelScope.launch {
            val st = state.value
            if (!st.enrolled) {
                onResult("Najpierw zarejestruj urządzenie.")
                return@launch
            }
            val code = barcode.trim()
            if (code.isBlank()) {
                onResult("Wpisz lub zeskanuj kod kreskowy.")
                return@launch
            }
            try {
                val resp = MdmApi(st.serverBaseUrl).inventoryScan(
                    InventoryScanRequest(
                        tenantId = st.tenantId,
                        deviceId = st.deviceId,
                        barcode = code,
                        auditLabel = auditLabel.trim(),
                        payload = mapOf("source" to "android_scanner", "agent_version" to AgentConfig.AGENT_VERSION),
                    ),
                )
                val match = resp.matchStatus ?: "—"
                val asset = if (!resp.matchedAssetId.isNullOrBlank()) " → ${resp.matchedAssetId}" else ""
                onResult("OK ${resp.barcode}: $match$asset")
            } catch (e: MdmApiException) {
                onResult(e.message)
            } catch (e: Exception) {
                onResult(e.message ?: "scan failed")
            }
        }
    }

    fun isDeviceAdminActive(): Boolean {
        val ctx = getApplication<Application>()
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        val admin = ComponentName(ctx, DeviceAdminReceiver::class.java)
        return dpm.isAdminActive(admin)
    }

    private fun stableDeviceId(): String {
        val ctx = getApplication<Application>()
        val androidId = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ANDROID_ID)
        if (!androidId.isNullOrBlank() && androidId != "9774d56d682e549c") {
            return "and-$androidId"
        }
        return "and-${UUID.randomUUID()}"
    }
}