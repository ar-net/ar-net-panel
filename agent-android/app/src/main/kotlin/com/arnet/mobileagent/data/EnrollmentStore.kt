package com.arnet.mobileagent.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "enrollment")

data class EnrollmentState(
    val serverBaseUrl: String = "",
    val deviceId: String = "",
    val tenantId: String = "",
    val deviceRowId: String = "",
    val enrolled: Boolean = false,
    val heartbeatRunning: Boolean = false,
    val lastHeartbeatAt: Long = 0L,
    val lastHeartbeatError: String = "",
    val lastPendingCount: Int = 0,
)

class EnrollmentStore(private val context: Context) {
    val state: Flow<EnrollmentState> = context.dataStore.data.map { prefs ->
        EnrollmentState(
            serverBaseUrl = prefs[Keys.SERVER_URL].orEmpty(),
            deviceId = prefs[Keys.DEVICE_ID].orEmpty(),
            tenantId = prefs[Keys.TENANT_ID].orEmpty(),
            deviceRowId = prefs[Keys.DEVICE_ROW_ID].orEmpty(),
            enrolled = prefs[Keys.ENROLLED] ?: false,
            heartbeatRunning = prefs[Keys.HEARTBEAT_RUNNING] ?: false,
            lastHeartbeatAt = prefs[Keys.LAST_HEARTBEAT_AT] ?: 0L,
            lastHeartbeatError = prefs[Keys.LAST_HEARTBEAT_ERROR].orEmpty(),
            lastPendingCount = prefs[Keys.LAST_PENDING_COUNT] ?: 0,
        )
    }

    suspend fun setServerUrl(url: String) {
        context.dataStore.edit { it[Keys.SERVER_URL] = url.trim() }
    }

    suspend fun saveEnrollment(serverUrl: String, deviceId: String, tenantId: String, deviceRowId: String) {
        context.dataStore.edit {
            it[Keys.SERVER_URL] = serverUrl.trim()
            it[Keys.DEVICE_ID] = deviceId
            it[Keys.TENANT_ID] = tenantId
            it[Keys.DEVICE_ROW_ID] = deviceRowId
            it[Keys.ENROLLED] = true
            it[Keys.LAST_HEARTBEAT_ERROR] = ""
        }
    }

    suspend fun setHeartbeatRunning(running: Boolean) {
        context.dataStore.edit { it[Keys.HEARTBEAT_RUNNING] = running }
    }

    suspend fun recordHeartbeat(success: Boolean, pendingCount: Int, error: String = "") {
        context.dataStore.edit {
            if (success) {
                it[Keys.LAST_HEARTBEAT_AT] = System.currentTimeMillis()
                it[Keys.LAST_PENDING_COUNT] = pendingCount
                it[Keys.LAST_HEARTBEAT_ERROR] = ""
            } else {
                it[Keys.LAST_HEARTBEAT_ERROR] = error
            }
        }
    }

    suspend fun clearEnrollment() {
        context.dataStore.edit { it.clear() }
    }

    suspend fun ensureDeviceId(generator: () -> String): String {
        val prefs = context.dataStore.data.first()
        val existing = prefs[Keys.DEVICE_ID].orEmpty()
        if (existing.isNotBlank()) {
            return existing
        }
        val newId = generator()
        context.dataStore.edit { it[Keys.DEVICE_ID] = newId }
        return newId
    }

    private object Keys {
        val SERVER_URL = stringPreferencesKey("server_url")
        val DEVICE_ID = stringPreferencesKey("device_id")
        val TENANT_ID = stringPreferencesKey("tenant_id")
        val DEVICE_ROW_ID = stringPreferencesKey("device_row_id")
        val ENROLLED = booleanPreferencesKey("enrolled")
        val HEARTBEAT_RUNNING = booleanPreferencesKey("heartbeat_running")
        val LAST_HEARTBEAT_AT = longPreferencesKey("last_heartbeat_at")
        val LAST_HEARTBEAT_ERROR = stringPreferencesKey("last_heartbeat_error")
        val LAST_PENDING_COUNT = intPreferencesKey("last_pending_count")
    }
}