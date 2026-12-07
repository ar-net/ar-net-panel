package com.arnet.mobileagent.api

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit

@Serializable
data class ApiErrorBody(val error: ApiError? = null)

@Serializable
data class ApiError(val code: String? = null, val message: String? = null)

@Serializable
data class EnrollRequest(
    @SerialName("enrollment_token") val enrollmentToken: String,
    @SerialName("device_id") val deviceId: String,
    val platform: String,
    val model: String,
    @SerialName("os_version") val osVersion: String,
    @SerialName("agent_version") val agentVersion: String,
    val meta: Map<String, String> = emptyMap(),
)

@Serializable
data class EnrollResponse(
    val id: String,
    @SerialName("tenant_id") val tenantId: String,
    @SerialName("device_id") val deviceId: String,
    val registered: Boolean = true,
)

@Serializable
data class HeartbeatRequest(
    @SerialName("tenant_id") val tenantId: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("agent_version") val agentVersion: String,
    @SerialName("os_version") val osVersion: String,
    val meta: Map<String, String> = emptyMap(),
)

@Serializable
data class PendingCommand(
    val id: String,
    val kind: String,
    val message: String = "",
)

@Serializable
data class HeartbeatResponse(
    val id: String? = null,
    val heartbeat: Boolean = false,
    @SerialName("pending_commands") val pendingCommands: List<PendingCommand> = emptyList(),
)

@Serializable
data class CommandAckRequest(
    @SerialName("tenant_id") val tenantId: String,
    @SerialName("device_id") val deviceId: String,
    val status: String,
    @SerialName("result_message") val resultMessage: String,
)

@Serializable
data class InventoryScanRequest(
    @SerialName("tenant_id") val tenantId: String,
    @SerialName("device_id") val deviceId: String,
    val barcode: String,
    @SerialName("audit_label") val auditLabel: String = "",
    val payload: Map<String, String> = emptyMap(),
)

@Serializable
data class InventoryScanResponse(
    val id: String? = null,
    val barcode: String? = null,
    @SerialName("match_status") val matchStatus: String? = null,
    @SerialName("matched_asset_id") val matchedAssetId: String? = null,
    @SerialName("audit_label") val auditLabel: String? = null,
)

class MdmApi(baseUrl: String) {
    private val root = baseUrl.trimEnd('/')
    private val json = Json { ignoreUnknownKeys = true }
    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .build()
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    fun enroll(req: EnrollRequest): EnrollResponse =
        post("/api/v1/mobile/public/enroll", json.encodeToString(req)) { body ->
            json.decodeFromString<EnrollResponse>(body)
        }

    fun heartbeat(req: HeartbeatRequest): HeartbeatResponse =
        post("/api/v1/mobile/public/heartbeat", json.encodeToString(req)) { body ->
            json.decodeFromString<HeartbeatResponse>(body)
        }

    fun ackCommand(commandId: String, req: CommandAckRequest) {
        post("/api/v1/mobile/public/commands/$commandId/ack", json.encodeToString(req)) { }
    }

    fun inventoryScan(req: InventoryScanRequest): InventoryScanResponse =
        post("/api/v1/mobile/public/inventory/scan", json.encodeToString(req)) { body ->
            json.decodeFromString<InventoryScanResponse>(body)
        }

    private fun <T> post(path: String, payload: String, parse: (String) -> T): T {
        val request = Request.Builder()
            .url("$root$path")
            .post(payload.toRequestBody(jsonMedia))
            .header("Accept", "application/json")
            .build()
        client.newCall(request).execute().use { response ->
            val text = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                val err = runCatching { json.decodeFromString<ApiErrorBody>(text) }.getOrNull()
                val msg = err?.error?.message ?: text.ifBlank { response.message }
                throw MdmApiException(response.code, err?.error?.code, msg)
            }
            return parse(text)
        }
    }
}

class MdmApiException(val httpCode: Int, val code: String?, override val message: String) : Exception(message)