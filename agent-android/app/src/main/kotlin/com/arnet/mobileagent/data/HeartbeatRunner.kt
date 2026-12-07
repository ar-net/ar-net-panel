package com.arnet.mobileagent.data

import android.content.Context
import android.os.Build
import com.arnet.mobileagent.AgentConfig
import com.arnet.mobileagent.api.HeartbeatRequest
import com.arnet.mobileagent.api.MdmApi
import com.arnet.mobileagent.commands.CommandExecutor
import kotlinx.coroutines.flow.first

suspend fun runHeartbeatOnce(context: Context): Int {
    val store = EnrollmentStore(context)
    val state = store.state.first()
    require(state.enrolled && state.serverBaseUrl.isNotBlank()) { "not enrolled" }
    val api = MdmApi(state.serverBaseUrl)
    val resp = api.heartbeat(
        HeartbeatRequest(
            tenantId = state.tenantId,
            deviceId = state.deviceId,
            agentVersion = AgentConfig.AGENT_VERSION,
            osVersion = Build.VERSION.RELEASE.orEmpty(),
        ),
    )
    CommandExecutor(context).handleCommands(
        api,
        state.tenantId,
        state.deviceId,
        resp.pendingCommands,
    )
    return resp.pendingCommands.size
}

suspend fun mdmApiForEnrolled(context: Context): MdmApi {
    val state = EnrollmentStore(context).state.first()
    require(state.serverBaseUrl.isNotBlank()) { "server URL missing" }
    return MdmApi(state.serverBaseUrl)
}