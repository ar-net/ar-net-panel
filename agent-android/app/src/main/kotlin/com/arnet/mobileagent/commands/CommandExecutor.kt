package com.arnet.mobileagent.commands

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import com.arnet.mobileagent.admin.DeviceAdminReceiver
import com.arnet.mobileagent.api.CommandAckRequest
import com.arnet.mobileagent.api.MdmApi
import com.arnet.mobileagent.api.PendingCommand
import com.arnet.mobileagent.ui.WipeConfirmActivity

class CommandExecutor(private val context: Context) {
    fun handleCommands(
        api: MdmApi,
        tenantId: String,
        deviceId: String,
        commands: List<PendingCommand>,
    ) {
        for (cmd in commands) {
            when (cmd.kind.lowercase()) {
                "lock" -> executeLock(api, tenantId, deviceId, cmd)
                "unlock" -> executeUnlock(api, tenantId, deviceId, cmd)
                "wipe" -> executeWipeStub(api, tenantId, deviceId, cmd)
                else -> ack(
                    api,
                    tenantId,
                    deviceId,
                    cmd.id,
                    failed = true,
                    "Nieznany kind: ${cmd.kind}",
                )
            }
        }
    }

    private fun executeLock(api: MdmApi, tenantId: String, deviceId: String, cmd: PendingCommand) {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admin = ComponentName(context, DeviceAdminReceiver::class.java)
        if (!dpm.isAdminActive(admin)) {
            ack(api, tenantId, deviceId, cmd.id, failed = true, "Brak aktywnego administratora urządzenia (lock).")
            return
        }
        runCatching {
            dpm.lockNow()
            ack(api, tenantId, deviceId, cmd.id, failed = false, "Ekran zablokowany (lockNow). ${cmd.message}")
        }.onFailure { e ->
            ack(api, tenantId, deviceId, cmd.id, failed = true, e.message ?: "lock failed")
        }
    }

    private fun executeUnlock(api: MdmApi, tenantId: String, deviceId: String, cmd: PendingCommand) {
        // Standard Device Admin / profile nie odblokowuje PIN-u użytkownika.
        ack(
            api,
            tenantId,
            deviceId,
            cmd.id,
            failed = false,
            "unlock: odblokowanie PIN nie jest wspierane bez Device Owner; ${cmd.message}",
        )
    }

    private fun executeWipeStub(api: MdmApi, tenantId: String, deviceId: String, cmd: PendingCommand) {
        val intent = Intent(context, WipeConfirmActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(WipeConfirmActivity.EXTRA_COMMAND_ID, cmd.id)
            putExtra(WipeConfirmActivity.EXTRA_COMMAND_MESSAGE, cmd.message)
            putExtra(WipeConfirmActivity.EXTRA_TENANT_ID, tenantId)
            putExtra(WipeConfirmActivity.EXTRA_DEVICE_ID, deviceId)
        }
        context.startActivity(intent)
        // Potwierdzenie i ack w WipeConfirmActivity.
    }

    private fun ack(
        api: MdmApi,
        tenantId: String,
        deviceId: String,
        commandId: String,
        failed: Boolean,
        message: String,
    ) {
        runCatching {
            api.ackCommand(
                commandId,
                CommandAckRequest(
                    tenantId = tenantId,
                    deviceId = deviceId,
                    status = if (failed) "failed" else "done",
                    resultMessage = message,
                ),
            )
        }
    }

    fun performWipeAfterConfirmation(commandId: String, tenantId: String, deviceId: String, message: String) {
        val api = kotlinx.coroutines.runBlocking {
            com.arnet.mobileagent.data.mdmApiForEnrolled(context)
        }
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admin = ComponentName(context, DeviceAdminReceiver::class.java)
        if (!dpm.isAdminActive(admin)) {
            ack(api, tenantId, deviceId, commandId, failed = true, "Brak administratora — wipe anulowany.")
            return
        }
        runCatching {
            ack(api, tenantId, deviceId, commandId, failed = false, "Wipe potwierdzony; wipeData(0). $message")
            dpm.wipeData(0)
        }.onFailure { e ->
            ack(api, tenantId, deviceId, commandId, failed = true, e.message ?: "wipe failed")
        }
    }

    fun cancelWipe(commandId: String, tenantId: String, deviceId: String) {
        val api = kotlinx.coroutines.runBlocking {
            com.arnet.mobileagent.data.mdmApiForEnrolled(context)
        }
        ack(api, tenantId, deviceId, commandId, failed = true, "Wipe odrzucony przez użytkownika.")
    }
}