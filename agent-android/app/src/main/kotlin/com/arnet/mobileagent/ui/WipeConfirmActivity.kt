package com.arnet.mobileagent.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import android.app.AlertDialog
import com.arnet.mobileagent.R
import com.arnet.mobileagent.commands.CommandExecutor

class WipeConfirmActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val commandId = intent.getStringExtra(EXTRA_COMMAND_ID).orEmpty()
        val tenantId = intent.getStringExtra(EXTRA_TENANT_ID).orEmpty()
        val deviceId = intent.getStringExtra(EXTRA_DEVICE_ID).orEmpty()
        val message = intent.getStringExtra(EXTRA_COMMAND_MESSAGE).orEmpty()
        if (commandId.isBlank() || tenantId.isBlank() || deviceId.isBlank()) {
            finish()
            return
        }
        val exec = CommandExecutor(applicationContext)
        AlertDialog.Builder(this)
            .setTitle(R.string.wipe_confirm_title)
            .setMessage(getString(R.string.wipe_confirm_message) + "\n\n" + message)
            .setCancelable(false)
            .setPositiveButton(R.string.wipe_confirm_ok) { _, _ ->
                exec.performWipeAfterConfirmation(commandId, tenantId, deviceId, message)
                finish()
            }
            .setNegativeButton(R.string.wipe_confirm_cancel) { _, _ ->
                exec.cancelWipe(commandId, tenantId, deviceId)
                finish()
            }
            .setOnDismissListener { finish() }
            .show()
    }

    companion object {
        const val EXTRA_COMMAND_ID = "command_id"
        const val EXTRA_TENANT_ID = "tenant_id"
        const val EXTRA_DEVICE_ID = "device_id"
        const val EXTRA_COMMAND_MESSAGE = "command_message"
    }
}