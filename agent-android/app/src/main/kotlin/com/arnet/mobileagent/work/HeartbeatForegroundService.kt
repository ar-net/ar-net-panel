package com.arnet.mobileagent.work

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.arnet.mobileagent.R
import com.arnet.mobileagent.data.EnrollmentStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Foreground wrapper that keeps the WorkManager heartbeat loop marked active while visible. */
class HeartbeatForegroundService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, buildNotification())
        scope.launch {
            EnrollmentStore(applicationContext).setHeartbeatRunning(true)
            HeartbeatWorker.startLoop(applicationContext)
        }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.launch {
            EnrollmentStore(applicationContext).setHeartbeatRunning(false)
        }
        scope.cancel()
        HeartbeatWorker.cancel(applicationContext)
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Ar-Net heartbeat", NotificationManager.IMPORTANCE_LOW),
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.heartbeat_notification_title))
            .setContentText(getString(R.string.heartbeat_notification_text))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_STOP = "com.arnet.mobileagent.STOP_HEARTBEAT_FG"
        private const val CHANNEL_ID = "arnet_heartbeat"
        private const val NOTIFICATION_ID = 1001

        fun start(context: Context) {
            context.startForegroundService(Intent(context, HeartbeatForegroundService::class.java))
        }

        fun stop(context: Context) {
            context.startService(
                Intent(context, HeartbeatForegroundService::class.java).setAction(ACTION_STOP),
            )
        }
    }
}