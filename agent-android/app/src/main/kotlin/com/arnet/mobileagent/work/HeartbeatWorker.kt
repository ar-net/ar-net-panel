package com.arnet.mobileagent.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.arnet.mobileagent.AgentConfig
import com.arnet.mobileagent.data.EnrollmentStore
import com.arnet.mobileagent.data.runHeartbeatOnce
import kotlinx.coroutines.flow.first
import java.util.concurrent.TimeUnit

class HeartbeatWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val store = EnrollmentStore(applicationContext)
        val state = store.state.first()
        if (!state.enrolled || state.serverBaseUrl.isBlank()) {
            store.setHeartbeatRunning(false)
            return Result.success()
        }
        val result = runCatching {
            runHeartbeatOnce(applicationContext)
        }
        if (result.isFailure) {
            store.recordHeartbeat(false, 0, result.exceptionOrNull()?.message ?: "heartbeat error")
            if (state.heartbeatRunning) {
                scheduleNext(applicationContext, AgentConfig.HEARTBEAT_INTERVAL_SEC)
            }
            return Result.retry()
        }
        val pending = result.getOrThrow()
        store.recordHeartbeat(true, pending)
        if (store.state.first().heartbeatRunning) {
            scheduleNext(applicationContext, AgentConfig.HEARTBEAT_INTERVAL_SEC)
        }
        return Result.success()
    }

    companion object {
        const val UNIQUE_WORK = "arnet_mobile_heartbeat_loop"

        fun startLoop(context: Context) {
            val wm = WorkManager.getInstance(context)
            wm.enqueueUniqueWork(
                UNIQUE_WORK,
                ExistingWorkPolicy.REPLACE,
                OneTimeWorkRequestBuilder<HeartbeatWorker>().build(),
            )
        }

        fun scheduleNext(context: Context, delaySec: Long = AgentConfig.HEARTBEAT_INTERVAL_SEC) {
            val request = OneTimeWorkRequestBuilder<HeartbeatWorker>()
                .setInitialDelay(delaySec, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                UNIQUE_WORK,
                ExistingWorkPolicy.REPLACE,
                request,
            )
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(UNIQUE_WORK)
        }
    }
}