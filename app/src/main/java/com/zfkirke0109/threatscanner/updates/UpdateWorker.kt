package com.zfkirke0109.threatscanner.updates

import android.content.Context
import androidx.work.ListenableWorker
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters

/**
 * One daily or manual check (issue 07), run through the process's [UpdateCoordinator]. A deferred daily check is
 * retried with the backoff [UpdateScheduler] sets, at most [MAX_RETRIES] times, then waits for its next period. A
 * deferred manual check is reported, not retried: the user can ask again. Nothing else is retried, because
 * rejected content stays rejected until the publisher signs something new.
 */
class UpdateWorker(
    context: Context,
    parameters: WorkerParameters,
    private val coordinator: UpdateCoordinator?,
) : Worker(context, parameters) {
    override fun doWork(): Result {
        if (coordinator == null) {
            // This build has no update repository: stop the checks an earlier build scheduled.
            UpdateScheduler.cancel(WorkManager.getInstance(applicationContext))
            return Result.success()
        }
        val result = coordinator.update()
        val manual = inputData.getBoolean(UpdateScheduler.MANUAL, false)
        return if (result is UpdateResult.Deferred && !manual && runAttemptCount < MAX_RETRIES) Result.retry() else Result.success()
    }

    companion object {
        /** Retries of one deferred daily check: with 30 minutes doubling, the last starts about 7.5 hours in. */
        const val MAX_RETRIES = 4
    }
}

/** Creates [UpdateWorker]s with the process's coordinator: null in a build without an update repository. */
class UpdateWorkerFactory(private val coordinator: () -> UpdateCoordinator?) : WorkerFactory() {
    override fun createWorker(appContext: Context, workerClassName: String, workerParameters: WorkerParameters): ListenableWorker? =
        if (workerClassName == UpdateWorker::class.java.name) UpdateWorker(appContext, workerParameters, coordinator()) else null
}
