package com.zfkirke0109.threatscanner.updates

import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.Operation
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import java.time.Duration

/**
 * Issue 07: the daily check and "Update now". Both run [UpdateWorker], which goes through the process's one
 * [UpdateCoordinator], so they never update at the same time. Exact timing is up to the OS: a daily check runs
 * once in each 24-hour period, when its constraints allow.
 */
object UpdateScheduler {
    /** The unique name of the daily check. */
    const val DAILY = "evidence-update-daily"

    /** The unique name of a manual check. */
    const val NOW = "evidence-update-now"

    /** Input key: true for a manual check, which reports a deferral instead of retrying it. */
    const val MANUAL = "manual"

    val INTERVAL: Duration = Duration.ofHours(24)

    /** The first retry of a deferred daily check; each later one doubles, up to WorkManager's 5-hour cap. */
    val BACKOFF: Duration = Duration.ofMinutes(30)

    /**
     * Schedules the daily check, or updates its constraints in place. Calling it again, as the app does at every
     * start, keeps the time of the next check.
     */
    fun schedule(work: WorkManager, unmeteredOnly: Boolean): Operation {
        val request = PeriodicWorkRequestBuilder<UpdateWorker>(INTERVAL)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(network(unmeteredOnly))
                    .setRequiresStorageNotLow(true)
                    .setRequiresBatteryNotLow(true)
                    .build(),
            )
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, BACKOFF)
            .build()
        return work.enqueueUniquePeriodicWork(DAILY, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    /** Queues one manual check unless one is already waiting or running. */
    fun requestNow(work: WorkManager, unmeteredOnly: Boolean): Operation {
        val request = OneTimeWorkRequestBuilder<UpdateWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(network(unmeteredOnly)).build())
            .setInputData(workDataOf(MANUAL to true))
            .build()
        return work.enqueueUniqueWork(NOW, ExistingWorkPolicy.KEEP, request)
    }

    /** Stops both checks: for a build that has no update repository. */
    fun cancel(work: WorkManager): Operation {
        work.cancelUniqueWork(NOW)
        return work.cancelUniqueWork(DAILY)
    }

    private fun network(unmeteredOnly: Boolean) = if (unmeteredOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
}
