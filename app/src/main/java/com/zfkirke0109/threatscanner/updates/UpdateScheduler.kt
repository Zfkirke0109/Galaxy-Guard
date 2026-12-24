package com.zfkirke0109.threatscanner.updates

import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.Operation
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.google.common.util.concurrent.ListenableFuture
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ExecutionException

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
    fun schedule(work: WorkManager, unmeteredOnly: Boolean): Operation =
        work.enqueueUniquePeriodicWork(DAILY, ExistingPeriodicWorkPolicy.UPDATE, daily(unmeteredOnly))

    /** Queues one manual check unless one is already waiting or running. */
    fun requestNow(work: WorkManager, unmeteredOnly: Boolean): Operation =
        work.enqueueUniqueWork(NOW, ExistingWorkPolicy.KEEP, manual(unmeteredOnly))

    /**
     * Plans a check anew that waits for a later time than this app gives any: for the daily check that is one
     * [INTERVAL] after [now], for a manual one [now]. WorkManager counts from the phone's clock and runs no check
     * before its time, so one that was planned while the clock ran ahead would wait until that time had come.
     */
    fun replan(work: WorkManager, unmeteredOnly: Boolean, now: Instant) {
        ifLaterThan(now + INTERVAL, work.getWorkInfosForUniqueWork(DAILY)) {
            work.enqueueUniquePeriodicWork(DAILY, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, daily(unmeteredOnly))
        }
        ifLaterThan(now, work.getWorkInfosForUniqueWork(NOW)) {
            work.enqueueUniqueWork(NOW, ExistingWorkPolicy.REPLACE, manual(unmeteredOnly))
        }
    }

    internal fun ifLaterThan(latest: Instant, planned: ListenableFuture<List<WorkInfo>>, plan: () -> Unit) {
        planned.addListener({
            val check = try {
                planned.get().singleOrNull()
            } catch (unreadable: ExecutionException) {
                null
            }
            // MAX_VALUE stands for a check that is running or has ended: nothing waits.
            val next = check?.nextScheduleTimeMillis ?: Long.MAX_VALUE
            if (next != Long.MAX_VALUE && Instant.ofEpochMilli(next) > latest) plan()
        }, Runnable::run)
    }

    private fun daily(unmeteredOnly: Boolean) = PeriodicWorkRequestBuilder<UpdateWorker>(INTERVAL)
        .setConstraints(
            Constraints.Builder()
                .setRequiredNetworkType(network(unmeteredOnly))
                .setRequiresStorageNotLow(true)
                .setRequiresBatteryNotLow(true)
                .build(),
        )
        .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, BACKOFF)
        .build()

    private fun manual(unmeteredOnly: Boolean) = OneTimeWorkRequestBuilder<UpdateWorker>()
        .setConstraints(Constraints.Builder().setRequiredNetworkType(network(unmeteredOnly)).build())
        .setInputData(workDataOf(MANUAL to true))
        .build()

    /** Stops both checks: for a build that has no update repository. */
    fun cancel(work: WorkManager): Operation {
        work.cancelUniqueWork(NOW)
        return work.cancelUniqueWork(DAILY)
    }

    private fun network(unmeteredOnly: Boolean) = if (unmeteredOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
}
