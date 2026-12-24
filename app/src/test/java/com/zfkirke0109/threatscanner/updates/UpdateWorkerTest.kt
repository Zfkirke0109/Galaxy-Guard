package com.zfkirke0109.threatscanner.updates

import android.content.Context
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import androidx.work.workDataOf
import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.RejectReason
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 07.2: what one run of [UpdateWorker] returns to WorkManager, and what it records for the status screen.
 * The update attempt is a stand-in; UpdateWorkerConcurrencyTest runs the real client.
 */
@RunWith(RobolectricTestRunner::class)
class UpdateWorkerTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var status: UpdateStatusStore
    private val results = ArrayDeque<UpdateResult>()

    @Before
    fun open() {
        status = UpdateStatusStore(context.getSharedPreferences("update-status", Context.MODE_PRIVATE))
    }

    @Test
    fun onlyADeferredDailyCheckIsRetriedAndOnlyAFewTimes() {
        val retry = ListenableWorker.Result.retry()
        val done = ListenableWorker.Result.success()
        val cases = listOf(
            Triple(ACTIVATED, Run(manual = false, attempt = 0), done),
            Triple(CURRENT, Run(manual = false, attempt = 0), done),
            // Retrying cannot help until the publisher signs something else.
            Triple(UpdateResult.Rejected(RejectReason.VERIFICATION_FAILED), Run(manual = false, attempt = 0), done),
            Triple(UpdateResult.Deferred(DeferReason.TRANSPORT), Run(manual = false, attempt = 0), retry),
            Triple(UpdateResult.Deferred(DeferReason.CLOCK), Run(manual = false, attempt = UpdateWorker.MAX_RETRIES - 1), retry),
            // After the last retry the daily check waits for its next period.
            Triple(UpdateResult.Deferred(DeferReason.TRANSPORT), Run(manual = false, attempt = UpdateWorker.MAX_RETRIES), done),
            // A manual check reports the deferral; the user can ask again.
            Triple(UpdateResult.Deferred(DeferReason.TRANSPORT), Run(manual = true, attempt = 0), done),
        )
        for ((result, run, expected) in cases) {
            results.addLast(result)
            assertEquals("$result $run", expected, worker(run).doWork())
        }
    }

    @Test
    fun everyAttemptIsRecordedButOnlyAConfirmedOneIsAVerifiedCheck() {
        assertEquals(UpdateStatus(null, null, null, null), status.read())

        results.addLast(ACTIVATED)
        worker(Run(manual = false, attempt = 0), at = T1).doWork()
        assertEquals(
            UpdateStatus(null, UpdateStatus.Attempt(T1, UpdateStatus.Outcome.ACTIVATED, null), T1, UNTIL),
            status.read(),
        )

        results.addLast(UpdateResult.Deferred(DeferReason.TRANSPORT))
        worker(Run(manual = true, attempt = 0), at = T2).doWork()
        assertEquals(
            UpdateStatus(null, UpdateStatus.Attempt(T2, UpdateStatus.Outcome.DEFERRED, "TRANSPORT"), T1, UNTIL),
            status.read(),
        )

        results.addLast(UpdateResult.Rejected(RejectReason.METADATA_EXPIRED))
        worker(Run(manual = false, attempt = 0), at = T3).doWork()
        assertEquals(
            UpdateStatus(null, UpdateStatus.Attempt(T3, UpdateStatus.Outcome.REJECTED, "METADATA_EXPIRED"), T1, UNTIL),
            status.read(),
        )

        results.addLast(CURRENT)
        worker(Run(manual = false, attempt = 0), at = T4).doWork()
        assertEquals(
            UpdateStatus(null, UpdateStatus.Attempt(T4, UpdateStatus.Outcome.ALREADY_CURRENT, null), T4, LATER),
            status.read(),
        )
    }

    @Test
    fun theFirstScheduleIsKept() {
        status.markEnabled(T1)
        status.markEnabled(T2)
        assertEquals(T1, status.read().enabledAt)
    }

    @Test
    fun aFirstScheduleThatHasNotComeYetIsCorrected() {
        // The clock ran ahead at the first start. The 72-hour warning would wait until that time had come.
        status.markEnabled(T3)
        status.markEnabled(T1)
        status.markEnabled(T2)
        assertEquals(T1, status.read().enabledAt)
    }

    @Test
    fun aFailedAttemptIsRecordedBeforeItIsReported() {
        for ((time, failure) in listOf(T1 to IllegalStateException("a bug"), T2 to OutOfMemoryError("too little memory"))) {
            val coordinator = UpdateCoordinator(status, Clock.fixed(time, ZoneOffset.UTC)) { throw failure }
            val worker = TestListenableWorkerBuilder<UpdateWorker>(context)
                .setWorkerFactory(UpdateWorkerFactory { coordinator })
                .build()
            assertSame(failure, runCatching { worker.doWork() }.exceptionOrNull())
            assertEquals(UpdateStatus.Attempt(time, UpdateStatus.Outcome.DEFERRED, "UNAVAILABLE"), status.read().lastAttempt)
            assertNull(status.read().lastVerifiedAt)
        }
    }

    @Test
    fun aBuildWithoutARepositoryStopsChecksAnEarlierBuildScheduled() {
        WorkManagerTestInitHelper.initializeTestWorkManager(context)
        val work = WorkManager.getInstance(context)
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val worker = TestListenableWorkerBuilder<UpdateWorker>(context)
            .setWorkerFactory(UpdateWorkerFactory { null })
            .build()
        assertEquals(ListenableWorker.Result.success(), worker.doWork())
        assertEquals(WorkInfo.State.CANCELLED, work.getWorkInfosForUniqueWork(UpdateScheduler.DAILY).get().single().state)
        WorkManagerTestInitHelper.closeWorkDatabase()
    }

    private data class Run(val manual: Boolean, val attempt: Int)

    private fun worker(run: Run, at: Instant = T1): UpdateWorker {
        val coordinator = UpdateCoordinator(status, Clock.fixed(at, ZoneOffset.UTC)) { results.removeFirst() }
        return TestListenableWorkerBuilder<UpdateWorker>(context)
            .setWorkerFactory(UpdateWorkerFactory { coordinator })
            .setRunAttemptCount(run.attempt)
            .setInputData(workDataOf(UpdateScheduler.MANUAL to run.manual))
            .build()
    }

    private companion object {
        val T1: Instant = Instant.parse("2026-12-05T10:00:00Z")
        val T2: Instant = Instant.parse("2026-12-05T11:00:00Z")
        val T3: Instant = Instant.parse("2026-12-06T10:00:00Z")
        val T4: Instant = Instant.parse("2026-12-07T10:00:00Z")
        val UNTIL: Instant = Instant.parse("2026-12-12T00:00:00Z")
        val LATER: Instant = Instant.parse("2026-12-14T00:00:00Z")
        val ACTIVATED = UpdateResult.Activated(2, "2026-12-01T00:00:00Z", UNTIL)
        val CURRENT = UpdateResult.AlreadyCurrent(2, "2026-12-01T00:00:00Z", LATER)
    }
}
