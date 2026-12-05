package com.zfkirke0109.threatscanner.updates

import android.content.Context
import androidx.work.Clock
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.WorkManagerTestInitHelper
import java.time.Duration
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 07.1: one daily check under a unique name, a manual check that cannot pile up, and capped exponential
 * backoff. The worker here is a stand-in that returns what the test asks for; UpdateWorkerTest covers the real one.
 */
@RunWith(RobolectricTestRunner::class)
class UpdateSchedulerTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()
    private var now = START
    private var outcome: () -> ListenableWorker.Result = { ListenableWorker.Result.success() }
    private var runs = 0
    private lateinit var work: WorkManager

    @Before
    fun start() {
        val factory = object : WorkerFactory() {
            override fun createWorker(appContext: Context, workerClassName: String, workerParameters: WorkerParameters) =
                object : Worker(appContext, workerParameters) {
                    override fun doWork(): Result {
                        runs++
                        return outcome()
                    }
                }
        }
        val configuration = Configuration.Builder()
            .setClock(Clock { now })
            .setExecutor(SynchronousExecutor())
            .setTaskExecutor(SynchronousExecutor())
            .setWorkerFactory(factory)
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, configuration)
        work = WorkManager.getInstance(context)
    }

    @After
    fun stop() = WorkManagerTestInitHelper.closeWorkDatabase()

    @Test
    fun oneDailyCheckIsScheduled() {
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val info = daily()
        assertEquals(WorkInfo.State.ENQUEUED, info.state)
        assertEquals(Duration.ofHours(24).toMillis(), info.periodicityInfo!!.repeatIntervalMillis)
        assertEquals(NetworkType.CONNECTED, info.constraints.requiredNetworkType)
        assertTrue(info.constraints.requiresStorageNotLow())
        assertTrue(info.constraints.requiresBatteryNotLow())
        assertEquals(UpdateWorker::class.java.name, info.workerClassName)
    }

    @Test
    fun theUnmeteredPreferenceChangesTheConstraintOnly() {
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val before = daily()
        now += Duration.ofHours(1).toMillis()
        UpdateScheduler.schedule(work, unmeteredOnly = true).result.get()
        val after = daily()
        assertEquals(before.id, after.id)
        assertEquals(NetworkType.UNMETERED, after.constraints.requiredNetworkType)
        assertEquals(before.nextScheduleTimeMillis, after.nextScheduleTimeMillis)
    }

    @Test
    fun schedulingAgainDoesNotPostponeTheNextCheck() {
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val driver = WorkManagerTestInitHelper.getTestDriver(context)!!
        driver.setAllConstraintsMet(daily().id)
        assertEquals(1, runs)
        val next = daily().nextScheduleTimeMillis
        assertEquals(START + Duration.ofHours(24).toMillis(), next)
        // The app schedules at every start; an hour later that must not move the check an hour later.
        now += Duration.ofHours(1).toMillis()
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        assertEquals(next, daily().nextScheduleTimeMillis)
    }

    @Test
    fun aDeferredCheckBacksOffExponentially() {
        outcome = { ListenableWorker.Result.retry() }
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val driver = WorkManagerTestInitHelper.getTestDriver(context)!!
        val id = daily().id
        driver.setAllConstraintsMet(id)
        assertEquals(1, daily().runAttemptCount)
        assertEquals(now + Duration.ofMinutes(30).toMillis(), daily().nextScheduleTimeMillis)
        now += Duration.ofMinutes(30).toMillis()
        // work-testing models a periodic work's backoff as its period delay.
        driver.setPeriodDelayMet(id)
        driver.setAllConstraintsMet(id)
        assertEquals(2, daily().runAttemptCount)
        assertEquals(now + Duration.ofMinutes(60).toMillis(), daily().nextScheduleTimeMillis)
        now += Duration.ofMinutes(60).toMillis()
        driver.setPeriodDelayMet(id)
        driver.setAllConstraintsMet(id)
        assertEquals(3, daily().runAttemptCount)
        // Doubling, not linear growth (which would give 90 minutes here).
        assertEquals(now + Duration.ofMinutes(120).toMillis(), daily().nextScheduleTimeMillis)
    }

    @Test
    fun updateNowCannotPileUp() {
        UpdateScheduler.schedule(work, unmeteredOnly = true).result.get()
        UpdateScheduler.requestNow(work, unmeteredOnly = true).result.get()
        val first = work.getWorkInfosForUniqueWork(UpdateScheduler.NOW).get().single()
        UpdateScheduler.requestNow(work, unmeteredOnly = true).result.get()
        val pending = work.getWorkInfosForUniqueWork(UpdateScheduler.NOW).get()
        // Neither a second check nor a replacement of the first.
        assertEquals(listOf(first.id), pending.map { it.id })
        assertEquals(WorkInfo.State.ENQUEUED, pending.single().state)
        // The user's network preference holds for manual checks too.
        assertEquals(NetworkType.UNMETERED, pending.single().constraints.requiredNetworkType)
        assertEquals(UpdateWorker::class.java.name, pending.single().workerClassName)

        WorkManagerTestInitHelper.getTestDriver(context)!!.setAllConstraintsMet(pending.single().id)
        assertEquals(WorkInfo.State.SUCCEEDED, work.getWorkInfoById(pending.single().id).get()!!.state)
        // Once it has run, the next request is a new check.
        UpdateScheduler.requestNow(work, unmeteredOnly = true).result.get()
        val again = work.getWorkInfosForUniqueWork(UpdateScheduler.NOW).get().single()
        assertEquals(WorkInfo.State.ENQUEUED, again.state)
        assertTrue(again.id != pending.single().id)
    }

    @Test
    fun cancelStopsBothChecks() {
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        UpdateScheduler.requestNow(work, unmeteredOnly = false).result.get()
        UpdateScheduler.cancel(work).result.get()
        for (name in listOf(UpdateScheduler.DAILY, UpdateScheduler.NOW)) {
            assertEquals(name, WorkInfo.State.CANCELLED, work.getWorkInfosForUniqueWork(name).get().single().state)
        }
    }

    private fun daily(): WorkInfo = work.getWorkInfosForUniqueWork(UpdateScheduler.DAILY).get().single()

    private companion object {
        const val START = 1_796_000_000_000L
    }
}
