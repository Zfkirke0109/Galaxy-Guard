package com.zfkirke0109.threatscanner

import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import com.zfkirke0109.threatscanner.updates.UpdateScheduler
import com.zfkirke0109.threatscanner.updates.UpdateWorker
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Issue 07: WorkManager runs the app's update workers with the app's own update client. */
@RunWith(RobolectricTestRunner::class)
class ThreatScannerAppTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp

    @After
    fun close() = WorkManagerTestInitHelper.closeWorkDatabase()

    @Test
    fun aCheckFromAnEarlierBuildStopsInABuildWithoutARepository() {
        assertNull(app.updates.config)
        val configuration = Configuration.Builder(app.workManagerConfiguration)
            .setExecutor(SynchronousExecutor())
            .setTaskExecutor(SynchronousExecutor())
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(app, configuration)
        val work = WorkManager.getInstance(app)
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val worker = TestListenableWorkerBuilder<UpdateWorker>(app)
            .setWorkerFactory(app.workManagerConfiguration.workerFactory)
            .build()
        assertEquals(ListenableWorker.Result.success(), worker.doWork())
        assertEquals(WorkInfo.State.CANCELLED, work.getWorkInfosForUniqueWork(UpdateScheduler.DAILY).get().single().state)
    }
}
