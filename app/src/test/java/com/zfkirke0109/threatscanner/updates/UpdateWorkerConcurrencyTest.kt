package com.zfkirke0109.threatscanner.updates

import android.content.Context
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import androidx.work.workDataOf
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.StoreLookup
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.update.TufBridge
import java.io.File
import java.io.IOException
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 07's acceptance, through the real client: the signed fixture feed over local HTTPS, the tough bridge and
 * the evidence store. A daily and a manual check started together activate once. When the network is lost, the
 * last verified data keeps answering with its own dates while the daily check backs off, a bounded number of times.
 */
@RunWith(RobolectricTestRunner::class)
class UpdateWorkerConcurrencyTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private val server = LocalHttps()
    private lateinit var store: EvidenceStore
    private lateinit var status: UpdateStatusStore
    private lateinit var coordinator: UpdateCoordinator
    private var now: Instant = START

    /** While set, the next request waits for it; the first check is then mid-download. */
    @Volatile private var hold: CountDownLatch? = null

    @Volatile private var offline = false

    @Before
    fun open() {
        bridge.value
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
        status = UpdateStatusStore(context.getSharedPreferences("update-status", Context.MODE_PRIVATE))
        val https = HttpsFetcher(server.baseUrl, server.sockets)
        val fetcher = TufBridge.Fetcher { url, maxBytes ->
            hold?.let { latch ->
                hold = null
                check(latch.await(30, TimeUnit.SECONDS)) { "The test never released the first check" }
            }
            if (offline) throw IOException("Network is unreachable")
            https.fetch(url, maxBytes)
        }
        val fixtures = TufTrustedRepository(
            FIXTURES.resolve("trusted_root.json").readBytes(), tmp.newFolder("tuf"), server.baseUrl, fetcher,
        )
        val updates = UpdateRepository(store, fixtures)
        coordinator = UpdateCoordinator(status, object : Clock() {
            override fun instant(): Instant = now
            override fun getZone() = ZoneOffset.UTC
            override fun withZone(zone: java.time.ZoneId) = this
        }) { updates.update() }
        server.serve(FIXTURES.resolve("step-1"))
    }

    @After
    fun close() {
        store.close()
        server.close()
    }

    @Test
    fun aDailyAndAManualCheckStartedTogetherActivateOnce() {
        val release = CountDownLatch(1).also { hold = it }
        val results = arrayOfNulls<ListenableWorker.Result>(2)
        val daily = Thread { results[0] = worker(manual = false).doWork() }.apply { start() }
        // The daily check is now waiting inside its first request, holding the coordinator.
        waitFor { hold == null }
        val manual = Thread { results[1] = worker(manual = true).doWork() }.apply { start() }
        // The manual check is waiting to enter the coordinator, which the daily check holds mid-download.
        waitFor { manual.state == Thread.State.BLOCKED && manual.stackTrace.firstOrNull()?.isCoordinatorUpdate() == true }
        release.countDown()
        daily.join(60_000)
        manual.join(60_000)

        assertEquals(listOf(ListenableWorker.Result.success(), ListenableWorker.Result.success()), results.toList())
        assertEquals(2L, store.active()!!.generation)
        // One activation: the record file was downloaded once, and the later check found the data current.
        assertEquals(1, server.requests.count { it.endsWith(".alpha.sha256") })
        assertEquals(UpdateStatus.Outcome.ALREADY_CURRENT, status.read().lastAttempt!!.outcome)
        assertEquals(START, status.read().lastVerifiedAt)
    }

    @Test
    fun aLostNetworkKeepsTheDatedDataAndBacksOffABoundedNumberOfTimes() {
        assertEquals(ListenableWorker.Result.success(), worker(manual = false).doWork())
        val active = store.active()!!
        assertEquals(2L to "2026-12-01T00:00:00Z", active.generation to active.dataAsOf)
        val identity = DatabaseIdentity("alpha", active.sources.single().revision, "2026-12-01T00:00:00Z", 2, 2)
        assertEquals(identity, StoreLookup { store }.lookup(digest(1)).database)

        offline = true
        val work = testWorkManager()
        UpdateScheduler.schedule(work, unmeteredOnly = false).result.get()
        val driver = WorkManagerTestInitHelper.getTestDriver(context)!!
        val id = work.getWorkInfosForUniqueWork(UpdateScheduler.DAILY).get().single().id
        var delay = UpdateScheduler.BACKOFF
        for (attempt in 1..UpdateWorker.MAX_RETRIES) {
            now += Duration.ofHours(1)
            if (attempt > 1) driver.setPeriodDelayMet(id)
            driver.setAllConstraintsMet(id)
            val info = work.getWorkInfoById(id).get()!!
            assertEquals(attempt, info.runAttemptCount)
            assertEquals(now.plus(delay).toEpochMilli(), info.nextScheduleTimeMillis)
            delay = delay.multipliedBy(2)
            // Every failed check is recorded, the last verified one stays, and scans keep their dated answer.
            assertEquals(UpdateStatus.Attempt(now, UpdateStatus.Outcome.DEFERRED, "TRANSPORT"), status.read().lastAttempt)
            assertEquals(START, status.read().lastVerifiedAt)
            assertEquals(identity, StoreLookup { store }.lookup(digest(1)).database)
        }
        // The last retry gives up until the next period instead of retrying again.
        now += Duration.ofHours(1)
        driver.setPeriodDelayMet(id)
        driver.setAllConstraintsMet(id)
        val info = work.getWorkInfoById(id).get()!!
        assertEquals(WorkInfo.State.ENQUEUED, info.state)
        assertEquals(0, info.runAttemptCount)
        assertEquals(now.plus(UpdateScheduler.INTERVAL).toEpochMilli(), info.nextScheduleTimeMillis)
        assertEquals(2L to "2026-12-01T00:00:00Z", store.active()!!.let { it.generation to it.dataAsOf })
        WorkManagerTestInitHelper.closeWorkDatabase()
    }

    private fun worker(manual: Boolean): UpdateWorker =
        TestListenableWorkerBuilder<UpdateWorker>(context)
            .setWorkerFactory(UpdateWorkerFactory { coordinator })
            .setInputData(workDataOf(UpdateScheduler.MANUAL to manual))
            .build()

    private fun testWorkManager(): WorkManager {
        val configuration = Configuration.Builder()
            .setClock { now.toEpochMilli() }
            .setExecutor(SynchronousExecutor())
            .setTaskExecutor(SynchronousExecutor())
            .setWorkerFactory(UpdateWorkerFactory { coordinator })
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, configuration)
        return WorkManager.getInstance(context)
    }

    private fun StackTraceElement.isCoordinatorUpdate() =
        className == UpdateCoordinator::class.java.name && methodName == "update"

    private fun waitFor(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (!condition()) {
            check(System.nanoTime() < deadline) { "Timed out waiting for the checks to overlap" }
            Thread.sleep(5)
        }
    }

    private companion object {
        val START: Instant = Instant.parse("2026-12-05T10:00:00Z")
        val FIXTURES: File = File(System.getProperty("user.dir")!!).resolveSibling("publisher/release/feed-fixtures")

        /** The host build of native/tuf-bridge, loaded once into Robolectric's sandbox. */
        val bridge = lazy { System.load(System.getProperty("tuf.bridge.library")!!) }
    }
}
