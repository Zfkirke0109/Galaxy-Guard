package com.zfkirke0109.threatscanner.updates

import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.Looper
import androidx.work.Configuration
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.WorkManagerTestInitHelper
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.EvidenceStore
import java.io.File
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

/**
 * Issue 07: the app's update client. A build without a repository schedules nothing. A configured build schedules
 * one daily check from its first start, applies the network preference to both checks, and its daily check brings
 * the evidence store up to date from the signed repository: the fixture feed over local HTTPS.
 */
@RunWith(RobolectricTestRunner::class)
class AppUpdatesTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private val server = LocalHttps()
    private lateinit var store: EvidenceStore
    private lateinit var updates: AppUpdates
    private lateinit var work: WorkManager
    private var now: Instant = START

    private val clock = object : Clock() {
        override fun instant(): Instant = now
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId) = this
    }

    @Before
    fun open() {
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
        updates = updates(configured = true)
        val configuration = Configuration.Builder()
            .setClock { now.toEpochMilli() }
            .setExecutor(SynchronousExecutor())
            .setTaskExecutor(SynchronousExecutor())
            .setWorkerFactory(UpdateWorkerFactory { updates.coordinator })
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, configuration)
        work = WorkManager.getInstance(context)
    }

    @After
    fun close() {
        WorkManagerTestInitHelper.closeWorkDatabase()
        store.close()
        server.close()
    }

    @Test
    fun aBuildWithoutARepositorySchedulesNothing() {
        updates = updates(configured = false)
        assertNull(updates.coordinator)
        updates.start { error("A build without a repository starts no WorkManager") }
        updates.schedule(work)
        updates.requestNow(work)
        updates.setUnmeteredOnly(work, true)
        for (name in listOf(UpdateScheduler.DAILY, UpdateScheduler.NOW)) {
            assertEquals(name, emptyList<WorkInfo>(), work.getWorkInfosForUniqueWork(name).get())
        }
        assertNull(updates.status.read().enabledAt)
        val receivers = shadowOf(context as Application).registeredReceivers
        assertFalse(receivers.any { it.intentFilter.hasAction(Intent.ACTION_TIME_CHANGED) })
    }

    @Test
    fun theDailyCheckIsScheduledFromTheFirstStart() {
        updates.start { work }
        val first = daily()
        now += Duration.ofHours(3)
        updates.start { work }
        assertEquals(first.id, daily().id)
        assertEquals(WorkInfo.State.ENQUEUED, daily().state)
        // The 72-hour warning counts from the first start, not the latest.
        assertEquals(START, updates.status.read().enabledAt)
    }

    @Test
    fun theNextStartUpdatesAgainAfterACheckWhileTheClockRanAhead() {
        checkTenYearsAhead()
        server.serve(FIXTURES.resolve("step-3"))
        updates.start { work }
        assertEquals(START.toEpochMilli(), daily().nextScheduleTimeMillis)
        assertEquals(START, updates.status.read().enabledAt)
        WorkManagerTestInitHelper.getTestDriver(context)!!.setAllConstraintsMet(daily().id)
        assertEquals(3L, store.active()!!.generation)
        assertEquals(UpdateStatus.Attempt(START, UpdateStatus.Outcome.ACTIVATED, null), updates.status.read().lastAttempt)
    }

    /** Android can keep the app's process for days, so its next start may be too late. */
    @Test
    fun settingTheClockRightPlansTheNextCheckAnew() {
        checkTenYearsAhead()
        updates.settings.unmeteredOnly = true
        context.sendBroadcast(Intent(Intent.ACTION_TIME_CHANGED))
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(START.toEpochMilli(), daily().nextScheduleTimeMillis)
        assertEquals(NetworkType.UNMETERED, daily().constraints.requiredNetworkType)
        assertEquals(START, updates.status.read().enabledAt)
    }

    /** The first start and its check, while the clock runs ahead. Then the clock is right again. */
    private fun checkTenYearsAhead() {
        now = START + Duration.ofDays(3650)
        server.serve(FIXTURES.resolve("step-1"))
        updates.start { work }
        WorkManagerTestInitHelper.getTestDriver(context)!!.setAllConstraintsMet(daily().id)
        assertEquals(2L, store.active()!!.generation)
        now = START
        assertEquals((START + Duration.ofDays(3651)).toEpochMilli(), daily().nextScheduleTimeMillis)
    }

    @Test
    fun theNetworkPreferenceHoldsForBothChecksAndPersists() {
        updates.schedule(work)
        assertEquals(NetworkType.CONNECTED, daily().constraints.requiredNetworkType)
        assertFalse(updates.settings.unmeteredOnly)
        updates.setUnmeteredOnly(work, true)
        assertEquals(NetworkType.UNMETERED, daily().constraints.requiredNetworkType)
        updates.requestNow(work)
        assertEquals(
            NetworkType.UNMETERED,
            work.getWorkInfosForUniqueWork(UpdateScheduler.NOW).get().single().constraints.requiredNetworkType,
        )
        assertTrue(updates(configured = true).settings.unmeteredOnly)
    }

    /** Issue 07's exit: a signed daily update, end to end, through the app's own wiring. */
    @Test
    fun theDailyCheckUpdatesFromTheSignedRepository() {
        server.serve(FIXTURES.resolve("step-1"))
        updates.schedule(work)
        val driver = WorkManagerTestInitHelper.getTestDriver(context)!!
        val id = daily().id
        driver.setAllConstraintsMet(id)
        assertEquals(2L, store.active()!!.generation)
        assertEquals(UpdateStatus.Attempt(START, UpdateStatus.Outcome.ACTIVATED, null), updates.status.read().lastAttempt)
        assertEquals(START, updates.status.read().lastVerifiedAt)

        // A day later the publisher has signed generation 3, and the next daily check activates it.
        server.serve(FIXTURES.resolve("step-3"))
        now += Duration.ofHours(24)
        driver.setPeriodDelayMet(id)
        driver.setAllConstraintsMet(id)
        assertEquals(3L, store.active()!!.generation)
        assertEquals(UpdateStatus.Attempt(now, UpdateStatus.Outcome.ACTIVATED, null), updates.status.read().lastAttempt)
        assertEquals(now, updates.status.read().lastVerifiedAt)
        assertEquals(now.plus(UpdateScheduler.INTERVAL).toEpochMilli(), daily().nextScheduleTimeMillis)
        // The trusted metadata persists where backups and device transfers do not reach.
        assertTrue(File(context.noBackupFilesDir, "tuf").resolve("timestamp.json").isFile)
    }

    private fun updates(configured: Boolean): AppUpdates {
        val config = if (configured) {
            UpdateConfig.from(FIXTURES.resolve("trusted_root.json").readBytes(), server.baseUrl.toByteArray())
        } else {
            null
        }
        return AppUpdates(
            context, config, { store }, clock,
            fetcher = { url -> HttpsFetcher(url, server.sockets) },
            loadBridge = { bridge.value },
        )
    }

    private fun daily(): WorkInfo = work.getWorkInfosForUniqueWork(UpdateScheduler.DAILY).get().single()

    private companion object {
        val START: Instant = Instant.parse("2026-12-05T10:00:00Z")
        val FIXTURES: File = File(System.getProperty("user.dir")!!).resolveSibling("publisher/release/feed-fixtures")

        /** The host build of native/tuf-bridge, loaded once into Robolectric's sandbox. */
        val bridge = lazy { System.load(System.getProperty("tuf.bridge.library")!!) }
    }
}
