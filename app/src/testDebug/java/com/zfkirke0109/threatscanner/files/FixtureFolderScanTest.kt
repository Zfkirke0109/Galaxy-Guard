package com.zfkirke0109.threatscanner.files

import android.content.ComponentName
import android.content.Context
import com.zfkirke0109.threatscanner.DocumentOpener
import com.zfkirke0109.threatscanner.FixtureTreeProvider
import com.zfkirke0109.threatscanner.data.BundledRules
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.packages.ApkStaging
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 13.4: the folder scan of the shared fixture folder, through the debug documents provider and the app's own
 * opener, reader and tree scanner, as the instrumented test runs it on a device. A stop during an open that the provider
 * holds ends the scan on time, whether the provider ends the open on its signal or ignores it.
 */
@RunWith(RobolectricTestRunner::class)
class FixtureFolderScanTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var store: EvidenceStore
    private val scans = Executors.newSingleThreadExecutor()
    private val closer = Executors.newSingleThreadExecutor()
    private val opens = DocumentOpener.pool()

    @Before
    fun open() {
        val declared = context.packageManager.getProviderInfo(ComponentName(context, FixtureTreeProvider::class.java), 0)
        Robolectric.buildContentProvider(FixtureTreeProvider::class.java).create(declared)
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
    }

    @After
    fun close() {
        FixtureTreeProvider.reset()
        scans.shutdownNow()
        closer.shutdown()
        opens.shutdownNow()
        store.close()
    }

    @Test
    fun aWholeScanDecidesEveryDocumentAndEveryFileInTheZip() {
        val tree = FolderFixture.build(context)
        FolderFixture.checkWhole((folderScan().run(tree, FolderJob()) as FolderState.Done).result)
    }

    @Test
    fun aStopDuringAnOpenThatEndsOnItsSignalEndsTheScanWithinTwoSeconds() {
        val hold = FixtureTreeProvider.Hold()
        val (result, took) = stopDuring(hold)
        assertTrue("$took ms", took < FolderFixture.STOP_MS)
        assertEquals("the provider saw the signal cancelled", 0L, hold.cancelled.count)
        FolderFixture.checkStopped(result, FolderEvent.CANCELLED)
    }

    @Test
    fun aStopDuringAnOpenThatIgnoresItsSignalEndsTheScanWithinTheGracePeriodAndTwoSeconds() {
        val hold = FixtureTreeProvider.Hold(ignoresSignal = true)
        val (result, took) = stopDuring(hold)
        assertTrue("$took ms", took < FolderFixture.IGNORED_STOP_MS)
        assertEquals("the provider saw the signal cancelled", 0L, hold.cancelled.count)
        assertEquals("the open is still held", 1L, hold.release.count)
        FolderFixture.checkStopped(result, FolderEvent.CANCELLED)
    }

    /** Scans the fixture folder, stops the scan once the open of self-test.txt waits on [hold], and times the end. */
    private fun stopDuring(hold: FixtureTreeProvider.Hold): Pair<FolderResult, Long> {
        val tree = FolderFixture.build(context, hold)
        val job = FolderJob()
        val scan = scans.submit(Callable { folderScan().run(tree, job) })
        assertTrue("the scan reached the held open", hold.reached.await(30, TimeUnit.SECONDS))
        val stoppedAt = System.nanoTime()
        job.stop(FolderEvent.CANCELLED)
        val outcome = scan.get(30, TimeUnit.SECONDS) as FolderState.Done
        return outcome.result to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - stoppedAt)
    }

    private fun folderScan() = FolderScan(
        context.contentResolver,
        DocumentOpener(context.contentResolver, opens),
        closer,
        { store },
        { BundledRules.read(context.assets) },
    ) { ApkStaging(File(tmp.root, "staging")) }
}
