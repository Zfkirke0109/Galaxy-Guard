package com.zfkirke0109.threatscanner

import android.net.Uri
import android.os.SystemClock
import android.widget.TextView
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.FixtureProvider.Script
import com.zfkirke0109.threatscanner.data.BundledRules
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.ApkInspection
import com.zfkirke0109.threatscanner.packages.ApkStaging
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.InstalledArtifactSource
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit.SECONDS
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Single-file scans through the real activity, view model, ContentResolver and bundled seed. Documents come from
 * the debug-only [FixtureProvider]; the two harmless project fixtures are this test APK's assets.
 */
@RunWith(AndroidJUnit4::class)
class DocumentScanTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext

    @After
    fun reset() = FixtureProvider.reset()

    @Test
    fun selfTestMarkerIsCompleteAndRendered() = withScreen { scenario, model ->
        serve("marker", Script(fixture("self-test.txt")))
        scan(model, "marker")
        val report = awaitReport(model) { it.coverage == Coverage.COMPLETE }
        assertEquals(Verdict.SELF_TEST, report.verdict)
        assertEquals(SELF_TEST_SHA256, report.sha256)
        assertEquals(43L, report.bytesRead)
        assertEquals(listOf(DocumentScan.SELF_TEST_EVIDENCE), report.evidence)
        assertEquals("echap", report.database.source)
        assertEquals(ReportText.render(context, report), status(scenario))
    }

    @Test
    fun ordinaryFileHasNoKnownMatch() = withScreen { scenario, model ->
        serve("ordinary", Script(fixture("ordinary.txt")))
        scan(model, "ordinary")
        val report = awaitReport(model) { it.coverage == Coverage.COMPLETE }
        assertEquals(Verdict.NO_KNOWN_MATCH, report.verdict)
        assertEquals(ORDINARY_SHA256, report.sha256)
        assertTrue(report.evidence.isEmpty())
        assertEquals(ReportText.render(context, report), status(scenario))
    }

    /** On Android 9 the read ends only once its provider sends more, and only then can the provider see that it is gone. */
    @Test
    fun cancelReleasesABlockedRead() = withScreen { scenario, model ->
        // More than a pipe and one read can take, so that the provider writes once more after the read has ended.
        val held = serve("held", Script(ByteArray(256 * 1024), holdAt = 8 * 1024))
        serve("marker", Script(fixture("self-test.txt")))
        scan(model, "held")
        assertTrue("the read never reached the hold", held.reachedHold.await(120, SECONDS))
        SystemClock.sleep(1_000) // The reader takes what was sent and waits for more.
        onMain { model.cancel() }
        val cancelled = awaitReport(model) { true }
        assertEquals(Reason.CANCELLED, cancelled.reason)
        assertNull(cancelled.sha256)
        assertEquals(context.getString(R.string.cancelled), status(scenario))
        // The one reader thread must be free again: a stuck read would leave this scan queued until it timed out.
        scan(model, "marker")
        val next = awaitReport(model, timeoutMs = 90_000) { it.verdict == Verdict.SELF_TEST }
        assertEquals(Coverage.COMPLETE, next.coverage)
        held.release.countDown()
        assertTrue("the provider never saw the reader close", held.readerClosed.await(60, SECONDS))
    }

    @Test
    fun recreationKeepsTheRunningScan() = withScreen { scenario, model ->
        val held = serve("held", Script(fixture("self-test.txt"), holdAt = 16))
        scan(model, "held")
        assertTrue(held.reachedHold.await(120, SECONDS))
        scenario.recreate()
        assertSame(model, viewModel(scenario))
        assertEquals(context.getString(R.string.busy), status(scenario))
        held.release.countDown()
        val report = awaitReport(model) { it.coverage == Coverage.COMPLETE }
        assertEquals(Verdict.SELF_TEST, report.verdict)
        assertEquals(ReportText.render(context, report), status(scenario))
    }

    @Test
    fun deniedOpenIsAccessDenied() = assertStopped(Script(fixture("self-test.txt"), denyOpen = true),
        Reason.ACCESS_DENIED, bytesRead = 0)

    @Test
    fun missingDocumentIsUnavailable() = withScreen { _, model ->
        scan(model, "never-served")
        val report = awaitReport(model) { true }
        assertEquals(Reason.UNAVAILABLE, report.reason)
        assertNull(report.sha256)
    }

    @Test
    fun providerFailureMidStreamIsReadError() = assertStopped(Script(ByteArray(16 * 1024), failAt = 4096),
        Reason.READ_ERROR, bytesRead = 4096)

    /** A pipe closes in the same way when its provider lost its connection. The marker has 43 bytes. */
    @Test
    fun aStreamShortOfItsDocumentIsStalled() = assertStopped(Script(fixture("self-test.txt"), size = 44),
        Reason.STALLED, bytesRead = 43)

    @Test
    fun readPastTheBudgetIsOversize() {
        serve("large", Script(ByteArray(4096)))
        val closer = Executors.newSingleThreadExecutor()
        try {
            val staging = ApkStaging(File(context.cacheDir, "apk-staging-test"))
            val documents = DocumentOpener(context.contentResolver)
            val reader = DocumentReader(documents, ProviderWork(), closer, { error("lookup after an oversize read") },
                { BundledRules.read(context.assets) }) { staging }
            val result = reader.read(FixtureProvider.uri(context, "large"), ScanJob(1), maxBytes = 1024, deadline = System.nanoTime() + 60_000_000_000)
            val report = result.report
            assertNull(result.apk)
            assertEquals(Reason.OVERSIZE, report.reason)
            assertEquals(Coverage.INCOMPLETE, report.coverage)
            assertNull(report.sha256)
        } finally {
            closer.shutdown()
        }
    }

    @Test
    fun aPickedApkIsCheckedAsAndroidChecksIt() = withScreen { scenario, model ->
        // This app's own APK, picked like a download: its signers must be the ones Android verified when installing it.
        val packages = context.packageManager
        val installed = InstalledArtifactSource(packages).snapshot(context.packageName)!!
        serve("app", Script(File(installed.basePath).readBytes(), chunk = 64 * 1024))
        scan(model, "app")
        val report = awaitReport(model) { it.coverage == Coverage.COMPLETE }
        var state: ScreenState? = null
        onMain { state = model.state.value }
        val inspection = ((state as ScreenState.Done).apk as ApkCheck.Inspected).inspection
        assertTrue("the signature check ended as $inspection", inspection is ApkInspection.Checked)
        val apk = inspection as ApkInspection.Checked
        assertEquals(installed.signers, apk.identity)
        assertEquals(context.packageName, apk.packageName)
        assertEquals(installed.versionCode, apk.versionCode)
        assertEquals(ReportText.render(context, state!!), status(scenario))
        assertTrue(report.sha256 != null)
        // Issue 11.1: its files are listed from the same copy and checked against the same generation.
        val archive = ((state as ScreenState.Done).archive as ArchiveCheck.Listed).report
        assertEquals(archive.events.toString(), Coverage.COMPLETE, archive.coverage)
        assertEquals(Verdict.NO_KNOWN_MATCH, archive.verdict)
        assertEquals(report.database, archive.database)
        assertTrue(archive.members.any { it.listed.path == listOf("AndroidManifest.xml") })
        val staged = File(context.cacheDir, ThreatScannerApp.STAGING_DIR).list().orEmpty()
        assertEquals("no copy outlives its check", 0, staged.size)
    }

    private fun assertStopped(script: Script, reason: Reason, bytesRead: Long) = withScreen { scenario, model ->
        serve("doc", script)
        scan(model, "doc")
        val report = awaitReport(model) { true }
        assertEquals(reason, report.reason)
        assertEquals(Coverage.INCOMPLETE, report.coverage)
        assertEquals(Verdict.NONE, report.verdict)
        assertNull(report.sha256)
        assertEquals(bytesRead, report.bytesRead)
        assertEquals(context.getString(ReportText.reasonText(reason)), status(scenario))
    }

    private fun withScreen(body: (ActivityScenario<MainActivity>, ScanViewModel) -> Unit) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario -> body(scenario, viewModel(scenario)) }
    }

    private fun viewModel(scenario: ActivityScenario<MainActivity>): ScanViewModel {
        lateinit var model: ScanViewModel
        scenario.onActivity { model = ViewModelProvider(it)[ScanViewModel::class.java] }
        return model
    }

    private fun status(scenario: ActivityScenario<MainActivity>): String {
        var text = ""
        scenario.onActivity { text = it.findViewById<TextView>(R.id.status).text.toString() }
        return text
    }

    private fun serve(name: String, script: Script) = FixtureProvider.serve(name, script)

    private fun uri(name: String): Uri = FixtureProvider.uri(context, name)

    private fun scan(model: ScanViewModel, name: String) = onMain { model.scan(uri(name)) }

    private fun onMain(task: () -> Unit) = instrumentation.runOnMainSync(task)

    private fun fixture(name: String): ByteArray = instrumentation.context.assets.open(name).use { it.readBytes() }

    /** Waits for a finished report that [accept] takes. Slow software-emulated devices need the long default. */
    private fun awaitReport(model: ScanViewModel, timeoutMs: Long = 180_000, accept: (ScanReport) -> Boolean):
        ScanReport {
        val deadline = SystemClock.uptimeMillis() + timeoutMs
        while (true) {
            var state: ScreenState? = null
            onMain { state = model.state.value }
            val done = state as? ScreenState.Done
            if (done != null && accept(done.report)) return done.report
            check(SystemClock.uptimeMillis() < deadline) { "No accepted report within ${timeoutMs}ms; last $state" }
            SystemClock.sleep(100)
        }
    }

    private companion object {
        const val SELF_TEST_SHA256 = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07"
        const val ORDINARY_SHA256 = "d3425048c5fdc33ebcb759480c72a20229d16b78ba81e10ddad6f9355314f85f"
    }
}
