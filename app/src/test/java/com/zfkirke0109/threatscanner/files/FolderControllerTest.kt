package com.zfkirke0109.threatscanner.files

import com.zfkirke0109.threatscanner.FakeUi
import com.zfkirke0109.threatscanner.ManualWorker
import com.zfkirke0109.threatscanner.MapStore
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Issue 11.2: one folder scan at a time. Stopping it, by the user or at the time limit, cancels the read in progress and
 * keeps what the scan had checked. Saved screen state keeps only the verdict, coverage and counts, never a name.
 */
class FolderControllerTest {
    private val ui = FakeUi()
    private val worker = ManualWorker()
    private val store = MapStore()
    private val published = mutableListOf<FolderState>()

    private fun controller(store: MapStore = this.store) = FolderController(store, ui, worker, TIMEOUT_MS, published::add)

    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)

    /** A result that names a document and folders, none of which may be saved. */
    private val result = FolderResult(
        "Secret folder",
        FolderReport.of(
            listOf(
                FolderReport.Document(listOf("secret-name.txt"), ScanReport.complete(Verdict.REVIEW, "a".repeat(64), 10, db, listOf(rule)),
                    null, null, false),
                FolderReport.Document(listOf("hidden-folder", "other.txt"), null, FolderEvent.VIRTUAL, null, false),
            ),
            listOf(FolderReport.Folder(listOf("deep-folder"), EnumSet.of(FolderEvent.LIMIT))),
        ),
        null,
    )

    private val starting = FolderState.Busy(FolderProgress(0, 0, true))

    @Test
    fun aScanRunsOnTheWorkerAndShowsItsResult() {
        val controller = controller()
        assertEquals(FolderState.Ready, controller.state)
        assertTrue(controller.start { _, _ -> FolderState.Done(result) })
        assertEquals(starting, controller.state)
        assertFalse("one scan at a time", controller.start { _, _ -> error("A second scan ran") })
        worker.runNext()
        assertEquals("nothing runs on the worker but the scan", 0, worker.queue.size)
        ui.drain()
        assertEquals(FolderState.Done(result), controller.state)
        assertEquals(listOf(starting, FolderState.Done(result)), published)
        assertTrue("the time limit is gone", ui.delayed.isEmpty())
        assertTrue("another scan can start", controller.start { _, _ -> FolderState.Done(result) })
    }

    @Test
    fun progressIsShownWhileTheScanRuns() {
        val controller = controller()
        controller.start { _, progress ->
            progress(FolderProgress(3, 0, true))
            progress(FolderProgress(3, 1, false))
            FolderState.Done(result)
        }
        worker.runNext()
        ui.queue.poll()!!.run()
        assertEquals(FolderState.Busy(FolderProgress(3, 0, true)), controller.state)
        ui.queue.poll()!!.run()
        assertEquals(FolderState.Busy(FolderProgress(3, 1, false)), controller.state)
        ui.drain()
        assertEquals(FolderState.Done(result), controller.state)
    }

    /** The scan returns what it checked before the stop; the result says it was stopped. */
    @Test
    fun stoppingCancelsTheReadAndKeepsWhatWasChecked() {
        val controller = controller()
        lateinit var seen: FolderJob
        controller.start { job, _ ->
            seen = job
            FolderState.Done(result)
        }
        assertTrue(controller.cancel())
        assertEquals(FolderState.Busy(FolderProgress(0, 0, true), stopping = true), controller.state)
        assertTrue("the time limit is gone", ui.delayed.isEmpty())
        worker.runNext()
        assertEquals(FolderEvent.CANCELLED, seen.stopReason)
        assertTrue(seen.reads.isCancelled)
        ui.drain()
        assertEquals(FolderState.Done(result), controller.state)
        assertFalse("nothing to stop", controller.cancel())
    }

    @Test
    fun theTimeLimitStopsTheScan() {
        val controller = controller()
        lateinit var seen: FolderJob
        controller.start { job, _ ->
            seen = job
            FolderState.Done(result)
        }
        ui.advance(TIMEOUT_MS - 1)
        assertEquals(starting, controller.state)
        ui.advance(1)
        assertEquals(FolderState.Busy(FolderProgress(0, 0, true), stopping = true), controller.state)
        worker.runNext()
        assertEquals(FolderEvent.TIMED_OUT, seen.stopReason)
        assertTrue(seen.reads.isCancelled)
        // The first reason stands.
        assertFalse(seen.stop(FolderEvent.CANCELLED))
        assertEquals(FolderEvent.TIMED_OUT, seen.stopReason)
        ui.drain()
        assertEquals(FolderState.Done(result), controller.state)
    }

    /** A scan stops when it is cancelled or at its time limit; no other reason is a stop. */
    @Test
    fun aScanStopsOnlyWhenCancelledOrAtItsTimeLimit() {
        for (event in FolderEvent.values().filter { it != FolderEvent.CANCELLED && it != FolderEvent.TIMED_OUT }) {
            val job = FolderJob()
            assertThrows(event.name, IllegalArgumentException::class.java) { job.stop(event) }
            assertFalse(job.isStopped)
            assertFalse(job.reads.isCancelled)
        }
    }

    @Test
    fun progressAfterTheStopStillSaysStopping() {
        val controller = controller()
        controller.start { _, progress ->
            progress(FolderProgress(2, 1, false))
            FolderState.Done(result)
        }
        controller.cancel()
        worker.runNext()
        ui.queue.poll()!!.run()
        assertEquals(FolderState.Busy(FolderProgress(2, 1, false), stopping = true), controller.state)
    }

    @Test
    fun progressFromAScanThatEndedIsIgnored() {
        val controller = controller()
        lateinit var late: (FolderProgress) -> Unit
        controller.start { _, progress ->
            late = progress
            FolderState.Done(result)
        }
        worker.runNext()
        ui.drain()
        late(FolderProgress(9, 9, false))
        ui.drain()
        assertEquals(FolderState.Done(result), controller.state)
    }

    @Test
    fun aScanThatFailsHasNoResult() {
        val controller = controller()
        controller.start { _, _ -> throw IllegalStateException("The scan failed") }
        worker.runNext()
        ui.drain()
        assertEquals(FolderState.Failed(Reason.READ_ERROR), controller.state)
        controller.start { _, _ -> FolderState.Failed(Reason.DATABASE_UNAVAILABLE) }
        worker.runNext()
        ui.drain()
        assertEquals(FolderState.Failed(Reason.DATABASE_UNAVAILABLE), controller.state)
    }

    @Test
    fun aChoiceThatCannotBeScannedSaysWhy() {
        val controller = controller()
        controller.start { _, _ -> FolderState.Done(result) }
        controller.reject(Reason.UNAVAILABLE)
        assertEquals("a running scan is not replaced", starting, controller.state)
        worker.runNext()
        ui.drain()
        controller.reject(Reason.UNAVAILABLE)
        assertEquals(FolderState.Failed(Reason.UNAVAILABLE), controller.state)
        // A failure leaves nothing to restore.
        assertEquals(FolderState.Ready, controller().state)
    }

    /** Saved state holds the verdict, coverage and counts; the folder's name and every path stay in memory. */
    @Test
    fun savedStateKeepsTheSummaryAndNoName() {
        controller().start { _, _ -> FolderState.Done(result) }
        assertEquals(mapOf("folder.phase" to "busy"), store.map)
        worker.runNext()
        ui.drain()
        assertEquals(mapOf("folder.phase" to "done", "folder.summary" to listOf("REVIEW", "PARTIAL", "2", "1", "1")), store.map)
        val restored = controller()
        assertEquals(FolderState.Restored(FolderSummary(Verdict.REVIEW, Coverage.PARTIAL, 2, 1, 1)), restored.state)
        assertEquals(FolderSummary(Verdict.REVIEW, Coverage.PARTIAL, 2, 1, 1), FolderSummary.of(result.report))
    }

    /** A document whose read failed was found but not checked, and the scan's summary counts it so. */
    @Test
    fun aDocumentThatCouldNotBeReadIsFoundButNotChecked() {
        val decided = ScanReport.complete(Verdict.NO_KNOWN_MATCH, "b".repeat(64), 10, db, emptyList())
        val documents = listOf(
            FolderReport.Document(listOf("a.txt"), decided, null, null, false),
            FolderReport.Document(listOf("b.txt"), ScanReport.incomplete(Reason.READ_ERROR, 0, null), null, null, false),
        )
        controller().start { _, _ -> FolderState.Done(FolderResult("Chosen", FolderReport.of(documents, emptyList()), null)) }
        worker.runNext()
        ui.drain()
        assertEquals(mapOf("folder.phase" to "done", "folder.summary" to listOf("NONE", "PARTIAL", "2", "1", "0")), store.map)
        assertEquals(FolderState.Restored(FolderSummary(Verdict.NONE, Coverage.PARTIAL, 2, 1, 0)), controller().state)
    }

    /** The process died during a scan. Its job is gone, so the truthful state is that it was interrupted. */
    @Test
    fun aScanInterruptedByTheProcessDyingSaysSo() {
        store["folder.phase"] = "busy"
        store["folder.summary"] = arrayListOf("REVIEW", "PARTIAL", "2", "1", "1")
        assertEquals(FolderState.Failed(Reason.INTERRUPTED), controller().state)
        assertEquals("idle", store["folder.phase"])
        assertNull(store["folder.summary"])
        assertEquals(FolderState.Ready, controller().state)
    }

    /** A summary no scan could give, or that is not a summary at all, restores nothing. */
    @Test
    fun savedStateIsReadAsStrictlyAsItIsWritten() {
        val impossible = listOf(
            listOf("NONE", "COMPLETE", "0", "0", "0"),
            listOf("NO_KNOWN_MATCH", "COMPLETE", "2", "1", "0"),
            listOf("NO_KNOWN_MATCH", "COMPLETE", "2", "2", "1"),
            listOf("NO_KNOWN_MATCH", "PARTIAL", "2", "1", "0"),
            listOf("NONE", "PARTIAL", "2", "0", "0"),
            listOf("REVIEW", "INCOMPLETE", "2", "0", "0"),
            listOf("NONE", "INCOMPLETE", "2", "1", "0"),
            listOf("NONE", "INCOMPLETE", "0", "0", "0"),
            listOf("REVIEW", "PARTIAL", "1", "2", "0"),
            listOf("NONE", "INCOMPLETE", "-1", "0", "1"),
            listOf("NONE", "INCOMPLETE", "2", "0", "-1"),
            listOf("NO_KNOWN_MATCH", "COMPLETE", "-1", "-1", "0"),
            listOf("REVIEW", "PARTIAL", "2", "1"),
            listOf("REVIEW", "PARTIAL", "2", "1", "1", "1"),
            listOf("MAYBE", "PARTIAL", "2", "1", "1"),
            listOf("REVIEW", "SOME", "2", "1", "1"),
            listOf("REVIEW", "PARTIAL", "two", "1", "1"),
        )
        for (summary in impossible) {
            val saved = MapStore()
            saved["folder.phase"] = "done"
            saved["folder.summary"] = ArrayList(summary)
            assertEquals(summary.toString(), FolderState.Ready, controller(saved).state)
        }
        for (summary in listOf(null, "REVIEW", arrayListOf(1, 2, 3, 4, 5))) {
            val saved = MapStore()
            saved["folder.phase"] = "done"
            saved["folder.summary"] = summary
            assertEquals(summary.toString(), FolderState.Ready, controller(saved).state)
        }
        val possible = mapOf(
            listOf("NO_KNOWN_MATCH", "COMPLETE", "0", "0", "0") to FolderSummary(Verdict.NO_KNOWN_MATCH, Coverage.COMPLETE, 0, 0, 0),
            listOf("HIGH_CONFIDENCE", "PARTIAL", "3", "1", "2") to FolderSummary(Verdict.HIGH_CONFIDENCE, Coverage.PARTIAL, 3, 1, 2),
            listOf("NONE", "PARTIAL", "3", "3", "1") to FolderSummary(Verdict.NONE, Coverage.PARTIAL, 3, 3, 1),
            listOf("NONE", "INCOMPLETE", "0", "0", "1") to FolderSummary(Verdict.NONE, Coverage.INCOMPLETE, 0, 0, 1),
        )
        for ((summary, expected) in possible) {
            val saved = MapStore()
            saved["folder.phase"] = "done"
            saved["folder.summary"] = ArrayList(summary)
            assertEquals(summary.toString(), FolderState.Restored(expected), controller(saved).state)
        }
    }

    private companion object {
        const val TIMEOUT_MS = 600_000L
    }
}
