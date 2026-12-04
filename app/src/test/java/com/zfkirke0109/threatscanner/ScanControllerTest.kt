package com.zfkirke0109.threatscanner

import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.ArrayDeque
import java.util.concurrent.Executor

class ScanControllerTest {
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val digest = "d3425048c5fdc33ebcb759480c72a20229d16b78ba81e10ddad6f9355314f85f"
    private val clean = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest, 69, db, emptyList())

    /** Runs posted UI work on demand and keeps delayed work until the test advances time. */
    private class FakeUi : UiThread {
        val queue = ArrayDeque<Runnable>()
        val delayed = mutableListOf<Pair<Long, Runnable>>()
        var now = 0L
        override fun post(task: Runnable) { queue.add(task) }
        override fun postDelayed(task: Runnable, delayMs: Long) { delayed += (now + delayMs) to task }
        override fun remove(task: Runnable) { delayed.removeAll { it.second === task } }
        fun drain() { while (queue.isNotEmpty()) queue.poll()!!.run() }
        fun advance(ms: Long) {
            now += ms
            val due = delayed.filter { it.first <= now }
            delayed.removeAll(due)
            due.forEach { it.second.run() }
        }
    }

    private class ManualWorker : Executor {
        val queue = ArrayDeque<Runnable>()
        override fun execute(command: Runnable) { queue.add(command) }
        fun runNext() = queue.poll()!!.run()
    }

    private class MapStore : StateStore {
        val map = HashMap<String, Any?>()
        override fun get(key: String): Any? = map[key]
        override fun set(key: String, value: Any?) { map[key] = value }
    }

    private val ui = FakeUi()
    private val worker = ManualWorker()
    private val store = MapStore()
    private val published = mutableListOf<ScreenState>()

    private fun controller(timeoutMs: Long = 120_000) =
        ScanController(store, ui, worker, timeoutMs) { published += it }

    @Test fun completedScanPublishesReportAndPersistsScreenStateOnly() {
        val c = controller()
        assertTrue(c.start { clean })
        assertEquals(ScreenState.Busy, c.state)
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean), c.state)
        assertEquals(listOf(ScreenState.Busy, ScreenState.Done(clean)), published)
        assertTrue(store.map.keys.none { it.contains("uri", ignoreCase = true) })
        assertTrue(ui.delayed.isEmpty())
    }

    @Test fun cancelledJobCannotPublishLate() {
        val c = controller()
        var sawCancel = false
        c.start { job -> job.onCancel { sawCancel = true }; clean }
        c.cancel()
        assertEquals(Reason.CANCELLED, (c.state as ScreenState.Done).report.reason)
        worker.runNext(); ui.drain()          // the hook registers on the worker after cancel and still runs
        assertTrue(sawCancel)
        assertEquals(Reason.CANCELLED, (c.state as ScreenState.Done).report.reason)
    }

    @Test fun olderJobCannotReplaceNewerResult() {
        val c = controller()
        val newer = ScanReport.complete(Verdict.SELF_TEST, DocumentScanSelfTest.MARKER, 43, db,
            listOf(DocumentScan.SELF_TEST_EVIDENCE))
        c.start { clean }
        c.cancel()
        assertTrue(c.start { newer })
        worker.runNext(); ui.drain()          // old job finishes while the new one is active
        assertEquals(ScreenState.Busy, c.state)
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(newer), c.state)
    }

    @Test fun onlyOneReadAtATime() {
        val c = controller()
        assertTrue(c.start { clean })
        assertFalse(c.start { clean })
        assertEquals(1, worker.queue.size)
    }

    @Test fun timeoutStopsTheJobAndDiscardsItsResult() {
        val c = controller(timeoutMs = 1_000)
        var sawCancel = false
        c.start { job -> job.onCancel { sawCancel = true }; clean }
        ui.advance(999)
        assertEquals(ScreenState.Busy, c.state)
        ui.advance(1)
        assertEquals(Reason.TIMED_OUT, (c.state as ScreenState.Done).report.reason)
        worker.runNext(); ui.drain()
        assertTrue(sawCancel)
        assertEquals(Reason.TIMED_OUT, (c.state as ScreenState.Done).report.reason)
    }

    @Test fun workerFailureBecomesIncompleteNotClean() {
        val c = controller()
        c.start { throw IllegalStateException("bug") }
        worker.runNext(); ui.drain()
        val report = (c.state as ScreenState.Done).report
        assertEquals(Reason.READ_ERROR, report.reason)
        assertNull(report.sha256)
    }

    @Test fun processDeathDuringReadRestoresInterrupted() {
        controller().start { clean }          // saved state says busy, then the process dies
        val restored = controller()
        assertEquals(Reason.INTERRUPTED, (restored.state as ScreenState.Done).report.reason)
        assertTrue(worker.queue.size == 1)     // the dead job is never resumed
    }

    @Test fun processDeathAfterResultRestoresTheSameReport() {
        val listed = ScanReport.complete(Verdict.REVIEW, digest, 69, db,
            listOf(Evidence("echap", digest, Evidence.EXACT_HASH, "surveillance-associated")))
        val c = controller()
        c.start { listed }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(listed), controller().state)
    }

    @Test fun rejectedSelectionIsIncomplete() {
        val c = controller()
        c.reject(Reason.UNAVAILABLE)
        assertEquals(Reason.UNAVAILABLE, (c.state as ScreenState.Done).report.reason)
    }

    @Test fun corruptSavedStateFallsBackToReady() {
        store.map["phase"] = "done"
        store.map["report.verdict"] = "NOT_A_VERDICT"
        assertEquals(ScreenState.Ready, controller().state)
    }
}

/** Shared constant for tests: SHA-256 of fixtures/self-test.txt. */
object DocumentScanSelfTest {
    const val MARKER = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07"
}
