package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.FakeUi
import com.zfkirke0109.threatscanner.ManualWorker
import com.zfkirke0109.threatscanner.MapStore
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Issue 08: one check of installed apps at a time. Stopping it, by the user or at the time limit, keeps the apps that
 * were already checked and says how many were not reached. Saved state holds only whether a check was running.
 */
class InventoryControllerTest {
    private val db = DatabaseIdentity("alpha", "rev-alpha", "2026-11-30T00:00:00Z", 1, 2)
    private val scope = InventoryScope(visible = 2, allApps = true)
    private val first = PackageReport.incomplete("org.example.first", Reason.CHANGED)

    private val ui = FakeUi()
    private val worker = ManualWorker()
    private val store = MapStore()
    private val published = mutableListOf<InventoryState>()

    private fun controller(timeoutMs: Long = 600_000) = InventoryController(store, ui, worker, timeoutMs) { published += it }

    private fun result(stopped: Reason?, vararg reports: PackageReport) = InventoryResult(scope, reports.toList(), stopped, db, 1)

    @Test
    fun aFinishedCheckPublishesItsProgressAndResult() {
        val c = controller()
        assertTrue(c.start { _, progress -> progress(1, 2); progress(2, 2); result(null, first) })
        assertEquals(InventoryState.Busy(0, 0), c.state)
        worker.runNext()
        ui.drain()
        assertEquals(
            listOf(InventoryState.Busy(0, 0), InventoryState.Busy(1, 2), InventoryState.Busy(2, 2), InventoryState.Done(result(null, first))),
            published,
        )
        assertTrue("the time limit is cleared", ui.delayed.isEmpty())
        // No package names reach saved state.
        assertEquals(mapOf("inventory.phase" to "idle"), store.map)
    }

    @Test
    fun stoppingKeepsWhatWasAlreadyChecked() {
        val c = controller()
        c.start { job, _ -> result(job.stopReason, first) }
        assertTrue(c.cancel())
        assertEquals(InventoryState.Busy(0, 0, stopping = true), c.state)
        worker.runNext()
        ui.drain()
        assertEquals(InventoryState.Done(result(Reason.CANCELLED, first)), c.state)
        assertEquals(1, (c.state as InventoryState.Done).result.notChecked)
    }

    @Test
    fun theTimeLimitStopsTheCheck() {
        val c = controller(timeoutMs = 1_000)
        c.start { job, _ -> result(job.stopReason) }
        ui.advance(1_000)
        worker.runNext()
        ui.drain()
        assertEquals(Reason.TIMED_OUT, (c.state as InventoryState.Done).result.stopped)
    }

    @Test
    fun aStopAfterTheTimeLimitKeepsTheTimeLimitAsTheReason() {
        val c = controller(timeoutMs = 1_000)
        c.start { job, _ -> result(job.stopReason) }
        ui.advance(1_000)
        c.cancel()
        worker.runNext()
        ui.drain()
        assertEquals(Reason.TIMED_OUT, (c.state as InventoryState.Done).result.stopped)
    }

    @Test
    fun oneCheckAtATime() {
        val c = controller()
        assertTrue(c.start { _, _ -> result(null) })
        assertFalse(c.start { _, _ -> result(null) })
        assertEquals(1, worker.queue.size)
        worker.runNext()
        ui.drain()
        assertFalse(c.cancel())
        assertTrue(c.start { _, _ -> result(null) })
    }

    @Test
    fun aCheckThatFailsHasNoResult() {
        val c = controller()
        c.start { _, _ -> error("package service died") }
        worker.runNext()
        ui.drain()
        assertEquals(InventoryState.Failed(Reason.READ_ERROR), c.state)
        assertEquals("idle", store.map["inventory.phase"])
    }

    @Test
    fun processDeathDuringACheckRestoresInterrupted() {
        store.map["inventory.phase"] = "busy"
        assertEquals(InventoryState.Failed(Reason.INTERRUPTED), controller().state)
        assertEquals("idle", store.map["inventory.phase"])
        // A finished check's results are not kept across process death: the section starts again.
        assertEquals(InventoryState.Ready, controller().state)
    }
}
