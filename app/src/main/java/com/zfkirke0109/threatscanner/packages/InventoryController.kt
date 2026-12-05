package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.StateStore
import com.zfkirke0109.threatscanner.UiThread
import com.zfkirke0109.threatscanner.engine.report.Reason
import java.util.concurrent.Executor

sealed interface InventoryState {
    data object Ready : InventoryState

    /** [total] is 0 until the visible apps are listed. */
    data class Busy(val checked: Int, val total: Int, val stopping: Boolean = false) : InventoryState

    data class Done(val result: InventoryResult) : InventoryState

    /** No result: the process died during a check (INTERRUPTED), or the apps could not be listed (READ_ERROR). */
    data class Failed(val reason: Reason) : InventoryState
}

/**
 * One check of installed apps at a time (issue 08). Stopping it, by the user or at the time limit, lets the worker
 * finish the app it is reading and return what it has checked; the result says how many apps it did not reach.
 * Saved state holds only whether a check was running, never package names. All methods run on [ui].
 */
class InventoryController(
    private val store: StateStore,
    private val ui: UiThread,
    private val worker: Executor,
    private val timeoutMs: Long,
    private val publish: (InventoryState) -> Unit,
) {
    private var active: InventoryJob? = null
    private var timeout: Runnable? = null

    var state: InventoryState = restore()
        private set

    /** Starts [task] on the worker unless a check is already running. */
    fun start(task: (InventoryJob, (checked: Int, total: Int) -> Unit) -> InventoryResult): Boolean {
        if (active != null) return false
        val job = InventoryJob()
        active = job
        val onTimeout = Runnable { stop(job, Reason.TIMED_OUT) }
        timeout = onTimeout
        set(InventoryState.Busy(0, 0))
        ui.postDelayed(onTimeout, timeoutMs)
        worker.execute {
            val outcome = try {
                InventoryState.Done(task(job) { checked, total -> ui.post { progress(job, checked, total) } })
            } catch (_: Exception) {
                InventoryState.Failed(Reason.READ_ERROR)
            }
            ui.post { finish(job, outcome) }
        }
        return true
    }

    /** Asks the running check to stop after the app it is reading. False when no check is running. */
    fun cancel(): Boolean {
        val job = active ?: return false
        stop(job, Reason.CANCELLED)
        return true
    }

    private fun stop(job: InventoryJob, reason: Reason) {
        if (active !== job) return
        job.stop(reason)
        clearTimeout()
        val busy = state as? InventoryState.Busy ?: return
        set(busy.copy(stopping = true))
    }

    private fun progress(job: InventoryJob, checked: Int, total: Int) {
        if (active === job) set(InventoryState.Busy(checked, total, stopping = job.isStopped))
    }

    private fun finish(job: InventoryJob, outcome: InventoryState) {
        if (active !== job) return
        active = null
        clearTimeout()
        set(outcome)
    }

    private fun clearTimeout() {
        timeout?.let(ui::remove)
        timeout = null
    }

    private fun set(next: InventoryState) {
        state = next
        store[PHASE] = if (next is InventoryState.Busy) BUSY else IDLE
        publish(next)
    }

    private fun restore(): InventoryState {
        if (store[PHASE] != BUSY) return InventoryState.Ready
        // The process died during a check. Its job is gone, so the truthful state is "interrupted".
        store[PHASE] = IDLE
        return InventoryState.Failed(Reason.INTERRUPTED)
    }

    private companion object {
        const val PHASE = "inventory.phase"
        const val BUSY = "busy"
        const val IDLE = "idle"
    }
}
