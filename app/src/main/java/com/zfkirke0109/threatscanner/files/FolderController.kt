package com.zfkirke0109.threatscanner.files

import com.zfkirke0109.threatscanner.StateStore
import com.zfkirke0109.threatscanner.UiThread
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.util.concurrent.Executor

sealed interface FolderState {
    data object Ready : FolderState

    data class Busy(val progress: FolderProgress, val stopping: Boolean = false) : FolderState

    /** How a scan ended. */
    sealed interface Ended : FolderState

    data class Done(val result: FolderResult) : Ended

    /**
     * No result: the process died during a scan (INTERRUPTED), the folder could not be used (UNAVAILABLE), the data or
     * the rules could not be opened (DATABASE_UNAVAILABLE), or the scan failed otherwise (READ_ERROR).
     */
    data class Failed(val reason: Reason) : Ended

    /** The screen was restored after the process died. Its saved state keeps the summary, never a name. */
    data class Restored(val summary: FolderSummary) : FolderState
}

/**
 * What a folder scan found, without a name: its verdict and coverage, how many documents it found and how many of them
 * it decided, and how many folders it did not list whole. Only a summary that a [FolderReport] can have is one.
 */
data class FolderSummary(val verdict: Verdict, val coverage: Coverage, val found: Int, val checked: Int, val folders: Int) {
    init {
        require(folders >= 0 && checked in 0..found) { "Not a count of a folder scan: $this" }
        val possible = when (coverage) {
            Coverage.COMPLETE -> verdict != Verdict.NONE && checked == found && folders == 0
            Coverage.PARTIAL -> verdict != Verdict.NO_KNOWN_MATCH && checked > 0
            Coverage.INCOMPLETE -> verdict == Verdict.NONE && checked == 0 && found + folders > 0
        }
        require(possible) { "No folder scan ends like this: $this" }
    }

    companion object {
        fun of(report: FolderReport): FolderSummary = FolderSummary(
            report.verdict,
            report.coverage,
            report.documents.size,
            report.documents.count { it.report?.coverage == Coverage.COMPLETE },
            report.folders.size,
        )
    }
}

/**
 * One folder scan at a time (issue 11.2). Stopping it, by the user or at the time limit, cancels the read in progress
 * and lets the worker return what it has. Saved state holds whether a scan was running and the summary of the last
 * one, never a name. All methods run on [ui].
 */
class FolderController(
    private val store: StateStore,
    private val ui: UiThread,
    private val worker: Executor,
    private val timeoutMs: Long,
    private val publish: (FolderState) -> Unit,
) {
    private var active: FolderJob? = null
    private var timeout: Runnable? = null

    var state: FolderState = restore()
        private set

    /** Starts [task] on the worker unless a scan is already running. */
    fun start(task: (FolderJob, (FolderProgress) -> Unit) -> FolderState.Ended): Boolean {
        if (active != null) return false
        val job = FolderJob()
        active = job
        val onTimeout = Runnable { stop(job, FolderEvent.TIMED_OUT) }
        timeout = onTimeout
        set(FolderState.Busy(FolderProgress(0, 0, true)))
        ui.postDelayed(onTimeout, timeoutMs)
        worker.execute {
            val outcome = try {
                task(job) { progress -> ui.post { advance(job, progress) } }
            } catch (_: Exception) {
                FolderState.Failed(Reason.READ_ERROR)
            }
            ui.post { finish(outcome) }
        }
        return true
    }

    /** Asks the running scan to stop. False when no scan is running. */
    fun cancel(): Boolean {
        val job = active ?: return false
        stop(job, FolderEvent.CANCELLED)
        return true
    }

    /** A choice that cannot be scanned at all, such as a URI that is not a folder tree. */
    fun reject(reason: Reason) {
        if (active == null) set(FolderState.Failed(reason))
    }

    /** Stops [job], the running scan: the end of a scan removes its time limit, so a stop never outlives its scan. */
    private fun stop(job: FolderJob, reason: FolderEvent) {
        job.stop(reason)
        clearTimeout()
        val busy = state as? FolderState.Busy ?: return
        set(busy.copy(stopping = true))
    }

    private fun advance(job: FolderJob, progress: FolderProgress) {
        if (active === job) set(FolderState.Busy(progress, stopping = job.isStopped))
    }

    /** Ends the running scan, the only one that can finish: another starts only after this. */
    private fun finish(outcome: FolderState.Ended) {
        active = null
        clearTimeout()
        set(outcome)
    }

    private fun clearTimeout() {
        timeout?.let(ui::remove)
        timeout = null
    }

    private fun set(next: FolderState) {
        state = next
        save(next)
        publish(next)
    }

    private fun save(next: FolderState) {
        when (next) {
            // The summary of the scan before stays until this one ends.
            is FolderState.Busy -> store[PHASE] = BUSY
            is FolderState.Done -> save(FolderSummary.of(next.result.report))
            is FolderState.Restored -> save(next.summary)
            FolderState.Ready, is FolderState.Failed -> {
                store[SUMMARY] = null
                store[PHASE] = IDLE
            }
        }
    }

    private fun save(summary: FolderSummary) {
        store[SUMMARY] = arrayListOf(
            summary.verdict.name, summary.coverage.name, summary.found.toString(), summary.checked.toString(),
            summary.folders.toString(),
        )
        store[PHASE] = DONE
    }

    private fun restore(): FolderState = when (store[PHASE]) {
        // The process died during a scan. Its job is gone, so the truthful state is "interrupted".
        BUSY -> FolderState.Failed(Reason.INTERRUPTED).also { save(it) }
        DONE -> summary()?.let { FolderState.Restored(it) } ?: FolderState.Ready
        else -> FolderState.Ready
    }

    /** The saved summary, read back as strictly as it is written; anything else restores nothing. */
    private fun summary(): FolderSummary? = try {
        val saved = store[SUMMARY] as List<*>
        require(saved.size == 5) { "Not a saved summary" }
        val counts = saved.subList(2, 5).map { (it as String).toInt() }
        FolderSummary(Verdict.valueOf(saved[0] as String), Coverage.valueOf(saved[1] as String), counts[0], counts[1], counts[2])
    } catch (_: RuntimeException) {
        null
    }

    private companion object {
        const val PHASE = "folder.phase"
        const val SUMMARY = "folder.summary"
        const val BUSY = "busy"
        const val DONE = "done"
        const val IDLE = "idle"
    }
}
