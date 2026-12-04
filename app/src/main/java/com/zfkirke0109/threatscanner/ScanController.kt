package com.zfkirke0109.threatscanner

import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/** Saved screen state. Holds only what the screen shows: never URIs, file names or file contents. */
interface StateStore {
    operator fun get(key: String): Any?
    operator fun set(key: String, value: Any?)
}

/** The thread that owns screen state. */
interface UiThread {
    fun post(task: Runnable)
    fun postDelayed(task: Runnable, delayMs: Long)
    fun remove(task: Runnable)
}

sealed interface ScreenState {
    data object Ready : ScreenState
    data object Busy : ScreenState
    data class Done(val report: ScanReport) : ScreenState
}

/** One read. Cancellation runs registered hooks once, for example to close a blocked provider stream. */
class ScanJob internal constructor(val id: Long) {
    private val cancelled = AtomicBoolean()
    private val hooks = CopyOnWriteArrayList<Runnable>()

    val isCancelled: Boolean get() = cancelled.get()

    fun onCancel(hook: Runnable) {
        hooks += hook
        if (cancelled.get() && hooks.remove(hook)) hook.run()
    }

    internal fun cancel() {
        if (cancelled.compareAndSet(false, true)) {
            for (hook in hooks) if (hooks.remove(hook)) hook.run()
        }
    }
}

/**
 * Single-document scan state machine. One read at a time; a job that was cancelled, timed out or superseded
 * can never publish. All methods except the worker body run on [ui].
 */
class ScanController(
    private val store: StateStore,
    private val ui: UiThread,
    private val worker: Executor,
    private val timeoutMs: Long,
    private val publish: (ScreenState) -> Unit,
) {
    private var nextId = 0L
    private var active: ScanJob? = null
    private var timeout: Runnable? = null

    var state: ScreenState = restore()
        private set

    /** Starts [task] on the worker unless a read is already running. */
    fun start(task: (ScanJob) -> ScanReport): Boolean {
        if (active != null) return false
        val job = ScanJob(++nextId)
        active = job
        val onTimeout = Runnable { stop(job, Reason.TIMED_OUT) }
        timeout = onTimeout
        set(ScreenState.Busy)
        ui.postDelayed(onTimeout, timeoutMs)
        worker.execute {
            val report = try {
                task(job)
            } catch (_: Exception) {
                ScanReport.incomplete(Reason.READ_ERROR, 0, null)
            }
            ui.post { finish(job, report) }
        }
        return true
    }

    fun cancel() {
        active?.let { stop(it, Reason.CANCELLED) }
    }

    /** A selection that cannot be read at all, such as a non-content URI. */
    fun reject(reason: Reason) {
        if (active == null) set(ScreenState.Done(ScanReport.incomplete(reason, 0, null)))
    }

    private fun finish(job: ScanJob, report: ScanReport) {
        if (active !== job || job.isCancelled) return
        clearActive()
        set(ScreenState.Done(report))
    }

    private fun stop(job: ScanJob, reason: Reason) {
        if (active !== job) return
        clearActive()
        job.cancel()
        set(ScreenState.Done(ScanReport.incomplete(reason, 0, null)))
    }

    private fun clearActive() {
        active = null
        timeout?.let(ui::remove)
        timeout = null
    }

    private fun set(next: ScreenState) {
        state = next
        ReportCodec.save(store, next)
        publish(next)
    }

    private fun restore(): ScreenState {
        val restored = ReportCodec.load(store)
        if (restored == ScreenState.Busy) {
            // The process died during a read. The job is gone, so the truthful state is "interrupted".
            val interrupted = ScreenState.Done(ScanReport.incomplete(Reason.INTERRUPTED, 0, null))
            ReportCodec.save(store, interrupted)
            return interrupted
        }
        return restored
    }
}

/** Encodes screen state as bundle-safe primitives. Unknown or inconsistent input restores [ScreenState.Ready]. */
object ReportCodec {
    private const val PHASE = "phase"
    private const val P = "report."
    private const val SEP = '\u001f'

    fun save(store: StateStore, state: ScreenState) {
        when (state) {
            ScreenState.Ready -> store[PHASE] = "ready"
            ScreenState.Busy -> store[PHASE] = "busy"
            is ScreenState.Done -> {
                val r = state.report
                store[P + "verdict"] = r.verdict.name
                store[P + "coverage"] = r.coverage.name
                store[P + "reason"] = r.reason?.name
                store[P + "sha256"] = r.sha256
                store[P + "bytes"] = r.bytesRead
                val db = r.database
                store[P + "db"] = db?.let { arrayListOf(it.source, it.revision, it.sourceDate, it.count.toString(), it.generation.toString()) }
                store[P + "evidence"] = ArrayList(r.evidence.map { listOf(it.source, it.evidenceId, it.strength, it.category).joinToString(SEP.toString()) })
                store[PHASE] = "done"
            }
        }
    }

    fun load(store: StateStore): ScreenState = try {
        when (store[PHASE]) {
            "busy" -> ScreenState.Busy
            "done" -> ScreenState.Done(decode(store))
            else -> ScreenState.Ready
        }
    } catch (_: RuntimeException) {
        ScreenState.Ready
    }

    private fun decode(store: StateStore): ScanReport {
        val verdict = Verdict.valueOf(store[P + "verdict"] as String)
        val coverage = Coverage.valueOf(store[P + "coverage"] as String)
        val bytes = store[P + "bytes"] as Long
        @Suppress("UNCHECKED_CAST")
        val db = (store[P + "db"] as List<String>?)?.let {
            require(it.size == 5)
            DatabaseIdentity(it[0], it[1], it[2], it[3].toInt(), it[4].toLong())
        }
        if (coverage == Coverage.INCOMPLETE) {
            return ScanReport.incomplete(Reason.valueOf(store[P + "reason"] as String), bytes, db)
        }
        @Suppress("UNCHECKED_CAST")
        val evidence = (store[P + "evidence"] as List<String>).map {
            val f = it.split(SEP)
            require(f.size == 4)
            Evidence(f[0], f[1], f[2], f[3])
        }
        return ScanReport.complete(verdict, store[P + "sha256"] as String, bytes, db, evidence)
    }
}
