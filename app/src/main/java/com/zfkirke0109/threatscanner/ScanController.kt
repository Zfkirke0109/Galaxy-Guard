package com.zfkirke0109.threatscanner

import com.zfkirke0109.threatscanner.engine.policy.Category
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Kind
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Saved screen state. Holds only what the screen shows: never URIs, file names or file contents, and nothing read from
 * inside a picked APK, such as the name it gives or its signers. Only the fact that an APK was checked is kept.
 */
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
    data class Done(val report: ScanReport, val apk: ApkCheck? = null, val archive: ArchiveCheck? = null) : ScreenState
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
    fun start(task: (ScanJob) -> DocumentResult): Boolean {
        if (active != null) return false
        val job = ScanJob(++nextId)
        active = job
        val onTimeout = Runnable { stop(job, Reason.TIMED_OUT) }
        timeout = onTimeout
        set(ScreenState.Busy)
        ui.postDelayed(onTimeout, timeoutMs)
        worker.execute {
            val result = try {
                task(job)
            } catch (_: Exception) {
                DocumentResult(ScanReport.incomplete(Reason.READ_ERROR, 0, null))
            }
            ui.post { finish(job, result) }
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

    private fun finish(job: ScanJob, result: DocumentResult) {
        if (active !== job || job.isCancelled) return
        clearActive()
        set(ScreenState.Done(result.report, result.apk, result.archive))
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
    private const val NOT_COPIED = "not-copied"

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
                // Issue 10.4: ten fields; an absent explanation or review is empty. Every field is printable ASCII.
                store[P + "evidence"] = ArrayList(r.evidence.map { e ->
                    val review = e.review
                    listOf(
                        e.source, e.evidenceId, e.strength, e.category, e.explanation.orEmpty(),
                        review?.reviewer.orEmpty(), review?.independenceGroup.orEmpty(), review?.date.orEmpty(),
                        review?.promotes?.toString().orEmpty(), e.confirmed.toString(),
                    ).joinToString(SEP.toString())
                })
                store[P + "flags"] = ArrayList(r.flags.map { it.name })
                store[P + "rules"] = r.rules
                store[P + "apk"] = state.apk != null
                // Issue 11.1: an archive check keeps its verdict and coverage only. Names, digests and evidence from
                // inside a picked file are not written to saved state.
                store[P + "archive"] = when (val archive = state.archive) {
                    null -> null
                    ArchiveCheck.NotCopied -> arrayListOf(NOT_COPIED)
                    is ArchiveCheck.Listed -> arrayListOf(archive.report.verdict.name, archive.report.coverage.name)
                    is ArchiveCheck.NotKept -> arrayListOf(archive.verdict.name, archive.coverage.name)
                }
                store[PHASE] = "done"
            }
        }
    }

    fun load(store: StateStore): ScreenState = try {
        when (store[PHASE]) {
            "busy" -> ScreenState.Busy
            // A restored APK check says only that its result was not kept. Older saved state has no marker.
            "done" -> decode(store).let { report ->
                ScreenState.Done(report, if (store[P + "apk"] as Boolean? == true) ApkCheck.NotKept else null, archive(store, report))
            }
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
        // Read back as strictly as the engine writes: a strength, category, flag, review or confirmation it does not
        // have is no report.
        @Suppress("UNCHECKED_CAST")
        val evidence = (store[P + "evidence"] as List<String>).map {
            val f = it.split(SEP)
            when (f.size) {
                // State saved before issue 10.4: no explanation, review or confirmation.
                4 -> Evidence(f[0], f[1], Kind.of(f[2]).strength, Category.of(f[3]).wire)
                10 -> Evidence(f[0], f[1], Kind.of(f[2]).strength, Category.of(f[3]).wire, f[4].ifEmpty { null }, review(f),
                    f[9].toBooleanStrict())
                else -> throw IllegalArgumentException("Not saved evidence")
            }
        }
        // State saved before issue 10.3 has no flags, which is what its reports had.
        @Suppress("UNCHECKED_CAST")
        val flags = (store[P + "flags"] as List<String>?)?.map { Decision.Flag.valueOf(it) }?.toSet() ?: emptySet()
        // State saved before issue 10.4 has no rule set: it was checked against none.
        return ScanReport.complete(verdict, store[P + "sha256"] as String, bytes, db, evidence, flags, store[P + "rules"] as Long?)
    }

    /**
     * A saved archive check, read back as strictly as it is written: a verdict and coverage an archive check can have,
     * after a scan with a verdict, or the marker of one that was not copied. State saved before issue 11.1 has none.
     */
    private fun archive(store: StateStore, report: ScanReport): ArchiveCheck? {
        @Suppress("UNCHECKED_CAST")
        val saved = store[P + "archive"] as List<String>? ?: return null
        require(report.coverage != Coverage.INCOMPLETE) { "A scan without a verdict checked nothing inside" }
        return when (saved.size) {
            1 -> if (saved[0] == NOT_COPIED) ArchiveCheck.NotCopied else throw IllegalArgumentException("Not a saved archive check")
            2 -> ArchiveCheck.NotKept(Verdict.valueOf(saved[0]), Coverage.valueOf(saved[1]))
            else -> throw IllegalArgumentException("Not a saved archive check")
        }
    }

    /** A saved review: all four fields, or none. */
    private fun review(f: List<String>): Review? =
        if (f.subList(5, 9).all { it.isEmpty() }) null else Review(f[5], f[6], f[7], f[8].toBooleanStrict())
}
