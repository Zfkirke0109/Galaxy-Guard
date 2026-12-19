package com.zfkirke0109.threatscanner.performance

import com.zfkirke0109.threatscanner.ScanJob
import com.zfkirke0109.threatscanner.ScanViewModel
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/** Issue 13.3: where the harness's data comes from. */
enum class Source(val wire: String) {
    /** The file's own descriptor, as a provider of local files hands over. */
    LOCAL("local"),

    /** The file streamed through a pipe, as from a provider that fetches or converts its documents. */
    PIPE("pipe"),
}

enum class Phase(val wire: String) {
    /** The first scan in a newly started process, which also opens the database and reads the rules. */
    FIRST("first"),

    /** A scan of data written or read just before, so in the page cache, as each run's cached share shows. */
    WARM("warm"),
}

/**
 * One scan measured: its time by the harness's clock, the bytes it read and the most memory it added. [cachedBytes] is
 * how much of the data was in the page cache when it started, if that could be told. [problem] says why the run
 * measured nothing, if it did not; [database] and [rules] are what it was checked against.
 */
data class Measurement(
    val nanos: Long,
    val bytes: Long,
    val peakExtraPssKib: Long,
    val cachedBytes: Long? = null,
    val problem: String? = null,
    val database: DatabaseIdentity? = null,
    val rules: Long? = null,
)

/** The runs of one source, size and phase. */
data class Series(val source: Source, val size: Long, val phase: Phase, val runs: List<Measurement>) {
    val label: String get() = "${source.wire} ${sizeText(size)} ${phase.wire}"

    /** The throughput of each run without a problem, in MiB/s. */
    val throughput: List<Double>
        get() = runs.filter { it.problem == null }.map { PerformanceStats.mibPerSecond(it.bytes, it.nanos) }

    /** What the instrumented test sends about these runs, every value in plain ASCII. */
    fun status(): Map<String, String> {
        val status = linkedMapOf(
            "harness" to "series", "source" to source.wire, "bytes" to size.toString(), "phase" to phase.wire,
            "runs" to runs.size.toString(), "ms" to runs.joinToString(",") { one(it.nanos / 1e6) },
        )
        val throughput = throughput
        if (throughput.isNotEmpty()) {
            val summary = PerformanceStats.summarize(throughput)
            status["mibps"] = throughput.joinToString(",") { one(it) }
            status["p50"] = one(summary.p50)
            status["p95"] = one(summary.p95)
            status["min"] = one(summary.min)
            status["max"] = one(summary.max)
        }
        status["extraPssKib"] = runs.joinToString(",") { it.peakExtraPssKib.toString() }
        status["cachedPercent"] = runs.joinToString(",") { run -> run.cachedBytes?.let { one(it * 100.0 / size) } ?: "unknown" }
        if (phase == Phase.FIRST) {
            runs.firstOrNull { it.database != null }?.let { run ->
                val database = run.database!!
                status["databaseSource"] = database.source
                status["databaseRevision"] = database.revision
                status["databaseGeneration"] = database.generation.toString()
                status["databaseCount"] = database.count.toString()
                status["rules"] = run.rules?.toString() ?: "none"
            }
        }
        val problems = runs.mapNotNull { it.problem }
        if (problems.isNotEmpty()) status["problems"] = problems.joinToString("; ")
        return status
    }
}

/** The stops of scans of one source and size: the time of each scan that the stop ended, and what went wrong. */
data class Stops(val source: Source, val size: Long, val millis: List<Long>, val problems: List<String>) {
    fun status(): Map<String, String> {
        val status = linkedMapOf(
            "harness" to "stops", "source" to source.wire, "bytes" to size.toString(),
            "stops" to (millis.size + problems.size).toString(),
        )
        if (millis.isNotEmpty()) {
            status["ms"] = millis.joinToString(",")
            status["max"] = millis.max().toString()
        }
        if (problems.isNotEmpty()) status["problems"] = problems.joinToString("; ")
        return status
    }
}

data class Results(val series: List<Series>, val stops: List<Stops>) {
    /** Every run and stop that measured nothing. Whatever the budgets, such a run fails the harness. */
    val problems: List<String>
        get() = series.flatMap { series -> series.runs.mapNotNull { it.problem } } + stops.flatMap { it.problems }

    /**
     * The budgets missed: the P50 throughput of the warm runs of the largest local size, the peak extra PSS of every run,
     * the first included, and every stop.
     */
    fun missed(budgets: Budgets): List<String> {
        val local = series.filter { it.source == Source.LOCAL && it.phase != Phase.FIRST }
        val largest = local.maxOfOrNull { it.size }
        val p50 = linkedMapOf<String, Double>()
        for (series in local) {
            if (series.size == largest && series.throughput.isNotEmpty()) {
                p50[series.label] = PerformanceStats.percentile(series.throughput, 50)
            }
        }
        val pss = series.flatMap { it.runs }.maxOfOrNull { it.peakExtraPssKib } ?: 0
        return budgets.problems(p50, pss, stops.flatMap { it.millis })
    }

    fun statuses(): List<Map<String, String>> = series.map { it.status() } + stops.map { it.status() }
}

/**
 * Issue 13.3: measures scans of harmless data through [target]. [run] makes a first scan, then [runs] warm runs of each
 * source and size, then stops [runs] scans of the largest size from each source. An app cannot drop the page cache on a
 * stock device, so no run is cold; each records instead how much of its data was cached when it started.
 *
 * A run starts after the target settles, as by collecting garbage. Its time is taken on the scan's own thread with
 * [clock]. The process's PSS is sampled every [sampleMillis] and once at the end; the run's extra PSS is the peak less
 * the PSS just before it. A run that is not a complete scan of the data, with the digest [expected] and no known match,
 * or that takes longer than [scanTimeoutMillis], measures nothing and is a problem. A stop comes [stopAfterMillis]
 * after the scan opens its data, through the scan's job as the screen's stop does, and is timed until the scan ends.
 */
class ScanHarness(
    private val target: Target,
    private val sizes: List<Long> = BenignData.SIZES,
    private val expected: (Long) -> String = { BenignData.DIGESTS.getValue(it) },
    private val runs: Int = 5,
    private val sources: List<Source> = Source.entries,
    private val sampleMillis: Long = 50,
    private val stopAfterMillis: Long = 20,
    private val scanTimeoutMillis: Long = ScanViewModel.TIMEOUT_MS,
    private val stopTimeoutMillis: Long = 30_000,
    private val clock: () -> Long = System::nanoTime,
) {
    interface Target {
        /** Scans the data of [size] bytes from [source] as [job]. */
        fun scan(source: Source, size: Long, job: ScanJob): DocumentResult

        /** How many times the data of [size] bytes from [source] has been opened. */
        fun opens(source: Source, size: Long): Int

        /** How many bytes of the data of [size] bytes are in the page cache, or null when that cannot be told. */
        fun cached(size: Long): Long?

        /** The process's proportional set size, in KiB. */
        fun pss(): Long

        /** Readies the process for a run, as by collecting garbage. */
        fun settle()
    }

    init {
        require(runs >= 1) { "At least one run" }
        require(sizes.isNotEmpty() && sizes.all { it in 1..DigestScanner.MAX_BYTES }) { "Sizes from 1 byte to the reader's limit" }
        require(sources.isNotEmpty()) { "At least one source" }
        require(sampleMillis > 0 && stopAfterMillis >= 0 && scanTimeoutMillis > 0 && stopTimeoutMillis > 0) { "Bad timing" }
    }

    private val jobs = AtomicLong()

    fun run(): Results {
        val series = mutableListOf(series(sources.first(), sizes.min(), Phase.FIRST))
        for (source in sources) for (size in sizes) series += series(source, size, Phase.WARM)
        return Results(series, sources.map { stops(it, sizes.max()) })
    }

    fun series(source: Source, size: Long, phase: Phase): Series {
        val label = "${source.wire} ${sizeText(size)} ${phase.wire}"
        val count = if (phase == Phase.FIRST) 1 else runs
        return Series(source, size, phase, (1..count).map { n -> measure(source, size, if (phase == Phase.FIRST) label else "$label run $n") })
    }

    fun stops(source: Source, size: Long): Stops {
        val millis = mutableListOf<Long>()
        val problems = mutableListOf<String>()
        for (n in 1..runs) {
            val label = "${source.wire} ${sizeText(size)} stop $n"
            val opened = target.opens(source, size)
            val job = ScanJob(jobs.incrementAndGet())
            val scan = start(source, size, job)
            val waitUntil = System.nanoTime() + MILLISECONDS.toNanos(stopTimeoutMillis)
            while (target.opens(source, size) == opened && !scan.isDone && System.nanoTime() < waitUntil) Thread.sleep(1)
            val reached = target.opens(source, size) != opened
            if (reached && !scan.isDone && stopAfterMillis > 0) Thread.sleep(stopAfterMillis)
            val stoppedAt = clock()
            job.cancel()
            val timed = try {
                scan.get(stopTimeoutMillis, MILLISECONDS)
            } catch (_: TimeoutException) {
                problems += if (reached) "$label: did not end within $stopTimeoutMillis ms of the stop" else unopened(label)
                continue
            } catch (e: ExecutionException) {
                problems += "$label: failed with ${failure(e)}"
                continue
            }
            val report = timed.result.report
            when {
                report.reason != Reason.CANCELLED -> problems += "$label: not stopped (${report.reason ?: report.coverage})"
                reached -> millis += ceilMillis(timed.ended - stoppedAt)
                // Stopped before its data was open, so the time says nothing about a stop during a read.
                else -> problems += unopened(label)
            }
        }
        return Stops(source, size, millis, problems)
    }

    private fun unopened(label: String) = "$label: had not opened its data within $stopTimeoutMillis ms"

    private fun measure(source: Source, size: Long, label: String): Measurement {
        val cached = target.cached(size)
        target.settle()
        val baseline = target.pss()
        val peak = AtomicLong(baseline)
        val finished = CountDownLatch(1)
        val sampler = thread(name = "harness-pss", isDaemon = true) {
            while (!finished.await(sampleMillis, MILLISECONDS)) peak.accumulateAndGet(target.pss()) { a, b -> maxOf(a, b) }
        }
        val job = ScanJob(jobs.incrementAndGet())
        val started = clock()
        val scan = start(source, size, job)
        var timed: Timed? = null
        var problem: String? = null
        try {
            timed = scan.get(scanTimeoutMillis, MILLISECONDS)
        } catch (_: TimeoutException) {
            job.cancel()
            runCatching { scan.get(stopTimeoutMillis, MILLISECONDS) }
            problem = "not done within the scan timeout of $scanTimeoutMillis ms"
        } catch (e: ExecutionException) {
            problem = "failed with ${failure(e)}"
        }
        val nanos = timed?.let { it.ended - it.started } ?: (clock() - started)
        finished.countDown()
        sampler.join()
        peak.accumulateAndGet(target.pss()) { a, b -> maxOf(a, b) }
        val report = timed?.result?.report
        problem = problem ?: timed?.let { check(it.result, size, nanos) }
        return Measurement(
            nanos, report?.bytesRead ?: 0, peak.get() - baseline, cached, problem?.let { "$label: $it" }, report?.database,
            report?.rules,
        )
    }

    /** Why [result] measured nothing, if it did not. */
    private fun check(result: DocumentResult, size: Long, nanos: Long): String? {
        val report = result.report
        return when {
            report.coverage != Coverage.COMPLETE -> "incomplete (${report.reason ?: report.coverage})"
            report.sha256 != expected(size) -> "its digest is not the data's"
            report.bytesRead != size -> "read ${report.bytesRead} bytes of $size"
            report.verdict != Verdict.NO_KNOWN_MATCH -> "verdict ${report.verdict}, not NO_KNOWN_MATCH"
            result.apk != null || result.archive != null -> "checked as an APK or archive"
            nanos <= 0 -> "no time passed by the clock"
            else -> null
        }
    }

    private class Timed(val result: DocumentResult, val started: Long, val ended: Long)

    /** Starts a scan on a thread of its own, so that one that never ends holds only that thread. */
    private fun start(source: Source, size: Long, job: ScanJob): FutureTask<Timed> {
        val task = FutureTask {
            val started = clock()
            val result = target.scan(source, size, job)
            Timed(result, started, clock())
        }
        thread(name = "harness-scan", isDaemon = true) { task.run() }
        return task
    }

    private fun failure(e: ExecutionException) = (e.cause ?: e)::class.java.simpleName
}

private const val KIB = 1L shl 10
private const val MIB = 1L shl 20

internal fun sizeText(bytes: Long): String = when {
    bytes % MIB == 0L -> "${bytes / MIB} MiB"
    bytes % KIB == 0L -> "${bytes / KIB} KiB"
    else -> "$bytes bytes"
}

private fun one(value: Double) = String.format(Locale.ROOT, "%.1f", value)

/** Nanoseconds as whole milliseconds, rounded up, so a time is never shown under a budget it missed. */
private fun ceilMillis(nanos: Long): Long = if (nanos <= 0) 0 else (nanos + 999_999) / 1_000_000
