package com.zfkirke0109.threatscanner.performance

import com.zfkirke0109.threatscanner.ScanJob
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Issue 13.3: the performance harness against a fake target, whose scans, clock, memory and page cache each test
 * controls. The harness measures a first scan, then warm runs of each source and size, then stops; it records how much
 * of the data was cached when each run started, marks every run that is not a complete scan of the data it expected,
 * and applies budgets only when asked.
 */
class ScanHarnessTest {
    private val clock = AtomicLong(5_000_000_000L)
    private val target = FakeTarget()
    /** Lets go of fake scans that wait for it, such as one that ignores its stop. */
    private val released = CountDownLatch(1)

    @After
    fun release() = released.countDown()

    private fun harness(
        sizes: List<Long> = listOf(MIB, 4 * MIB),
        runs: Int = 2,
        sources: List<Source> = listOf(Source.LOCAL, Source.PIPE),
        sampleMillis: Long = 1,
        stopAfterMillis: Long = 0,
        scanTimeoutMillis: Long = 10_000,
        stopTimeoutMillis: Long = 10_000,
    ) = ScanHarness(
        target, sizes = sizes, expected = ::digest, runs = runs, sources = sources, sampleMillis = sampleMillis,
        stopAfterMillis = stopAfterMillis, scanTimeoutMillis = scanTimeoutMillis, stopTimeoutMillis = stopTimeoutMillis,
        clock = clock::get,
    )

    /** A scan that reads until it is stopped, then takes [stopNanos] to end, by the fake clock. */
    private fun stoppable(stopNanos: (Int) -> Long = { 0 }): (Int, Long, ScanJob) -> DocumentResult = { index, _, job ->
        while (!job.isCancelled) check(!released.await(1, MILLISECONDS)) { "never stopped" }
        clock.addAndGet(stopNanos(index))
        DocumentResult(ScanReport.incomplete(Reason.CANCELLED, 4096, null))
    }

    @Test
    fun aRunIsAFirstScanThenWarmRunsOfEachSourceAndSizeThenStops() {
        val results = harness().run()
        val expected = mutableListOf("cached $MIB", "settle", "scan local $MIB")
        for (source in listOf("local", "pipe")) for (size in listOf(MIB, 4 * MIB)) {
            repeat(2) { expected += listOf("cached $size", "settle", "scan $source $size") }
        }
        for (source in listOf("local", "pipe")) repeat(2) { expected += "scan $source ${4 * MIB}" }
        assertEquals(expected, target.events)
        assertEquals(
            listOf("local 1 MiB first", "local 1 MiB warm", "local 4 MiB warm", "pipe 1 MiB warm", "pipe 4 MiB warm"),
            results.series.map { it.label },
        )
        assertEquals(listOf(1, 2, 2, 2, 2), results.series.map { it.runs.size })
        assertEquals(listOf(Source.LOCAL to 4 * MIB, Source.PIPE to 4 * MIB), results.stops.map { it.source to it.size })
        assertEquals(results.series.map { it.status() } + results.stops.map { it.status() }, results.statuses())
    }

    @Test
    fun eachRunIsTimedWithTheClockAndSummarized() {
        val seconds = listOf(1.0, 2.0, 4.0, 0.5)
        target.behaviour = { index, size, _ -> clock.addAndGet((seconds[index] * 1e9).toLong()); complete(size) }
        val series = harness(runs = 4).series(Source.LOCAL, 4 * MIB, Phase.WARM)
        assertEquals(listOf(4.0, 2.0, 1.0, 8.0), series.throughput)
        assertEquals(
            mapOf(
                "harness" to "series", "source" to "local", "bytes" to "4194304", "phase" to "warm", "runs" to "4",
                "ms" to "1000.0,2000.0,4000.0,500.0", "mibps" to "4.0,2.0,1.0,8.0", "p50" to "2.0", "p95" to "8.0",
                "min" to "1.0", "max" to "8.0", "extraPssKib" to "0,0,0,0", "cachedPercent" to "100.0,100.0,100.0,100.0",
            ),
            series.status(),
        )
    }

    @Test
    fun theFirstScanSaysWhichDatabaseAndRulesTheScansUsed() {
        target.behaviour = { _, size, _ -> clock.addAndGet(2_000_000); complete(size) }
        val first = harness().series(Source.PIPE, MIB, Phase.FIRST)
        assertEquals(listOf("cached $MIB", "settle", "scan pipe $MIB"), target.events)
        assertEquals(
            mapOf(
                "harness" to "series", "source" to "pipe", "bytes" to "1048576", "phase" to "first", "runs" to "1",
                "ms" to "2.0", "mibps" to "500.0", "p50" to "500.0", "p95" to "500.0", "min" to "500.0", "max" to "500.0",
                "extraPssKib" to "0", "cachedPercent" to "100.0", "databaseSource" to "test", "databaseRevision" to "r1",
                "databaseGeneration" to "9",
                "databaseCount" to "3", "rules" to "7",
            ),
            first.status(),
        )
    }

    @Test
    fun theSamplerCatchesAPeakThatEndsBeforeTheScanDoes() {
        target.high = 45_000
        target.behaviour = { _, size, _ ->
            target.memory = 45_000
            val sampled = target.sampledHigh.await(10, SECONDS)
            target.memory = 40_100
            check(sampled) { "never sampled during the scan" }
            done(size)
        }
        val run = harness(runs = 1).series(Source.LOCAL, MIB, Phase.WARM).runs.single()
        assertEquals(null, run.problem)
        assertEquals(5_000, run.peakExtraPssKib)
    }

    @Test
    fun theLastSampleCountsAndLessMemoryThanBeforeIsNoExtra() {
        val after = listOf(43_000L, 30_000L)
        target.behaviour = { index, size, _ ->
            target.memory = after[index]
            done(size)
        }
        val runs = harness(sampleMillis = 60_000).series(Source.LOCAL, MIB, Phase.WARM).runs
        assertEquals(listOf(3_000L, 0L), runs.map { it.peakExtraPssKib })
    }

    @Test
    fun theBaselineIsThePssAfterTheTargetSettles() {
        target.memory = 50_000
        target.settled = 40_000
        target.behaviour = { _, size, _ ->
            target.memory = 43_000
            done(size)
        }
        val run = harness(runs = 1, sampleMillis = 60_000).series(Source.LOCAL, MIB, Phase.WARM).runs.single()
        assertEquals(3_000, run.peakExtraPssKib)
    }

    @Test
    fun eachRunRecordsHowMuchOfItsDataWasCachedWhenItStarted() {
        val cached = mutableListOf(MIB, MIB / 2, 0L)
        target.cached = { if (it == MIB) cached.removeAt(0) else null }
        val harness = harness()
        val first = harness.series(Source.LOCAL, MIB, Phase.FIRST)
        val warm = harness.series(Source.PIPE, MIB, Phase.WARM)
        val unknown = harness.series(Source.LOCAL, 4 * MIB, Phase.WARM)
        assertEquals(listOf(MIB), first.runs.map { it.cachedBytes })
        assertEquals(listOf(MIB / 2, 0L), warm.runs.map { it.cachedBytes })
        assertEquals(listOf(null, null), unknown.runs.map { it.cachedBytes })
        assertEquals("100.0", first.status()["cachedPercent"])
        assertEquals("50.0,0.0", warm.status()["cachedPercent"])
        assertEquals("unknown,unknown", unknown.status()["cachedPercent"])
    }

    @Test
    fun aRunThatIsNotACompleteScanOfTheDataIsAProblemAndNotATime() {
        target.behaviour = { index, size, _ ->
            when (index) {
                0 -> DocumentResult(ScanReport.incomplete(Reason.READ_ERROR, 10, DATABASE))
                1 -> DocumentResult(ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest(size + 1), size, DATABASE, emptyList()))
                2 -> DocumentResult(ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest(size), size - 1, DATABASE, emptyList()))
                3 -> DocumentResult(
                    ScanReport.complete(Verdict.SELF_TEST, digest(size), size, DATABASE, listOf(DocumentScan.SELF_TEST_EVIDENCE)),
                )
                4 -> done(size).copy(apk = ApkCheck.NotKept)
                5 -> throw IllegalStateException("the reader broke")
                6 -> complete(size)
                else -> {
                    clock.addAndGet(1_000_000_000)
                    complete(size)
                }
            }
        }
        val series = harness(runs = 8).series(Source.PIPE, MIB, Phase.WARM)
        val problems = listOf(
            "pipe 1 MiB warm run 1: incomplete (READ_ERROR)",
            "pipe 1 MiB warm run 2: its digest is not the data's",
            "pipe 1 MiB warm run 3: read 1048575 bytes of 1048576",
            "pipe 1 MiB warm run 4: verdict SELF_TEST, not NO_KNOWN_MATCH",
            "pipe 1 MiB warm run 5: checked as an APK or archive",
            "pipe 1 MiB warm run 6: failed with IllegalStateException",
            "pipe 1 MiB warm run 7: no time passed by the clock",
        )
        assertEquals(problems, series.runs.mapNotNull { it.problem })
        assertEquals(listOf(1.0), series.throughput)
        assertEquals("1.0", series.status()["p50"])
        assertEquals(problems.joinToString("; "), series.status()["problems"])
    }

    @Test
    fun aScanPastTheTimeoutIsStoppedAndAProblem() {
        val stopped = CountDownLatch(1)
        target.behaviour = { _, _, job ->
            while (!job.isCancelled) check(!released.await(1, MILLISECONDS)) { "never stopped" }
            stopped.countDown()
            DocumentResult(ScanReport.incomplete(Reason.CANCELLED, 0, null))
        }
        val run = harness(runs = 1, scanTimeoutMillis = 100).series(Source.LOCAL, MIB, Phase.WARM).runs.single()
        assertTrue("the scan was not stopped", stopped.await(10, SECONDS))
        assertEquals("local 1 MiB warm run 1: not done within the scan timeout of 100 ms", run.problem)
    }

    @Test
    fun aStopIsTimedFromTheCancelToTheEndOfTheScan() {
        target.behaviour = stoppable { index -> (index + 1) * 250_000_000L + 1 }
        val stops = harness(runs = 3).stops(Source.PIPE, 4 * MIB)
        assertEquals(listOf(251L, 501L, 751L), stops.millis)
        assertEquals(emptyList<String>(), stops.problems)
        assertEquals(0, target.cancelledBeforeOpen.get())
        assertEquals(
            mapOf(
                "harness" to "stops", "source" to "pipe", "bytes" to "4194304", "stops" to "3", "ms" to "251,501,751",
                "max" to "751",
            ),
            stops.status(),
        )
    }

    @Test
    fun theStopWaitsForTheScanToOpenItsDataAndThenForTheDelay() {
        val gaps = CopyOnWriteArrayList<Long>()
        val scan = stoppable()
        target.behaviour = { index, size, job ->
            val opened = System.nanoTime()
            scan(index, size, job).also { gaps += (System.nanoTime() - opened) / 1_000_000 }
        }
        target.openDelayMillis = 50
        val stops = harness(stopAfterMillis = 100).stops(Source.LOCAL, MIB)
        assertEquals(emptyList<String>(), stops.problems)
        assertEquals(0, target.cancelledBeforeOpen.get())
        assertTrue(gaps.toString(), gaps.size == 2 && gaps.all { it >= 90 })
    }

    @Test
    fun aScanThatEndsBeforeItsStopIsAProblemAndNotATime() {
        val stops = harness().stops(Source.LOCAL, 4 * MIB)
        assertEquals(emptyList<Long>(), stops.millis)
        assertEquals(listOf("local 4 MiB stop 1: not stopped (COMPLETE)", "local 4 MiB stop 2: not stopped (COMPLETE)"), stops.problems)
        assertEquals(
            mapOf(
                "harness" to "stops", "source" to "local", "bytes" to "4194304", "stops" to "2",
                "problems" to stops.problems.joinToString("; "),
            ),
            stops.status(),
        )
    }

    @Test
    fun aStopThatDoesNotEndTheScanIsAProblem() {
        target.behaviour = { _, size, _ ->
            released.await()
            complete(size)
        }
        val stops = harness(runs = 1, stopTimeoutMillis = 100).stops(Source.LOCAL, MIB)
        assertEquals(emptyList<Long>(), stops.millis)
        assertEquals(listOf("local 1 MiB stop 1: did not end within 100 ms of the stop"), stops.problems)
    }

    @Test
    fun aStopOfAScanThatFailsIsAProblem() {
        target.behaviour = { _, _, _ -> throw IllegalStateException("the reader broke") }
        val stops = harness(runs = 1).stops(Source.PIPE, MIB)
        assertEquals(emptyList<Long>(), stops.millis)
        assertEquals(listOf("pipe 1 MiB stop 1: failed with IllegalStateException"), stops.problems)
    }

    @Test
    fun aScanThatNeverOpensItsDataIsStoppedAndAProblem() {
        target.behaviour = stoppable()
        target.openDelayMillis = 60_000
        val stops = harness(runs = 1, stopTimeoutMillis = 100).stops(Source.PIPE, MIB)
        assertEquals(emptyList<Long>(), stops.millis)
        assertEquals(listOf("pipe 1 MiB stop 1: had not opened its data within 100 ms"), stops.problems)
    }

    @Test
    fun aScanStoppedBeforeItOpensItsDataIsAProblemAndNotATime() {
        target.behaviour = stoppable()
        target.openDelayMillis = 300
        val stops = harness(runs = 1, stopTimeoutMillis = 200).stops(Source.LOCAL, MIB)
        assertEquals(1, target.cancelledBeforeOpen.get())
        assertEquals(emptyList<Long>(), stops.millis)
        assertEquals(listOf("local 1 MiB stop 1: had not opened its data within 200 ms"), stops.problems)
    }

    @Test
    fun aRunListsEveryProblemWhateverTheBudgets() {
        val measured = 1 + 2 * 2 * 2
        val stop = stoppable()
        target.behaviour = { index, size, job ->
            when {
                index == 0 || index == 3 -> DocumentResult(ScanReport.incomplete(Reason.READ_ERROR, 0, null))
                index < measured -> done(size)
                // The first stop's scan ends before its stop.
                index == measured -> done(size)
                else -> stop(index, size, job)
            }
        }
        val results = harness().run()
        assertEquals(
            listOf(
                "local 1 MiB first: incomplete (READ_ERROR)",
                "local 4 MiB warm run 1: incomplete (READ_ERROR)",
                "local 4 MiB stop 1: not stopped (COMPLETE)",
            ),
            results.problems,
        )
        assertEquals(3, results.stops.sumOf { it.millis.size })
    }

    @Test
    fun theBudgetsTakeTheLargestLocalSizeAndEveryRunAndStop() {
        fun run(seconds: Double, size: Long = 4 * MIB, pss: Long = 0) =
            Measurement(nanos = (seconds * 1e9).toLong(), bytes = size, peakExtraPssKib = pss)
        val results = Results(
            series = listOf(
                Series(Source.LOCAL, 4 * MIB, Phase.FIRST, listOf(run(10.0, pss = 70_000))),
                Series(Source.LOCAL, MIB, Phase.WARM, listOf(run(10.0, size = MIB))),
                Series(Source.LOCAL, 4 * MIB, Phase.WARM, listOf(run(0.2), run(0.4))),
                Series(Source.PIPE, 4 * MIB, Phase.WARM, listOf(run(10.0, pss = 2_000))),
            ),
            stops = listOf(Stops(Source.LOCAL, 4 * MIB, listOf(10, 1000), emptyList()), Stops(Source.PIPE, 4 * MIB, listOf(1001), emptyList())),
        )
        assertEquals(
            listOf(
                "local 4 MiB warm P50 throughput 10.0 MiB/s is below 20.0 MiB/s",
                "peak extra PSS 70000 KiB is not under 65536 KiB",
                "a stop took 1000 ms, not under 1000 ms",
                "a stop took 1001 ms, not under 1000 ms",
            ),
            results.missed(Budgets.S26),
        )
        assertEquals(emptyList<String>(), results.missed(Budgets(minP50MibPerSecond = 10.0, maxExtraPssKib = 70_001, maxStopMillis = 1002)))
    }

    @Test
    fun aHarnessNeedsRunsSizesAndSourcesWithinTheReadersLimit() {
        assertThrows(IllegalArgumentException::class.java) { harness(runs = 0) }
        assertThrows(IllegalArgumentException::class.java) { harness(sizes = emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { harness(sizes = listOf(0L)) }
        assertThrows(IllegalArgumentException::class.java) { harness(sizes = listOf(DigestScanner.MAX_BYTES + 1)) }
        assertThrows(IllegalArgumentException::class.java) { harness(sources = emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { harness(sampleMillis = 0) }
        assertThrows(IllegalArgumentException::class.java) { harness(stopAfterMillis = -1) }
        assertThrows(IllegalArgumentException::class.java) { harness(scanTimeoutMillis = 0) }
        assertThrows(IllegalArgumentException::class.java) { harness(stopTimeoutMillis = 0) }
    }

    /** A complete scan of the data that took a millisecond by the fake clock. */
    private fun done(size: Long): DocumentResult {
        clock.addAndGet(1_000_000)
        return complete(size)
    }

    /** Scans that count their opens, a page cache that says what it holds, and memory that the scans can change. */
    private inner class FakeTarget : ScanHarness.Target {
        val events = CopyOnWriteArrayList<String>()
        val cancelledBeforeOpen = AtomicInteger()
        val sampledHigh = CountDownLatch(1)
        @Volatile var memory = 40_000L
        /** A sample at or above this counts down [sampledHigh]. */
        @Volatile var high = Long.MAX_VALUE
        @Volatile var openDelayMillis = 0L
        /** The memory after the target settles, as after a garbage collection; null leaves it as it was. */
        @Volatile var settled: Long? = null
        var cached: (Long) -> Long? = { it }
        var behaviour: (Int, Long, ScanJob) -> DocumentResult = { _, size, _ -> done(size) }
        private val opened = ConcurrentHashMap<String, AtomicInteger>()
        private val scans = AtomicInteger()

        override fun scan(source: Source, size: Long, job: ScanJob): DocumentResult {
            events += "scan ${source.wire} $size"
            if (openDelayMillis > 0) Thread.sleep(openDelayMillis)
            // Checked before the open is counted, so a stop that follows the open is never taken for one before it.
            if (job.isCancelled) cancelledBeforeOpen.incrementAndGet()
            opened.computeIfAbsent("${source.wire} $size") { AtomicInteger() }.incrementAndGet()
            return behaviour(scans.getAndIncrement(), size, job)
        }

        override fun opens(source: Source, size: Long): Int = opened["${source.wire} $size"]?.get() ?: 0

        override fun cached(size: Long): Long? {
            events += "cached $size"
            return cached.invoke(size)
        }

        override fun pss(): Long = memory.also { if (it >= high) sampledHigh.countDown() }

        override fun settle() {
            events += "settle"
            settled?.let { memory = it }
        }
    }

    private companion object {
        const val MIB = 1L shl 20
        val DATABASE = DatabaseIdentity("test", "r1", "2026-12-01", 3, 9)

        /** A synthetic digest for each size, standing in for the data's. */
        fun digest(size: Long): String = String.format(Locale.ROOT, "%064x", size)

        fun complete(size: Long) =
            DocumentResult(ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest(size), size, DATABASE, emptyList(), emptySet(), 7L))
    }
}
