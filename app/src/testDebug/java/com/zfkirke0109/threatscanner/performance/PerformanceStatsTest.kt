package com.zfkirke0109.threatscanner.performance

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Issue 13.3: the statistics the performance harness reports, and the S26 budgets it checks when a run asks for them.
 * Percentiles are nearest-rank, so each is a value that was measured. A budget without its measurements is not met.
 */
class PerformanceStatsTest {
    private val oneToTen = (1..10).map { it.toDouble() }

    @Test
    fun percentilesAreNearestRank() {
        assertEquals(5.0, PerformanceStats.percentile(oneToTen, 50), 0.0)
        assertEquals(10.0, PerformanceStats.percentile(oneToTen, 95), 0.0)
        assertEquals(1.0, PerformanceStats.percentile(oneToTen, 1), 0.0)
        assertEquals(10.0, PerformanceStats.percentile(oneToTen, 100), 0.0)
        val five = listOf(10.0, 20.0, 30.0, 40.0, 50.0)
        assertEquals(30.0, PerformanceStats.percentile(five, 50), 0.0)
        assertEquals(50.0, PerformanceStats.percentile(five, 95), 0.0)
        assertEquals(40.0, PerformanceStats.percentile(five, 80), 0.0)
        assertEquals(7.0, PerformanceStats.percentile(listOf(7.0), 50), 0.0)
        assertEquals(7.0, PerformanceStats.percentile(listOf(7.0), 95), 0.0)
    }

    @Test
    fun theOrderOfTheValuesDoesNotMatter() {
        val shuffled = listOf(7.0, 3.0, 10.0, 1.0, 9.0, 2.0, 8.0, 5.0, 4.0, 6.0)
        assertEquals(5.0, PerformanceStats.percentile(shuffled, 50), 0.0)
        assertEquals(10.0, PerformanceStats.percentile(shuffled, 95), 0.0)
    }

    @Test
    fun eachPercentileIsAValueMeasured() {
        val random = java.util.Random(13)
        repeat(200) {
            val values = List(1 + random.nextInt(40)) { random.nextDouble() * 100 }
            for (p in listOf(1, 50, 95, 100)) assertTrue(PerformanceStats.percentile(values, p) in values)
        }
    }

    @Test
    fun noValuesAPercentOutOfRangeOrAValueThatIsNotANumberIsRefused() {
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.percentile(emptyList(), 50) }
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.percentile(oneToTen, 0) }
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.percentile(oneToTen, 101) }
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.percentile(listOf(1.0, Double.NaN), 50) }
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.percentile(listOf(Double.POSITIVE_INFINITY), 50) }
    }

    @Test
    fun throughputIsMibPerSecond() {
        assertEquals(1.0, PerformanceStats.mibPerSecond(1L shl 20, 1_000_000_000), 1e-12)
        assertEquals(25.6, PerformanceStats.mibPerSecond(256L shl 20, 10_000_000_000), 1e-9)
        assertEquals(0.0, PerformanceStats.mibPerSecond(0, 5), 0.0)
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.mibPerSecond(1, 0) }
        assertThrows(IllegalArgumentException::class.java) { PerformanceStats.mibPerSecond(-1, 1) }
    }

    @Test
    fun aSummaryHoldsTheCountP50P95MinimumAndMaximum() {
        assertEquals(PerformanceStats.Summary(10, 5.0, 10.0, 1.0, 10.0), PerformanceStats.summarize(oneToTen.reversed()))
        assertEquals(PerformanceStats.Summary(1, 4.5, 4.5, 4.5, 4.5), PerformanceStats.summarize(listOf(4.5)))
    }

    @Test
    fun theS26BudgetsAreThoseOfTheReleaseDocument() {
        assertEquals(Budgets(minP50MibPerSecond = 20.0, maxExtraPssKib = 64L * 1024, maxStopMillis = 1000), Budgets.S26)
    }

    @Test
    fun eachBudgetHoldsAtItsEdgeAndFailsJustPastIt() {
        val s26 = Budgets.S26
        assertEquals(emptyList<String>(), s26.problems(mapOf("local" to 20.0, "pipe" to 31.5), 64L * 1024 - 1, listOf(0L, 999L)))
        assertEquals(listOf("local P50 throughput 19.9 MiB/s is below 20.0 MiB/s"),
            s26.problems(mapOf("local" to 19.9, "pipe" to 31.5), 0, listOf(10L)))
        assertEquals(listOf("peak extra PSS 65536 KiB is not under 65536 KiB"),
            s26.problems(mapOf("pipe" to 25.0), 64L * 1024, listOf(10L)))
        assertEquals(listOf("a stop took 1000 ms, not under 1000 ms", "a stop took 1200 ms, not under 1000 ms"),
            s26.problems(mapOf("pipe" to 25.0), 0, listOf(1000L, 5L, 1200L)))
    }

    @Test
    fun everyBudgetMissedIsListedInOrder() {
        assertEquals(
            listOf(
                "local P50 throughput 1.0 MiB/s is below 20.0 MiB/s",
                "pipe P50 throughput NaN MiB/s is below 20.0 MiB/s",
                "peak extra PSS 1048576 KiB is not under 65536 KiB",
                "a stop took 5000 ms, not under 1000 ms",
            ),
            Budgets.S26.problems(mapOf("local" to 1.0, "pipe" to Double.NaN), 1L shl 20, listOf(5000L)),
        )
    }

    @Test
    fun aBudgetWithoutItsMeasurementsIsNotMet() {
        assertEquals(listOf("no throughput was measured", "no stop was measured"), Budgets.S26.problems(emptyMap(), 0, emptyList()))
    }

    @Test
    fun budgetsAreAskedForByName() {
        assertNull(Budgets.named(null))
        assertNull(Budgets.named(""))
        assertSame(Budgets.S26, Budgets.named("s26"))
        assertThrows(IllegalArgumentException::class.java) { Budgets.named("S26 ") }
        assertThrows(IllegalArgumentException::class.java) { Budgets.named("fast") }
    }
}
