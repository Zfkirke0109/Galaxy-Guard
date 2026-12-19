package com.zfkirke0109.threatscanner.performance

import java.util.Locale

/**
 * Issue 13.3: the statistics the performance harness reports. Percentiles are nearest-rank: the smallest value with at
 * least that percent of the values at or below it, so each one is a value that was measured.
 */
object PerformanceStats {
    data class Summary(val count: Int, val p50: Double, val p95: Double, val min: Double, val max: Double)

    fun percentile(values: List<Double>, percent: Int): Double {
        require(values.isNotEmpty()) { "No values" }
        require(percent in 1..100) { "Percent $percent is not from 1 to 100" }
        require(values.all { it.isFinite() }) { "A value is not a finite number" }
        val sorted = values.sorted()
        return sorted[(percent * sorted.size + 99) / 100 - 1]
    }

    fun mibPerSecond(bytes: Long, nanos: Long): Double {
        require(bytes >= 0) { "Negative byte count $bytes" }
        require(nanos > 0) { "Elapsed time $nanos ns is not positive" }
        return bytes / MIB / (nanos / 1e9)
    }

    fun summarize(values: List<Double>): Summary =
        Summary(values.size, percentile(values, 50), percentile(values, 95), values.min(), values.max())

    private const val MIB = 1024.0 * 1024.0
}

/**
 * Issue 13.3: budgets that a run of the harness can be asked to meet. Each P50 given must reach the throughput
 * budget; the peak extra PSS and each stop must stay under theirs. A budget with nothing measured is not met.
 */
data class Budgets(val minP50MibPerSecond: Double, val maxExtraPssKib: Long, val maxStopMillis: Long) {
    /** Each budget missed, in words, in the order throughput, memory, stops; empty when every one was met. */
    fun problems(p50MibPerSecond: Map<String, Double>, peakExtraPssKib: Long, stopMillis: List<Long>): List<String> {
        val problems = mutableListOf<String>()
        if (p50MibPerSecond.isEmpty()) problems += "no throughput was measured"
        for ((what, p50) in p50MibPerSecond) {
            // Written so that a value that is not a number misses the budget.
            if (!(p50 >= minP50MibPerSecond)) {
                problems += "$what P50 throughput ${one(p50)} MiB/s is below ${one(minP50MibPerSecond)} MiB/s"
            }
        }
        if (peakExtraPssKib >= maxExtraPssKib) problems += "peak extra PSS $peakExtraPssKib KiB is not under $maxExtraPssKib KiB"
        if (stopMillis.isEmpty()) problems += "no stop was measured"
        for (millis in stopMillis) {
            if (millis >= maxStopMillis) problems += "a stop took $millis ms, not under $maxStopMillis ms"
        }
        return problems
    }

    companion object {
        /**
         * The budgets that `docs/Android_and_Release.md` proposes for the Galaxy S26 Ultra: at least 20 MiB/s P50 for
         * 256 MiB from local storage, under 64 MiB of extra PSS, and under one second from a stop to the scan's end.
         */
        val S26 = Budgets(minP50MibPerSecond = 20.0, maxExtraPssKib = 64L * 1024, maxStopMillis = 1000)

        /** The budgets a run asked for by name, or null when it named none. A name the harness does not know is refused. */
        fun named(name: String?): Budgets? = when (name) {
            null, "" -> null
            "s26" -> S26
            else -> throw IllegalArgumentException("No budgets are named '$name'")
        }

        private fun one(value: Double) = String.format(Locale.ROOT, "%.1f", value)
    }
}
