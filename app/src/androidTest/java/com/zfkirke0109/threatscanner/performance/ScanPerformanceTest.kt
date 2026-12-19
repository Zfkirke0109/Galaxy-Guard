package com.zfkirke0109.threatscanner.performance

import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.os.Debug
import android.os.PowerManager
import android.system.Os
import android.system.OsConstants
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.ThreatScannerApp
import java.io.File
import java.io.RandomAccessFile
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 13.3: the performance harness on a device or emulator. It writes harmless data of 1, 32 and 256 MiB into the
 * app's cache, scans it with the app's own reader from both sources, and sends what it measured as instrumentation
 * statuses, which `tools/device_check.py --suite harness` records. Budgets are asserted only when the run names them
 * (`-e budgets s26`); otherwise the run records numbers and claims nothing. Every run must still be a complete scan of
 * the data with no known match: one that is not measured nothing, and fails the test. An app cannot drop the page cache
 * on a stock device, so every run reads cached data, and each records how much of it was cached.
 */
@RunWith(AndroidJUnit4::class)
class ScanPerformanceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext as ThreatScannerApp

    @Test
    fun measure() {
        val name = InstrumentationRegistry.getArguments().getString("budgets")
        val budgets = Budgets.named(name)
        val needed = BenignData.SIZES.sum() + FREE_MARGIN
        val free = app.cacheDir.usableSpace
        if (free < needed) {
            val message = "The app's storage has ${free shr 20} MiB free; the harness needs ${needed shr 20} MiB"
            // A run asked for budgets cannot meet them without measuring.
            if (budgets != null) fail(message)
            assumeTrue(message, false)
        }
        send(environment(name))
        val dir = File(app.cacheDir, "performance-harness")
        val results = try {
            AppTarget(app, dir, BenignData.SIZES, ::cachedBytes, Debug::getPss).use { target ->
                checkSources(target)
                ScanHarness(target).run()
            }
        } finally {
            dir.listFiles()?.forEach { it.delete() }
            dir.delete()
        }
        results.statuses().forEach(::send)
        val missed = budgets?.let { results.missed(it) }
        send(
            linkedMapOf(
                "harness" to "end", "thermal" to thermal(), "battery" to battery(), "charging" to charging(),
                "problems" to results.problems.size.toString(),
                "budgets" to when {
                    missed == null -> "not asked"
                    missed.isEmpty() -> "met"
                    else -> "missed: " + missed.joinToString("; ")
                },
            ),
        )
        assertEquals("runs that measured nothing", emptyList<String>(), results.problems)
        if (missed != null) assertEquals("budgets missed", emptyList<String>(), missed)
    }

    private fun environment(budgets: String?): Map<String, String> {
        val info = app.packageManager.getPackageInfo(app.packageName, 0)
        return linkedMapOf(
            "harness" to "environment",
            "model" to Build.MODEL,
            "sdk" to Build.VERSION.SDK_INT.toString(),
            "pageSize" to Os.sysconf(OsConstants._SC_PAGESIZE).toString(),
            "thermal" to thermal(),
            "battery" to battery(),
            "charging" to charging(),
            "app" to "${info.versionName} (${info.longVersionCode})",
            "generation" to BenignData.GENERATION,
            "sizes" to BenignData.SIZES.joinToString(","),
            "budgets" to (budgets ?: "none"),
            "local" to "the file's own descriptor, from the debug fixture provider, as a provider of local files hands over",
            "pipe" to "the same file streamed through a reliable pipe, as from a provider that fetches or converts it",
            "first" to "the harness's first scan, which also opens the evidence database and reads the rules; it is the " +
                "first scan in its process when the harness runs alone, as tools/device_check.py runs it",
            "warm" to "a scan of the file written or read just before",
            "cached" to "cachedPercent is the share of the file in the page cache as each run starts, by mincore. An app " +
                "cannot drop the page cache on a stock device: Android's API has no posix_fadvise or O_DIRECT, and " +
                "drop_caches needs root. So no run is cold",
            "pss" to "Debug.getPss every 50 ms and at the end; the extra is the peak less the PSS just before the run, " +
                "after a garbage collection",
            "stop" to "the scan's job is cancelled, as the screen's stop does, 20 ms after the scan opens its data; " +
                "ms is the time until the reader returns, rounded up",
        )
    }

    /**
     * Each source is what the record calls it: the local one is the file itself, with the file's size, and the other is
     * a pipe, which has none. Robolectric has no real pipe, so only a device can check this.
     */
    private fun checkSources(target: AppTarget) {
        for (size in BenignData.SIZES) {
            for (source in Source.entries) {
                app.contentResolver.openFileDescriptor(target.uri(source, size), "r")!!.use { descriptor ->
                    assertEquals("the ${source.wire} source of $size bytes", if (source == Source.LOCAL) size else -1L, descriptor.statSize)
                }
            }
        }
    }

    private fun send(status: Map<String, String>) {
        val bundle = Bundle()
        for ((key, value) in status) bundle.putString(key, value)
        instrumentation.sendStatus(STATUS, bundle)
    }

    private fun thermal(): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "unavailable before Android 10"
        val status = app.getSystemService(PowerManager::class.java).currentThermalStatus
        return THERMAL.getOrElse(status) { "status $status" }
    }

    private fun battery(): String {
        val percent = app.getSystemService(BatteryManager::class.java).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        return if (percent in 0..100) "$percent%" else "unknown"
    }

    private fun charging(): String = app.getSystemService(BatteryManager::class.java).isCharging.toString()

    /**
     * How many bytes of [file] are in the page cache, by mincore over a mapping of it that is never read, so it brings
     * nothing in. Null when that cannot be told.
     */
    private fun cachedBytes(file: File): Long? = runCatching {
        val size = file.length()
        val page = Os.sysconf(OsConstants._SC_PAGESIZE)
        if (size == 0L) return@runCatching 0L
        RandomAccessFile(file, "r").use { access ->
            val address = Os.mmap(0, size, OsConstants.PROT_READ, OsConstants.MAP_SHARED, access.fd, 0)
            try {
                val pages = ((size + page - 1) / page).toInt()
                val vector = ByteArray(pages)
                Os.mincore(address, size, vector)
                (0 until pages).sumOf { i -> if (vector[i].toInt() and 1 != 0) minOf(page, size - i * page) else 0L }
            } finally {
                Os.munmap(address, size)
            }
        }
    }.getOrNull()

    private companion object {
        /** Not one of the runner's own codes, so `tools/device_check.py` files each status with the test that sent it. */
        const val STATUS = 2
        /**
         * Free space kept beyond the data, as `ApkStaging` keeps it: Android starts clearing apps' cached files within
         * 150% of its low-storage threshold, at most 500 MiB by default.
         */
        const val FREE_MARGIN = 768L shl 20
        val THERMAL = listOf("none", "light", "moderate", "severe", "critical", "emergency", "shutdown")
    }
}
