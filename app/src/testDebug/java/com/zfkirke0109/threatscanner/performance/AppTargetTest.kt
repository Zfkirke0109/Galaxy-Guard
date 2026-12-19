package com.zfkirke0109.threatscanner.performance

import android.content.pm.ProviderInfo
import com.zfkirke0109.threatscanner.FixtureProvider
import com.zfkirke0109.threatscanner.ThreatScannerApp
import java.io.File
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 13.3: the harness through the app's own reader, lookup, rules and staging, as the screen's scan runs them, over
 * data that the debug fixture provider serves. Under Robolectric only the local source runs: Robolectric stands a
 * temporary file in for a pipe. A device runs both, at the real sizes.
 */
@RunWith(RobolectricTestRunner::class)
class AppTargetTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp

    @After
    fun reset() = FixtureProvider.reset()

    @Test
    fun theHarnessMeasuresTheAppsOwnReaderOverServedData() {
        Robolectric.buildContentProvider(FixtureProvider::class.java)
            .create(ProviderInfo().apply { authority = app.packageName + ".fixtures" })
        val sizes = listOf(64 * KIB, 8 * MIB)
        val dir = File(app.cacheDir, "perf-harness")
        val asked = CopyOnWriteArrayList<Long>()
        val results = AppTarget(app, dir, sizes, cachedBytes = { file -> asked += file.length(); null }, processPss = { 1_000 }).use {
            ScanHarness(it, sizes, ::sha256, runs = 2, sources = listOf(Source.LOCAL), stopAfterMillis = 0).run()
        }
        assertEquals(emptyList<String>(), results.problems)
        assertEquals(
            listOf("local 64 KiB first", "local 64 KiB warm", "local 8 MiB warm"),
            results.series.map { it.label },
        )
        assertEquals(listOf(64 * KIB, 64 * KIB, 64 * KIB, 8 * MIB, 8 * MIB), asked)
        assertEquals(2, results.stops.single().millis.size)
        val first = results.series.first().status()
        assertEquals("echap", first["databaseSource"])
        assertEquals(app.rules.revision.toString(), first["rules"])
        assertFalse("the data outlived the run", dir.exists())
    }

    private companion object {
        const val KIB = 1L shl 10
        const val MIB = 1L shl 20

        fun sha256(size: Long): String {
            val digest = MessageDigest.getInstance("SHA-256")
            BenignData.stream(size).use { input ->
                val buffer = ByteArray(1 shl 16)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            return digest.digest().joinToString("") { String.format(Locale.ROOT, "%02x", it) }
        }
    }
}
