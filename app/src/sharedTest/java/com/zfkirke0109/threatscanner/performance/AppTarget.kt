package com.zfkirke0109.threatscanner.performance

import android.net.Uri
import com.zfkirke0109.threatscanner.DocumentReader
import com.zfkirke0109.threatscanner.FixtureProvider
import com.zfkirke0109.threatscanner.ScanJob
import com.zfkirke0109.threatscanner.ScanViewModel
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.data.PinnedLookup
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.io.Closeable
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Issue 13.3: the app's own reader, lookup, rules and staging, as the screen's scan runs them, over files of harmless
 * data that the debug fixture provider serves: [Source.LOCAL] as each file's own descriptor, [Source.PIPE] streamed
 * through a pipe. It writes one file of each size into [dir], and deletes them when closed. [cachedBytes] says how much
 * of a file is in the page cache, if it can tell; [processPss] gives the process's PSS in KiB.
 */
class AppTarget(
    private val app: ThreatScannerApp,
    private val dir: File,
    sizes: List<Long>,
    private val cachedBytes: (File) -> Long?,
    private val processPss: () -> Long,
) : ScanHarness.Target, Closeable {
    private val files = sizes.associateWith { File(dir, "${BenignData.GENERATION}-$it.bin") }
    private val closer = Executors.newSingleThreadExecutor()
    private val served: Map<Pair<Source, Long>, FixtureProvider.Served>

    init {
        check(dir.isDirectory || dir.mkdirs()) { "Could not make $dir" }
        for ((size, file) in files) BenignData.write(file, size)
        served = files.flatMap { (size, file) ->
            Source.entries.map { source -> (source to size) to FixtureProvider.serveFile(name(source, size), file, source == Source.LOCAL) }
        }.toMap()
    }

    override fun scan(source: Source, size: Long, job: ScanJob): DocumentResult {
        // As ScanViewModel.scan reads a picked document: one generation pinned for the scan, and the same deadline.
        val lookup = PinnedLookup { app.evidence.store() }
        val documents = DocumentReader(app.documents, app.providerWork, closer, lookup, { app.rules }) { app.staging }
        val deadline = System.nanoTime() +
            TimeUnit.MILLISECONDS.toNanos(ScanViewModel.TIMEOUT_MS - ScanViewModel.SIGNATURE_MARGIN_MS)
        return lookup.use { documents.read(uri(source, size), job, DigestScanner.MAX_BYTES, deadline) }
    }

    /** The document that serves the data of [size] bytes from [source]. */
    fun uri(source: Source, size: Long): Uri = FixtureProvider.uri(app, name(source, size))

    override fun opens(source: Source, size: Long): Int = served.getValue(source to size).opens.get()

    override fun cached(size: Long): Long? = cachedBytes(files.getValue(size))

    override fun pss(): Long = processPss()

    override fun settle() {
        Runtime.getRuntime().gc()
    }

    override fun close() {
        closer.shutdown()
        FixtureProvider.reset()
        for (file in files.values) file.delete()
        dir.delete()
    }

    private fun name(source: Source, size: Long) = "performance-${source.wire}-$size"
}
