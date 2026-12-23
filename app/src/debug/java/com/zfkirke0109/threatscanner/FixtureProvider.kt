package com.zfkirke0109.threatscanner

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Debug-only, unexported document source for instrumented scan tests. Each document is a script: the bytes to
 * send, where to hold until the test releases the writer, and how the provider fails. Documents stream through a
 * reliable pipe, so the reader sees the same partial reads, blocking and remote errors as from a real provider.
 * Issue 13.3: the performance harness also serves files of harmless data, each either as the file's own descriptor or
 * streamed through a reliable pipe, and counts each file's opens.
 */
class FixtureProvider : ContentProvider() {
    class Script(
        val bytes: ByteArray,
        /** Stop after this many bytes until [release] opens. */
        val holdAt: Int? = null,
        /** Close the pipe with an error after this many bytes. */
        val failAt: Int? = null,
        /** Refuse the open, as a provider does once a grant is gone. */
        val denyOpen: Boolean = false,
        /** The size to give for the document when asked, whatever is sent. */
        val size: Long? = null,
        val chunk: Int = 4096,
    ) {
        val reachedHold = CountDownLatch(1)
        val release = CountDownLatch(1)
        /** Counts down when a write fails because the reader closed its end. */
        val readerClosed = CountDownLatch(1)
    }

    /**
     * A file served whole: [direct], its own read-only descriptor, as a provider of local files hands over; otherwise
     * streamed through a reliable pipe, as from a provider that fetches or converts its documents.
     */
    class Served(val file: File, val direct: Boolean) {
        /** How many times the file has been opened. */
        val opens = AtomicInteger()
    }

    override fun onCreate() = true

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor = openFile(uri, mode, null)

    override fun openFile(uri: Uri, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException("Fixtures are read-only")
        files[uri.lastPathSegment]?.let { served ->
            served.opens.incrementAndGet()
            signal?.throwIfCanceled()
            if (served.direct) return ParcelFileDescriptor.open(served.file, ParcelFileDescriptor.MODE_READ_ONLY)
            val (read, write) = ParcelFileDescriptor.createReliablePipe()
            thread(name = "fixture-file-writer") { send(served.file, write) }
            return read
        }
        val script = scripts[uri.lastPathSegment] ?: throw FileNotFoundException("No fixture for $uri")
        if (script.denyOpen) throw SecurityException("Fixture access revoked")
        signal?.throwIfCanceled()
        val (read, write) = ParcelFileDescriptor.createReliablePipe()
        thread(name = "fixture-writer") { pump(script, write) }
        return read
    }

    private fun pump(script: Script, out: ParcelFileDescriptor) {
        val stream = FileOutputStream(out.fileDescriptor)
        var sent = 0
        try {
            while (true) {
                if (sent == script.holdAt) {
                    script.reachedHold.countDown()
                    script.release.await()
                }
                val failAt = script.failAt
                if (failAt != null && sent >= failAt) {
                    out.closeWithError("Fixture provider failed")
                    return
                }
                if (sent == script.bytes.size) break
                val stop = listOfNotNull(script.bytes.size, script.holdAt?.takeIf { it > sent }, failAt).min()
                val n = minOf(script.chunk, stop - sent)
                stream.write(script.bytes, sent, n)
                sent += n
            }
            out.close()
        } catch (_: IOException) {
            script.readerClosed.countDown()
            runCatching { out.close() }
        } catch (_: InterruptedException) {
            runCatching { out.closeWithError("Fixture writer interrupted") }
        }
    }

    /** Streams [file] into the pipe. A file that cannot be read, or a reader that closed its end, ends it with an error. */
    private fun send(file: File, out: ParcelFileDescriptor) {
        try {
            FileInputStream(file).use { input ->
                // Closing the pipe's descriptor itself, not this stream, tells the reader that the file ended whole.
                val stream = FileOutputStream(out.fileDescriptor)
                val buffer = ByteArray(FILE_CHUNK)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    stream.write(buffer, 0, n)
                }
            }
            out.close()
        } catch (_: IOException) {
            runCatching { out.closeWithError("Fixture file not sent") }
        }
    }

    override fun getType(uri: Uri) = "application/octet-stream"

    /** The size a script gives for its document. This provider answers nothing else. */
    override fun query(uri: Uri, projection: Array<String>?, selection: String?, args: Array<String>?, order: String?):
        Cursor? = scripts[uri.lastPathSegment]?.size?.let { size ->
            MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply { addRow(arrayOf(size)) }
        }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException()

    override fun delete(uri: Uri, selection: String?, args: Array<String>?): Int = throw UnsupportedOperationException()

    override fun update(uri: Uri, values: ContentValues?, selection: String?, args: Array<String>?): Int =
        throw UnsupportedOperationException()

    companion object {
        private val scripts = ConcurrentHashMap<String, Script>()
        private val files = ConcurrentHashMap<String, Served>()
        private const val FILE_CHUNK = 64 * 1024

        fun serveFile(name: String, file: File, direct: Boolean): Served = Served(file, direct).also { files[name] = it }

        fun serve(name: String, script: Script): Script = script.also { scripts[name] = it }

        fun reset() {
            for (script in scripts.values) script.release.countDown()
            scripts.clear()
            files.clear()
        }

        fun uri(context: Context, name: String): Uri =
            Uri.Builder().scheme("content").authority(context.packageName + ".fixtures").appendPath(name).build()
    }
}
