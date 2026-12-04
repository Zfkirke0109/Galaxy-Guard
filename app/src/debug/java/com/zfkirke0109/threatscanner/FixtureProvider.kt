package com.zfkirke0109.threatscanner

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread

/**
 * Debug-only, unexported document source for instrumented scan tests. Each document is a script: the bytes to
 * send, where to hold until the test releases the writer, and how the provider fails. Documents stream through a
 * reliable pipe, so the reader sees the same partial reads, blocking and remote errors as from a real provider.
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
        val chunk: Int = 4096,
    ) {
        val reachedHold = CountDownLatch(1)
        val release = CountDownLatch(1)
        /** Counts down when a write fails because the reader closed its end. */
        val readerClosed = CountDownLatch(1)
    }

    override fun onCreate() = true

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor = openFile(uri, mode, null)

    override fun openFile(uri: Uri, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException("Fixtures are read-only")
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

    override fun getType(uri: Uri) = "application/octet-stream"

    override fun query(uri: Uri, projection: Array<String>?, selection: String?, args: Array<String>?, order: String?):
        Cursor? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException()

    override fun delete(uri: Uri, selection: String?, args: Array<String>?): Int = throw UnsupportedOperationException()

    override fun update(uri: Uri, values: ContentValues?, selection: String?, args: Array<String>?): Int =
        throw UnsupportedOperationException()

    companion object {
        private val scripts = ConcurrentHashMap<String, Script>()

        fun serve(name: String, script: Script): Script = script.also { scripts[name] = it }

        fun reset() {
            for (script in scripts.values) script.release.countDown()
            scripts.clear()
        }

        fun uri(context: Context, name: String): Uri =
            Uri.Builder().scheme("content").authority(context.packageName + ".fixtures").appendPath(name).build()
    }
}
