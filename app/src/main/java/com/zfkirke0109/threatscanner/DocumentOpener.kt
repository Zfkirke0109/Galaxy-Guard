package com.zfkirke0109.threatscanner

import android.content.ContentProviderClient
import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import java.io.Closeable
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Issue 13.1: opens a picked or listed document for reading through its provider's own client.
 *
 * Android's resolver serves a read as a typed open of any type, which `ContentProvider` and `DocumentsProvider` answer
 * by opening the file without the caller's signal, so a stop could not end an open in progress.
 * [ContentProviderClient.openFile] passes the signal on, and the provider still checks the caller's grant. The client is
 * kept until the document is closed, so the provider stays bound while it serves the bytes.
 *
 * The open runs on [opens], so a provider that ignores the signal holds that thread only. The reader waits for the
 * open, and once the signal is cancelled at most [graceMs] more. Then it gives the open up as stopped, and a descriptor
 * that arrives later is closed at once.
 */
class DocumentOpener(
    private val resolver: ContentResolver,
    private val opens: Executor,
    private val graceMs: Long = GRACE_MS,
) {
    /** An open document: its descriptor, and whatever keeps its provider until [close]. */
    class Opened internal constructor(val descriptor: ParcelFileDescriptor, private val release: AutoCloseable?) : Closeable {
        override fun close() {
            try {
                descriptor.close()
            } finally {
                release?.close()
            }
        }
    }

    /**
     * The document [uri], open for reading, or null if its provider gives nothing. Throws what the provider throws when
     * it refuses, [FileNotFoundException] when no provider serves [uri], [InterruptedIOException] when [signal] was
     * cancelled and the open did not end within the grace period, and [IOException] when the provider died or no
     * thread is free for the open.
     */
    fun open(uri: Uri, signal: CancellationSignal): Opened? {
        signal.throwIfCanceled()
        val client = resolver.acquireUnstableContentProviderClient(uri)
            ?: throw FileNotFoundException("No provider serves this document")
        val pending = PendingOpen(client)
        try {
            opens.execute { pending.run { client.openFile(uri, "r", signal) } }
        } catch (e: RejectedExecutionException) {
            client.close()
            throw IOException("No thread is free to open the document", e)
        }
        return pending.await(signal, graceMs)
    }

    /** One open in progress: its outcome once the provider answers, unless the reader gave it up first. */
    private class PendingOpen(private val client: ContentProviderClient) {
        private val lock = ReentrantLock()
        private val changed = lock.newCondition()
        private var answered = false
        private var abandoned = false
        private var descriptor: ParcelFileDescriptor? = null
        private var failure: Throwable? = null

        /** On the open's thread: runs [open] and hands its outcome to the reader, or closes it if the reader is gone. */
        fun run(open: () -> ParcelFileDescriptor?) {
            val outcome = try {
                Result.success(open())
            } catch (e: Throwable) {
                Result.failure(e)
            }
            val late = lock.withLock {
                if (!abandoned) {
                    answered = true
                    descriptor = outcome.getOrNull()
                    failure = outcome.exceptionOrNull()
                    changed.signalAll()
                }
                abandoned
            }
            if (late) {
                outcome.getOrNull()?.let { runCatching { it.close() } }
                client.close()
            }
        }

        /** On the reader's thread: the open's outcome, or a stop once [graceMs] have passed since [signal] was cancelled. */
        fun await(signal: CancellationSignal, graceMs: Long): Opened? {
            lock.withLock {
                var giveUpAt = 0L
                var stopped = false
                while (!answered) {
                    val now = System.nanoTime()
                    if (!stopped && signal.isCanceled) {
                        stopped = true
                        giveUpAt = now + TimeUnit.MILLISECONDS.toNanos(graceMs)
                    }
                    if (stopped && now - giveUpAt >= 0) {
                        abandoned = true
                        throw InterruptedIOException("The provider did not answer after the read was stopped")
                    }
                    val left = if (stopped) TimeUnit.NANOSECONDS.toMillis(giveUpAt - now) + 1 else POLL_MS
                    changed.await(minOf(POLL_MS, left), TimeUnit.MILLISECONDS)
                }
            }
            failure?.let { error ->
                client.close()
                throw if (error is RemoteException) IOException("The document's provider failed", error) else error
            }
            val opened = descriptor
            if (opened == null) {
                client.close()
                return null
            }
            return Opened(opened, client)
        }
    }

    companion object {
        /** How long a read waits for an open after a stop. */
        const val GRACE_MS = 2_000L

        /** The opens that can wait for their providers at one time, across the app. */
        const val MAX_OPENS = 4

        /** How often a waiting reader looks at its signal. */
        private const val POLL_MS = 50L

        /**
         * The app's opens: at most [MAX_OPENS] at a time, each on a daemon thread, and none queued, so an open that a
         * provider never answers holds one thread and no reader. Idle threads end after 30 seconds.
         */
        fun pool(): ExecutorService =
            ThreadPoolExecutor(0, MAX_OPENS, 30, TimeUnit.SECONDS, SynchronousQueue()) { task ->
                Thread(task, "document-open").apply { isDaemon = true }
            }
    }
}
