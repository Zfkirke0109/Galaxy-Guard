package com.zfkirke0109.threatscanner

import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Issue 13.1: runs work that waits for other apps' providers, such as reading a document or listing a folder, on threads
 * of its own, so that a stop never waits for a provider.
 *
 * A stop cannot end every such wait. `DocumentsProvider` gets the caller's signal for an open, but not for a listing or a
 * lookup, and may ignore it. On Android 9, closing a pipe does not wake a thread that is reading it. So the work gets
 * [graceMs] after a stop to end by itself. After that the caller goes on without it, and whatever it still returns or
 * throws is dropped. Work therefore closes what it opens itself, and looks for the stop whenever its provider answers.
 *
 * At most [limit] pieces of work run at a time, counting those a caller left behind. None waits for its turn, so when that
 * many providers do not answer, more work fails at once.
 */
class ProviderWork(private val graceMs: Long = GRACE_MS, limit: Int = LIMIT) {
    private val free = Semaphore(limit)

    /** Idle threads end after a minute. */
    private val threads: ExecutorService = Executors.newCachedThreadPool { task ->
        Thread(task, "provider-work").apply { isDaemon = true }
    }

    /**
     * What [work] returns or throws. Throws [InterruptedIOException] if it has not ended by the end of the grace period
     * after [stopped] was first found true, and [IOException] if there is no thread for it.
     */
    fun <T> await(stopped: () -> Boolean, work: () -> T): T {
        if (!free.tryAcquire()) throw IOException("Every thread waits for a provider that has not answered")
        val task = FutureTask(Callable {
            try {
                work()
            } finally {
                free.release() // The caller learns of the end only after this, so its next work finds the thread free.
            }
        })
        threads.execute(task)
        var giveUpAt: Long? = null
        while (true) {
            try {
                return task.get(POLL_MS, TimeUnit.MILLISECONDS)
            } catch (e: ExecutionException) {
                throw e.cause!!
            } catch (_: TimeoutException) {
                if (!stopped()) continue
                val now = System.nanoTime()
                val end = giveUpAt ?: (now + TimeUnit.MILLISECONDS.toNanos(graceMs)).also { giveUpAt = it }
                if (now - end >= 0) throw InterruptedIOException("The provider did not answer after the stop")
            }
        }
    }

    companion object {
        /** How long work may go on after a stop before its caller goes on without it. */
        const val GRACE_MS = 2_000L

        /** The work that can wait for providers at one time, across the app. */
        const val LIMIT = 4

        /** How often a waiting caller looks for a stop. */
        private const val POLL_MS = 50L
    }
}
