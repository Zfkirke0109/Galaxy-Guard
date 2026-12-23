package com.zfkirke0109.threatscanner

import java.io.FileNotFoundException
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout

/**
 * Issue 13.1: work that waits for a provider ends for its caller when it ends or, once the caller was stopped, after the
 * grace period at the latest. What a caller left behind still counts towards the work that can run at one time.
 */
class ProviderWorkTest {
    /** Work that is never left behind would hold its test for good. */
    @get:Rule val limit: Timeout = Timeout.seconds(60)

    /** Work that a provider holds until [release]. */
    private class Held {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val ended = CountDownLatch(1)
        lateinit var thread: Thread

        /** A stop that comes once the work has started. */
        val stopped = { started.count == 0L }

        fun run() {
            thread = Thread.currentThread()
            started.countDown()
            release.await()
            ended.countDown()
        }
    }

    private fun millisSince(start: Long) = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)

    @Test
    fun theCallerGetsWhatTheWorkReturnsOrThrows() {
        val work = ProviderWork(GRACE_MS)
        assertEquals("an answer", work.await({ false }) { "an answer" })
        assertEquals(null, work.await<String?>({ false }) { null })
        for (failure in listOf(SecurityException("synthetic"), FileNotFoundException("synthetic"), StackOverflowError("synthetic"))) {
            assertSame(failure, assertThrows(failure.javaClass) { work.await({ false }) { throw failure } })
        }
    }

    /** The grace period starts with the stop. Until then the work has all the time it takes, and its answer still counts. */
    @Test
    fun workThatEndsSoonAfterAStopAnswers() {
        val held = Held()
        val start = System.nanoTime()
        // The stop comes later after the start than the grace period lasts, and ends the work, as most stops do.
        val stopped = { (millisSince(start) > GRACE_MS + 100).also { if (it) held.release.countDown() } }
        assertEquals("an answer", ProviderWork(GRACE_MS).await(stopped) { held.run().let { "an answer" } })
    }

    @Test
    fun aStopEndsTheWaitAfterTheGracePeriodButNotTheWork() {
        val held = Held()
        val start = System.nanoTime()
        assertThrows(InterruptedIOException::class.java) { ProviderWork(GRACE_MS).await(held.stopped) { held.run() } }
        val waited = millisSince(start)
        assertTrue("$waited ms", waited in GRACE_MS..GRACE_MS + 5_000)
        assertEquals("the work ended with the wait", 1L, held.ended.count)
        held.release.countDown()
        assertTrue("the work was ended", held.ended.await(10, TimeUnit.SECONDS))
    }

    /** The app keeps at most four such threads, none of which keeps its process alive. More work fails at once. */
    @Test
    fun workLeftBehindCountsUntilItEnds() {
        val work = ProviderWork(graceMs = 50)
        val held = List(4) { Held() }
        for (each in held) assertThrows(InterruptedIOException::class.java) { work.await(each.stopped) { each.run() } }
        assertEquals(4, held.map { it.thread }.distinct().size)
        assertTrue(held.all { it.thread.isDaemon })
        val refused = assertThrows(IOException::class.java) { work.await({ false }) { throw AssertionError("a fifth ran") } }
        assertEquals("not a stop", IOException::class.java, refused.javaClass)
        held.first().release.countDown()
        while (runCatching { work.await({ false }) {} }.isFailure) Thread.sleep(5)
        for (each in held) each.release.countDown()
    }

    /** A scan asks its providers one thing after another, so its own last work must never be in the way of its next. */
    @Test
    fun workOneAfterAnotherIsNeverRefused() {
        val work = ProviderWork(limit = 1)
        repeat(20_000) { assertEquals(it, work.await({ false }) { it }) }
    }

    /** As when the screen goes and its reader is shut down. */
    @Test
    fun anInterruptedCallerWaitsNoLonger() {
        val held = Held()
        val outcomes = LinkedBlockingQueue<Result<Unit>>()
        val caller = thread { outcomes += runCatching { ProviderWork(graceMs = 60_000).await({ false }) { held.run() } } }
        held.started.await()
        caller.interrupt()
        assertEquals(InterruptedException::class.java, outcomes.poll(10, TimeUnit.SECONDS)?.exceptionOrNull()?.javaClass)
        held.release.countDown()
    }

    private companion object {
        const val GRACE_MS = 500L
    }
}
