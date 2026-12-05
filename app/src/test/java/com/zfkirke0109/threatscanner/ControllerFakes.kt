package com.zfkirke0109.threatscanner

import java.util.ArrayDeque
import java.util.concurrent.Executor

// Test doubles for the controllers' UI thread, worker and saved state.

/** Runs posted UI work on demand and keeps delayed work until the test advances time. */
internal class FakeUi : UiThread {
    val queue = ArrayDeque<Runnable>()
    val delayed = mutableListOf<Pair<Long, Runnable>>()
    var now = 0L
    override fun post(task: Runnable) { queue.add(task) }
    override fun postDelayed(task: Runnable, delayMs: Long) { delayed += (now + delayMs) to task }
    override fun remove(task: Runnable) { delayed.removeAll { it.second === task } }
    fun drain() { while (queue.isNotEmpty()) queue.poll()!!.run() }
    fun advance(ms: Long) {
        now += ms
        val due = delayed.filter { it.first <= now }
        delayed.removeAll(due)
        due.forEach { it.second.run() }
    }
}

internal class ManualWorker : Executor {
    val queue = ArrayDeque<Runnable>()
    override fun execute(command: Runnable) { queue.add(command) }
    fun runNext() = queue.poll()!!.run()
}

internal class MapStore : StateStore {
    val map = HashMap<String, Any?>()
    override fun get(key: String): Any? = map[key]
    override fun set(key: String, value: Any?) { map[key] = value }
}
