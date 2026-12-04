package com.zfkirke0109.threatscanner

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.SavedStateHandle
import com.zfkirke0109.threatscanner.engine.DigestScanner
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

data class ScanState(val busy: Boolean, val text: String)

class ScanViewModel(private val app: Application, private val saved: SavedStateHandle) : AndroidViewModel(app) {
    private class ReadTask {
        val cancelled = AtomicBoolean()
        val signal = CancellationSignal()
        val stream = AtomicReference<InputStream?>(null)
    }

    private val main = Handler(Looper.getMainLooper())
    private val reader = Executors.newSingleThreadExecutor()
    private val closer = Executors.newSingleThreadExecutor()
    private var active: ReadTask? = null
    private val timeout = Runnable { stop(R.string.timed_out) }
    private val startText = if (saved.get<Boolean>("reading") == true) R.string.interrupted else R.string.ready
    private val mutableState = MutableLiveData(ScanState(false, app.getString(startText)))
    val state: LiveData<ScanState> = mutableState

    init { saved["reading"] = false }

    fun scan(uri: Uri) {
        if (active != null) return
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
            mutableState.value = ScanState(false, app.getString(R.string.unreadable))
            return
        }
        val task = ReadTask()
        active = task
        saved["reading"] = true
        mutableState.value = ScanState(true, app.getString(R.string.busy))
        main.postDelayed(timeout, 120_000)
        reader.execute {
            val message = readAndClassify(uri, task)
            main.post {
                if (active === task) {
                    main.removeCallbacks(timeout)
                    active = null
                    saved["reading"] = false
                    mutableState.value = ScanState(false, message)
                }
            }
        }
    }

    private fun readAndClassify(uri: Uri, task: ReadTask): String {
        val digest = try {
            val fd = app.contentResolver.openFileDescriptor(uri, "r", task.signal) ?: return app.getString(R.string.unreadable)
            ParcelFileDescriptor.AutoCloseInputStream(fd).use { stream ->
                task.stream.set(stream)
                try {
                    DigestScanner.hash(stream, DigestScanner.MAX_BYTES) { task.cancelled.get() }
                } finally {
                    task.stream.set(null)
                }
            }
        } catch (_: DigestScanner.SizeLimit) {
            return app.getString(R.string.oversize)
        } catch (_: SecurityException) {
            return app.getString(R.string.access_failed)
        } catch (_: IOException) {
            return app.getString(R.string.unreadable)
        } catch (_: RuntimeException) {
            return app.getString(R.string.unreadable)
        }
        if (task.cancelled.get()) return app.getString(R.string.cancelled)
        val hit = try { SeedIndex.lookup(app, digest) } catch (_: Exception) {
            return app.getString(R.string.seed_failed)
        }
        val label = when (DigestScanner.classify(digest) { hit.listed }) {
            DigestScanner.Outcome.TEST_MARKER -> R.string.marker
            DigestScanner.Outcome.SOURCE_LISTED -> R.string.listed
            DigestScanner.Outcome.NO_KNOWN_MATCH -> R.string.no_match
        }
        return app.getString(R.string.details, app.getString(label), digest, hit.count, hit.revision, hit.date)
    }

    fun cancel() = stop(R.string.cancelled)

    private fun stop(reason: Int) {
        val task = active ?: return
        active = null
        task.cancelled.set(true)
        main.removeCallbacks(timeout)
        saved["reading"] = false
        mutableState.value = ScanState(false, app.getString(reason))
        closer.execute {
            try { task.signal.cancel() } finally { runCatching { task.stream.getAndSet(null)?.close() } }
        }
    }

    override fun onCleared() {
        cancel()
        reader.shutdownNow()
        closer.shutdown()
        super.onCleared()
    }
}
