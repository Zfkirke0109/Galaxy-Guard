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
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import java.io.FilterInputStream
import java.io.InputStream
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

class ScanViewModel(private val app: Application, saved: SavedStateHandle) : AndroidViewModel(app) {
    private val main = Handler(Looper.getMainLooper())
    private val reader: ExecutorService = Executors.newSingleThreadExecutor()
    private val closer: ExecutorService = Executors.newSingleThreadExecutor()
    private val mutableState = MutableLiveData<ScreenState>()
    val state: LiveData<ScreenState> = mutableState

    private val controller = ScanController(
        store = SavedStateStore(saved),
        ui = HandlerUiThread(main),
        worker = reader,
        timeoutMs = TIMEOUT_MS,
        publish = { mutableState.value = it },
    )

    init {
        mutableState.value = controller.state
    }

    fun scan(uri: Uri) {
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
            controller.reject(Reason.UNAVAILABLE)
            return
        }
        val documents = DocumentReader(app.contentResolver, closer) { digest -> seedLookup(digest) }
        controller.start { job -> documents.read(uri, job, DigestScanner.MAX_BYTES) }
    }

    fun cancel() = controller.cancel()

    private fun seedLookup(digest: String): DocumentScan.LookupResult {
        val hit = SeedIndex.lookup(app, digest)
        return DocumentScan.LookupResult(hit.listed, DatabaseIdentity("echap", hit.revision, hit.date, hit.count, 1))
    }

    override fun onCleared() {
        controller.cancel()
        reader.shutdownNow()
        closer.shutdown()
        super.onCleared()
    }

    companion object {
        const val TIMEOUT_MS = 120_000L
    }
}

/**
 * Reads one SAF document through the engine. Cancellation cancels the provider call and closes the stream
 * on a separate thread so a blocked read returns promptly.
 */
class DocumentReader(
    private val resolver: ContentResolver,
    private val closer: Executor,
    private val lookup: DocumentScan.Lookup,
) {
    fun read(uri: Uri, job: ScanJob, maxBytes: Long): ScanReport {
        val signal = CancellationSignal()
        val stream = AtomicReference<InputStream?>(null)
        job.onCancel {
            closer.execute {
                runCatching { signal.cancel() }
                runCatching { stream.getAndSet(null)?.close() }
            }
        }
        val opener = DocumentScan.Opener {
            val fd = resolver.openFileDescriptor(uri, "r", signal) ?: return@Opener null
            CheckedDocumentStream(fd).also { opened ->
                stream.set(opened)
                if (job.isCancelled) runCatching { stream.getAndSet(null)?.close() }
            }
        }
        return DocumentScan.run(opener, lookup, { job.isCancelled }, maxBytes)
    }
}

/**
 * At end of file, asks a provider pipe that can report errors whether its writer failed. A provider that closes
 * with an error then surfaces as an IOException (READ_ERROR) instead of looking like a shorter, complete file.
 */
private class CheckedDocumentStream(private val fd: ParcelFileDescriptor) :
    FilterInputStream(ParcelFileDescriptor.AutoCloseInputStream(fd)) {
    override fun read(): Int = super.read().also { if (it == -1) checkProvider() }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
        super.read(buffer, offset, length).also { if (it == -1) checkProvider() }

    private fun checkProvider() {
        if (fd.canDetectErrors()) fd.checkError()
    }
}

class SavedStateStore(private val handle: SavedStateHandle) : StateStore {
    override fun get(key: String): Any? = handle.get<Any?>(key)
    override fun set(key: String, value: Any?) {
        handle[key] = value
    }
}

class HandlerUiThread(private val handler: Handler) : UiThread {
    override fun post(task: Runnable) {
        handler.post(task)
    }

    override fun postDelayed(task: Runnable, delayMs: Long) {
        handler.postDelayed(task, delayMs)
    }

    override fun remove(task: Runnable) {
        handler.removeCallbacks(task)
    }
}
