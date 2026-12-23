package com.zfkirke0109.threatscanner

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.SavedStateHandle
import com.zfkirke0109.threatscanner.data.PinnedLookup
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import com.zfkirke0109.threatscanner.packages.ApkIdentityInspector
import com.zfkirke0109.threatscanner.packages.ApkStaging
import com.zfkirke0109.threatscanner.packages.ArchiveFiles
import com.zfkirke0109.threatscanner.packages.DocumentResult
import com.zfkirke0109.threatscanner.packages.PickedFile
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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
        val scanner = app as ThreatScannerApp
        // Issue 11.1: the file and every file inside it are checked against one generation, pinned for this scan only.
        val lookup = PinnedLookup { scanner.evidence.store() }
        val documents = DocumentReader(scanner.documents, scanner.providerWork, closer, lookup, { scanner.rules }) { scanner.staging }
        // The signature check and the listing of the files inside must end before the controller's timeout, which
        // would discard the scan's verdict too.
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS - SIGNATURE_MARGIN_MS)
        val started = controller.start { job -> lookup.use { documents.read(uri, job, DigestScanner.MAX_BYTES, deadline) } }
        if (!started) lookup.close()
    }

    fun cancel() = controller.cancel()

    override fun onCleared() {
        controller.cancel()
        reader.shutdownNow()
        closer.shutdown()
        super.onCleared()
    }

    companion object {
        const val TIMEOUT_MS = 120_000L
        /**
         * The time between the end of a picked APK's signature check or of the listing of a picked ZIP's files, at the
         * latest, and the scan's timeout.
         */
        const val SIGNATURE_MARGIN_MS = 10_000L
    }
}

/**
 * Reads one SAF document through the engine, against the database and the project's [rules]. Issue 13.1: [documents]
 * opens it through its provider's client, so the provider is given the read's signal. Cancellation cancels the signal
 * and closes the stream on a separate thread, which ends most reads at once. Whatever a provider still holds after that is
 * left behind with the thread that [work] gave the read, and a descriptor that arrives later is closed at once. A document
 * that starts like an APK is copied into [staging] as it is read, and its signature is checked on that copy, as Android on
 * this phone would check it, by [deadline] (a [System.nanoTime] value) at the latest. Issue 11.1: the files inside it are
 * listed from the same copy, by [deadline] too, and checked with the same [lookup].
 */
class DocumentReader(
    private val documents: DocumentOpener,
    private val work: ProviderWork,
    private val closer: Executor,
    private val lookup: DocumentScan.Lookup,
    private val rules: () -> RuleSet,
    private val staging: () -> ApkStaging,
) {
    fun read(uri: Uri, job: ScanJob, maxBytes: Long, deadline: Long): DocumentResult = try {
        work.await({ job.isCancelled }) { check(uri, job, maxBytes, deadline) }
    } catch (_: InterruptedIOException) {
        DocumentResult(ScanReport.incomplete(Reason.CANCELLED, 0, null))
    } catch (_: IOException) {
        // Every thread waits for a provider that has not answered.
        DocumentResult(ScanReport.incomplete(Reason.READ_ERROR, 0, null))
    }

    private fun check(uri: Uri, job: ScanJob, maxBytes: Long, deadline: Long): DocumentResult {
        val signal = CancellationSignal()
        val stream = AtomicReference<InputStream?>(null)
        job.onCancel {
            closer.execute {
                runCatching { signal.cancel() }
                runCatching { stream.getAndSet(null)?.close() }
            }
        }
        // A document that arrives after a stop is closed unread, because the scan looks for the stop before each read.
        val opener = DocumentScan.Opener { documents.open(uri, signal)?.let { CheckedDocumentStream(it).also(stream::set) } }
        val list = { file: File, cancelled: () -> Boolean ->
            ArchiveFiles.list(file, cancelled, PickedFile.archiveBudget(deadline, System.nanoTime()))
        }
        return PickedFile.check(opener, lookup, rules, { job.isCancelled }, maxBytes, staging(), list) { file, cancelled ->
            ApkIdentityInspector(Build.VERSION.SDK_INT, PickedFile.budget(deadline, System.nanoTime())).inspect(file, cancelled)
        }
    }
}

/**
 * At end of file, asks a provider pipe that can report errors whether its writer failed. A provider that closes
 * with an error then surfaces as an IOException (READ_ERROR) instead of looking like a shorter, complete file. So does
 * a stream that ends short of the size its provider gives for the document (STALLED).
 */
internal class CheckedDocumentStream(private val document: DocumentOpener.Opened) :
    FilterInputStream(ParcelFileDescriptor.AutoCloseInputStream(document.descriptor)) {
    private val fd = document.descriptor
    private var count = 0L

    override fun close() {
        try {
            super.close()
        } finally {
            document.close()
        }
    }

    override fun read(): Int = super.read().also { if (it == -1) checkProvider() else count++ }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
        super.read(buffer, offset, length).also { if (it == -1) checkProvider() else count += it }

    private fun checkProvider() {
        if (fd.canDetectErrors()) fd.checkError()
        if (count < document.size) throw DigestScanner.Stalled()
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
