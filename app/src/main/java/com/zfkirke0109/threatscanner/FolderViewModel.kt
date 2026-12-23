package com.zfkirke0109.threatscanner

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.DocumentsContract
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.SavedStateHandle
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.files.FolderController
import com.zfkirke0109.threatscanner.files.FolderLimits
import com.zfkirke0109.threatscanner.files.FolderScan
import com.zfkirke0109.threatscanner.files.FolderState
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * The main screen's scan of a folder the user chose (issue 11.2). The folder's URI is used for the scan only: it is not
 * saved, and its grant is never made persistent. Results stay in memory; saved state holds only the summary.
 */
class FolderViewModel(app: Application, saved: SavedStateHandle) : AndroidViewModel(app) {
    private val main = Handler(Looper.getMainLooper())
    private val reader: ExecutorService = Executors.newSingleThreadExecutor()
    private val closer: ExecutorService = Executors.newSingleThreadExecutor()
    private val mutableState = MutableLiveData<FolderState>()
    val state: LiveData<FolderState> = mutableState

    private val controller = FolderController(
        store = SavedStateStore(saved),
        ui = HandlerUiThread(main),
        worker = reader,
        timeoutMs = TIMEOUT_MS,
        publish = { mutableState.value = it },
    )

    private val folders = (app as ThreatScannerApp).let { scanner ->
        FolderScan(app.contentResolver, scanner.documents, scanner.providerWork, closer, { scanner.evidence.store() }, { scanner.rules }) {
            scanner.staging
        }
    }

    init {
        mutableState.value = controller.state
    }

    /** Scans [tree], which must be a folder tree from a documents provider, as the system folder picker returns. */
    fun scan(tree: Uri) {
        if (tree.scheme != ContentResolver.SCHEME_CONTENT || !DocumentsContract.isTreeUri(tree)) {
            controller.reject(Reason.UNAVAILABLE)
            return
        }
        controller.start { job, progress -> folders.run(tree, job, progress) }
    }

    fun stop() {
        controller.cancel()
    }

    override fun onCleared() {
        controller.cancel()
        reader.shutdownNow()
        closer.shutdown()
        super.onCleared()
    }

    companion object {
        /** A whole scan, including the document being read when the limit passes. */
        val TIMEOUT_MS = TimeUnit.NANOSECONDS.toMillis(FolderLimits.DEFAULT.nanos)
    }
}
