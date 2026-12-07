package com.zfkirke0109.threatscanner

import android.app.Application
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.SavedStateHandle
import com.zfkirke0109.threatscanner.packages.InstalledArtifactSource
import com.zfkirke0109.threatscanner.packages.InventoryController
import com.zfkirke0109.threatscanner.packages.InventoryScan
import com.zfkirke0109.threatscanner.packages.InventoryState
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** The main screen's check of installed apps (issue 08). Results stay in memory; saved state holds only the phase. */
class InventoryViewModel(private val app: Application, saved: SavedStateHandle) : AndroidViewModel(app) {
    private val main = Handler(Looper.getMainLooper())
    private val reader: ExecutorService = Executors.newSingleThreadExecutor()
    private val mutableState = MutableLiveData<InventoryState>()
    val state: LiveData<InventoryState> = mutableState

    private val controller = InventoryController(
        store = SavedStateStore(saved),
        ui = HandlerUiThread(main),
        worker = reader,
        timeoutMs = TIMEOUT_MS,
        publish = { mutableState.value = it },
    )

    init {
        mutableState.value = controller.state
    }

    fun check() {
        val scan = InventoryScan(
            app,
            InstalledArtifactSource(app.packageManager),
            { (app as ThreatScannerApp).evidence.store() },
            { (app as ThreatScannerApp).rules },
        )
        controller.start { job, progress -> scan.run(job, progress) }
    }

    fun stop() {
        controller.cancel()
    }

    override fun onCleared() {
        controller.cancel()
        reader.shutdownNow()
        super.onCleared()
    }

    companion object {
        /** A whole check, including the app being read when the limit passes. */
        const val TIMEOUT_MS = 10 * 60_000L
    }
}
