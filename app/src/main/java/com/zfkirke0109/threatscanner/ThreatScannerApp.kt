package com.zfkirke0109.threatscanner

import android.app.Application
import androidx.work.Configuration
import androidx.work.WorkManager
import com.zfkirke0109.threatscanner.data.AppEvidence
import com.zfkirke0109.threatscanner.updates.AppUpdates
import com.zfkirke0109.threatscanner.updates.UpdateConfig
import com.zfkirke0109.threatscanner.updates.UpdateWorkerFactory

/**
 * Holds the process's one evidence store, which opens on first use off the main thread, and its one update client.
 * WorkManager starts on demand with this configuration: the manifest removes the library's startup initializer.
 */
class ThreatScannerApp : Application(), Configuration.Provider {
    val evidence by lazy { AppEvidence(this) }

    /** Without an update repository in this build, it schedules nothing and scans use the bundled data. */
    val updates by lazy { AppUpdates(this, UpdateConfig.load(assets), evidence::store) }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder().setWorkerFactory(UpdateWorkerFactory { updates.coordinator }).build()

    override fun onCreate() {
        super.onCreate()
        updates.start { WorkManager.getInstance(this) }
    }
}
