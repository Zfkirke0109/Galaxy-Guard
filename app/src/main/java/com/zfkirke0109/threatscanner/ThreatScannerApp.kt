package com.zfkirke0109.threatscanner

import android.app.Application
import androidx.work.Configuration
import androidx.work.WorkManager
import com.zfkirke0109.threatscanner.data.AppEvidence
import com.zfkirke0109.threatscanner.data.BundledRules
import com.zfkirke0109.threatscanner.details.Details
import com.zfkirke0109.threatscanner.packages.ApkStaging
import com.zfkirke0109.threatscanner.updates.AppUpdates
import com.zfkirke0109.threatscanner.updates.UpdateConfig
import com.zfkirke0109.threatscanner.updates.UpdateWorkerFactory
import java.io.File

/**
 * Holds the process's one evidence store, which opens on first use off the main thread, and its one update client.
 * WorkManager starts on demand with this configuration: the manifest removes the library's startup initializer.
 */
class ThreatScannerApp : Application(), Configuration.Provider {
    val evidence by lazy { AppEvidence(this) }

    /**
     * Issue 10.4: the project's rule set from the APK, read once on first use, which is on a reader thread. A read
     * that fails is tried again at the next use, and the scan that needed it stamps no verdict.
     */
    val rules by lazy { BundledRules.read(assets) }

    /**
     * Private copies of picked APKs (issue 09.5), in the cache directory: never backed up, and Android may reclaim it.
     * Copies left by a process that died are deleted before the first copy. First use is on a reader thread.
     */
    val staging by lazy { ApkStaging(File(cacheDir, STAGING_DIR)).also { it.purge() } }

    /** Issue 13.1: opens every picked or listed document. */
    val documents by lazy { DocumentOpener(contentResolver) }

    /** Issue 13.1: the threads of every read of a document and of every question to the provider of a folder. */
    val providerWork by lazy { ProviderWork() }

    /**
     * Issue 11.3: the one result the details screen shows, handed over by the main screen. It names files and apps, so
     * it is held in memory only, never in saved state, an intent or a file, and is gone once Android ends the process.
     * The details screen in front holds it, and releases it when it closes. Used on the main thread only.
     */
    var details: Details? = null

    /** Without an update repository in this build, it schedules nothing and scans use the bundled data. */
    val updates by lazy { AppUpdates(this, UpdateConfig.load(assets), evidence::store) }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder().setWorkerFactory(UpdateWorkerFactory { updates.coordinator }).build()

    override fun onCreate() {
        super.onCreate()
        updates.start { WorkManager.getInstance(this) }
    }

    companion object {
        const val STAGING_DIR = "apk-staging"
    }
}
