package com.zfkirke0109.threatscanner.data

import android.content.Context
import java.io.File

/**
 * The process's one evidence store. Readers pin generations in the store that created them, so every scan and
 * every import in the process must share this instance.
 */
class AppEvidence(context: Context) {
    private val context = context.applicationContext
    private var store: EvidenceStore? = null

    /** Opens the store on first use, removing the starter release's seed copy, and installs the bundled seed. */
    @Synchronized
    fun store(): EvidenceStore {
        val open = store ?: EvidenceStore.open(context, File(context.noBackupFilesDir, FILE)).also {
            removeStarterSeedCopy()
            store = it
        }
        BundledSeed.install(context, open)
        return open
    }

    /** The starter release copied the v1 seed to no-backup storage through AtomicFile. Nothing reads it now. */
    private fun removeStarterSeedCopy() {
        context.noBackupFilesDir.listFiles { file -> STARTER_COPY.matches(file.name) }?.forEach { it.delete() }
    }

    private companion object {
        const val FILE = "evidence.db"
        val STARTER_COPY = Regex("echap-[0-9a-f]{64}\\.sqlite(\\.bak|\\.new)?")
    }
}
