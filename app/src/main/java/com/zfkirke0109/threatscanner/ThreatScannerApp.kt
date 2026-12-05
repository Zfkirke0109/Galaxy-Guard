package com.zfkirke0109.threatscanner

import android.app.Application
import com.zfkirke0109.threatscanner.data.AppEvidence

/** Holds the process's one evidence store; it opens on first use, off the main thread. */
class ThreatScannerApp : Application() {
    val evidence by lazy { AppEvidence(this) }
}
