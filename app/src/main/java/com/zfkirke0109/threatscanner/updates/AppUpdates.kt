package com.zfkirke0109.threatscanner.updates

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.work.Operation
import androidx.work.WorkManager
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.update.TufBridge
import java.io.File
import java.time.Clock

/**
 * The process's update client (issue 07). Without a [config] this build has no update path: nothing is scheduled,
 * [coordinator] is null, and a check that an earlier build scheduled cancels itself. With one, the daily check and
 * "Update now" both run through [coordinator]. The repository behind it is built on the first attempt, on a
 * worker thread: that loads the TUF bridge and opens the evidence store.
 */
class AppUpdates(
    context: Context,
    val config: UpdateConfig?,
    private val store: () -> EvidenceStore,
    private val clock: Clock = Clock.systemUTC(),
    private val fetcher: (String) -> TufBridge.Fetcher = { url -> HttpsFetcher(url) },
    private val loadBridge: () -> Unit = { System.loadLibrary("tuf_bridge") },
) {
    private val context = context.applicationContext
    private val prefs = this.context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
    val status = UpdateStatusStore(prefs)
    val settings = UpdateSettings(prefs)

    private val repository by lazy {
        val config = checkNotNull(config)
        loadBridge()
        // Trusted metadata stays beside the evidence store, where backups and device transfers do not reach.
        val trusted = TufTrustedRepository(config.root, File(context.noBackupFilesDir, TUF_DIR), config.repositoryUrl, fetcher(config.repositoryUrl))
        UpdateRepository(store(), trusted)
    }

    val coordinator: UpdateCoordinator? = config?.let { UpdateCoordinator(status, clock) { repository.update() } }

    /**
     * At app start: keeps a configured build's daily check scheduled with the current network preference. A build
     * without a repository does not start WorkManager for it. Android can keep the process for days, so the same
     * happens whenever the clock is set meanwhile. Only the system can send that broadcast.
     */
    fun start(work: () -> WorkManager) {
        if (config == null) return
        schedule(work())
        val clockSet = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                schedule(work())
            }
        }
        context.registerReceiver(clockSet, IntentFilter(Intent.ACTION_TIME_CHANGED))
    }

    /**
     * Schedules the daily check, or applies the current network preference to it without moving it, except that a
     * check planned while the clock ran ahead is planned anew. The app calls this at every start. The first call
     * records when checks began, which the 72-hour warning counts from.
     */
    fun schedule(work: WorkManager): Operation? {
        if (config == null) return null
        val now = clock.instant()
        status.markEnabled(now)
        val scheduled = UpdateScheduler.schedule(work, settings.unmeteredOnly)
        UpdateScheduler.replan(work, settings.unmeteredOnly, now)
        return scheduled
    }

    fun requestNow(work: WorkManager): Operation? =
        if (config == null) null else UpdateScheduler.requestNow(work, settings.unmeteredOnly)

    fun setUnmeteredOnly(work: WorkManager, unmeteredOnly: Boolean): Operation? {
        settings.unmeteredOnly = unmeteredOnly
        return schedule(work)
    }

    private companion object {
        const val PREFERENCES = "updates"
        const val TUF_DIR = "tuf"
    }
}

/** The user's update preferences, in app-private preferences that backups and device transfers exclude. */
class UpdateSettings(private val prefs: SharedPreferences) {
    /** Checks wait for an unmetered network, such as Wi-Fi, instead of any connected one. */
    var unmeteredOnly: Boolean
        get() = prefs.getBoolean(UNMETERED_ONLY, false)
        set(value) = prefs.edit { putBoolean(UNMETERED_ONLY, value) }

    private companion object {
        const val UNMETERED_ONLY = "unmetered_only"
    }
}
