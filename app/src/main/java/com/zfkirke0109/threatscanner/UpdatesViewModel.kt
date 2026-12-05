package com.zfkirke0109.threatscanner

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MediatorLiveData
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.zfkirke0109.threatscanner.updates.UpdateScheduler
import java.time.Instant
import java.util.concurrent.Executors

/**
 * The status section's data (issue 07.3). It reads the evidence store and the update status off the main thread,
 * again whenever either check changes state. A build without an update repository never starts WorkManager here.
 */
class UpdatesViewModel(app: Application) : AndroidViewModel(app) {
    private val scanner = app as ThreatScannerApp
    private val updates = scanner.updates
    private val work: WorkManager? = if (updates.config != null) WorkManager.getInstance(app) else null
    private val daily: LiveData<List<WorkInfo>>? = work?.getWorkInfosForUniqueWorkLiveData(UpdateScheduler.DAILY)
    private val manual: LiveData<List<WorkInfo>>? = work?.getWorkInfosForUniqueWorkLiveData(UpdateScheduler.NOW)
    private val reader = Executors.newSingleThreadExecutor()
    private val state = MediatorLiveData<UpdateView>()
    val view: LiveData<UpdateView> get() = state

    init {
        daily?.let { state.addSource(it) { refresh() } }
        manual?.let { state.addSource(it) { refresh() } }
    }

    /** Call on the main thread; the screen also calls it when it returns to the foreground. */
    fun refresh() {
        val next = daily?.value.orEmpty().firstOrNull { it.state == WorkInfo.State.ENQUEUED }
            ?.nextScheduleTimeMillis?.takeIf { it != Long.MAX_VALUE }?.let(Instant::ofEpochMilli)
        val checking = manual?.value.orEmpty().any { !it.state.isFinished } ||
            daily?.value.orEmpty().any { it.state == WorkInfo.State.RUNNING }
        reader.execute {
            val active = try {
                scanner.evidence.store().active()
            } catch (failure: RuntimeException) {
                null
            }
            state.postValue(UpdateView(active, updates.config != null, updates.status.read(), next, checking, updates.settings.unmeteredOnly))
        }
    }

    fun updateNow() {
        work?.let(updates::requestNow)
    }

    fun setUnmeteredOnly(unmeteredOnly: Boolean) {
        work?.let { updates.setUnmeteredOnly(it, unmeteredOnly) }
    }

    override fun onCleared() {
        reader.shutdown()
    }
}
