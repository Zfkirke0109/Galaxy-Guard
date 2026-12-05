package com.zfkirke0109.threatscanner.updates

import com.zfkirke0109.threatscanner.data.DeferReason
import java.time.Clock

/**
 * The process's single writer for updates (issue 07). Daily and manual checks both run [attempt] here, one at a
 * time, so two checks started together cannot both download or both activate: the later one finds the data
 * current. Each attempt is recorded for the status screen when it ends, including one that fails unexpectedly.
 */
class UpdateCoordinator(
    private val status: UpdateStatusStore,
    private val clock: Clock = Clock.systemUTC(),
    private val attempt: () -> UpdateResult,
) {
    @Synchronized
    fun update(): UpdateResult {
        val result = try {
            attempt()
        } catch (failure: RuntimeException) {
            status.record(clock.instant(), UpdateResult.Deferred(DeferReason.UNAVAILABLE))
            throw failure
        }
        status.record(clock.instant(), result)
        return result
    }
}
