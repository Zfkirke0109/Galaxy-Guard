package com.zfkirke0109.threatscanner.updates

import android.content.SharedPreferences
import androidx.core.content.edit
import java.time.Instant

/**
 * What the app knows about updates, apart from the active generation, which the evidence store holds (issue 07).
 * [enabledAt] is when this install first scheduled checks. [lastAttempt] is the latest check, whatever its
 * outcome. [lastVerifiedAt] is the latest check that confirmed the active data is what the repository serves, and
 * [verifiedUntil] is when the metadata that confirmed it expires.
 */
data class UpdateStatus(
    val enabledAt: Instant?,
    val lastAttempt: Attempt?,
    val lastVerifiedAt: Instant?,
    val verifiedUntil: Instant?,
) {
    data class Attempt(val at: Instant, val outcome: Outcome, val reason: String?)

    enum class Outcome { ACTIVATED, ALREADY_CURRENT, DEFERRED, REJECTED }
}

/**
 * [UpdateStatus] in app-private preferences, which backups and device transfers exclude. An attempt is recorded in
 * one edit, so the status screen never sees half of one.
 */
class UpdateStatusStore(private val prefs: SharedPreferences) {
    @Synchronized
    fun read(): UpdateStatus {
        val attempt = instant(LAST_ATTEMPT_AT)?.let { at ->
            UpdateStatus.Attempt(at, UpdateStatus.Outcome.valueOf(prefs.getString(LAST_OUTCOME, null)!!), prefs.getString(LAST_REASON, null))
        }
        return UpdateStatus(instant(ENABLED_AT), attempt, instant(LAST_VERIFIED_AT), instant(VERIFIED_UNTIL))
    }

    /** Records an attempt that ended at [at]. Only a confirmed check moves the verified time. */
    @Synchronized
    fun record(at: Instant, result: UpdateResult) {
        val (outcome, reason) = when (result) {
            is UpdateResult.Activated -> UpdateStatus.Outcome.ACTIVATED to null
            is UpdateResult.AlreadyCurrent -> UpdateStatus.Outcome.ALREADY_CURRENT to null
            is UpdateResult.Deferred -> UpdateStatus.Outcome.DEFERRED to result.reason.name
            is UpdateResult.Rejected -> UpdateStatus.Outcome.REJECTED to result.reason.name
        }
        val until = when (result) {
            is UpdateResult.Activated -> result.verifiedUntil
            is UpdateResult.AlreadyCurrent -> result.verifiedUntil
            else -> null
        }
        // Workers call this, off the main thread. Committing before the worker returns keeps the record if the
        // process ends right after. A status that cannot be saved is not worth failing the attempt for: the
        // evidence store is the record.
        prefs.edit(commit = true) {
            putLong(LAST_ATTEMPT_AT, at.toEpochMilli())
            putString(LAST_OUTCOME, outcome.name)
            putString(LAST_REASON, reason)
            if (until != null) {
                putLong(LAST_VERIFIED_AT, at.toEpochMilli())
                putLong(VERIFIED_UNTIL, until.toEpochMilli())
            }
        }
    }

    /**
     * Records when this install first scheduled checks. Later calls keep the first time, unless it has not come yet:
     * then the clock ran ahead, and the 72-hour warning would wait for it. The app calls this at start, so it writes
     * in the background: if that write is lost, the next start records a later time.
     */
    @Synchronized
    fun markEnabled(at: Instant) {
        val first = instant(ENABLED_AT)
        if (first == null || first > at) prefs.edit { putLong(ENABLED_AT, at.toEpochMilli()) }
    }

    private fun instant(key: String): Instant? = if (prefs.contains(key)) Instant.ofEpochMilli(prefs.getLong(key, 0)) else null

    private companion object {
        const val ENABLED_AT = "enabled_at"
        const val LAST_ATTEMPT_AT = "last_attempt_at"
        const val LAST_OUTCOME = "last_outcome"
        const val LAST_REASON = "last_reason"
        const val LAST_VERIFIED_AT = "last_verified_at"
        const val VERIFIED_UNTIL = "verified_until"
    }
}
