package com.zfkirke0109.threatscanner

import android.content.Context
import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.Generation
import com.zfkirke0109.threatscanner.data.RejectReason
import com.zfkirke0109.threatscanner.updates.UpdateStatus
import java.time.Duration
import java.time.Instant
import java.time.format.DateTimeParseException

/**
 * What the status section shows (issue 07.3). [active] is the generation scans use, or null when the evidence
 * store could not be opened. [nextCheck] is the earliest time of the next daily check, when one is scheduled.
 * [checking] is true while a manual check waits for a network or runs.
 */
data class UpdateView(
    val active: Generation?,
    val configured: Boolean,
    val status: UpdateStatus,
    val nextCheck: Instant?,
    val checking: Boolean,
    val unmeteredOnly: Boolean,
)

/** Renders [UpdateView]. Dates from the evidence store are source data and are shown, never interpreted further. */
object UpdateStatusText {
    /** How long checks may go without confirming the data before the app warns (issue 07's acceptance). */
    val STALE_AFTER: Duration = Duration.ofHours(72)

    /**
     * True when a configured build has gone more than [STALE_AFTER] without a verified check: counted from the
     * latest verified check or, before the first, from the first start that scheduled checks.
     */
    fun overdue(view: UpdateView, now: Instant): Boolean {
        if (!view.configured) return false
        val since = view.status.lastVerifiedAt ?: view.status.enabledAt ?: return false
        return Duration.between(since, now) > STALE_AFTER
    }

    fun warning(context: Context, view: UpdateView, now: Instant, format: (Instant) -> String): String? {
        if (!overdue(view, now)) return null
        val warning = context.getString(R.string.stale_warning)
        val active = view.active ?: return warning
        return warning + " " + context.getString(R.string.stale_data, date(active.dataAsOf, format))
    }

    fun render(context: Context, view: UpdateView, format: (Instant) -> String): String = buildList {
        val active = view.active
        if (active == null) {
            add(context.getString(R.string.data_unavailable))
        } else {
            add(context.getString(R.string.data_generation, active.generation, date(active.dataAsOf, format)))
            for (source in active.sources) {
                val count = context.resources.getQuantityString(R.plurals.indicator_count, source.count, source.count)
                add(context.getString(R.string.data_source, source.id, count, source.revision.take(12), date(source.sourceDate, format)))
            }
        }
        if (!view.configured) {
            add(context.getString(R.string.updates_unavailable))
            return@buildList
        }
        val status = view.status
        add(status.lastVerifiedAt?.let { context.getString(R.string.last_verified, format(it)) } ?: context.getString(R.string.never_verified))
        // After this time, only metadata that the publisher signs again can confirm the data.
        if (status.lastVerifiedAt != null) status.verifiedUntil?.let { add(context.getString(R.string.verified_until, format(it))) }
        add(status.lastAttempt?.let { context.getString(R.string.last_attempt, format(it.at), context.getString(outcome(it))) }
            ?: context.getString(R.string.no_attempt))
        if (view.checking) add(context.getString(R.string.checking))
        view.nextCheck?.let { add(context.getString(if (view.unmeteredOnly) R.string.next_check_unmetered else R.string.next_check, format(it))) }
    }.joinToString("\n")

    private fun outcome(attempt: UpdateStatus.Attempt): Int = when (attempt.outcome) {
        UpdateStatus.Outcome.ACTIVATED -> R.string.outcome_activated
        UpdateStatus.Outcome.ALREADY_CURRENT -> R.string.outcome_current
        UpdateStatus.Outcome.DEFERRED -> when (attempt.reason) {
            DeferReason.TRANSPORT.name -> R.string.outcome_offline
            DeferReason.CLOCK.name -> R.string.outcome_clock
            DeferReason.LOW_SPACE.name -> R.string.outcome_space
            else -> R.string.outcome_deferred
        }
        UpdateStatus.Outcome.REJECTED -> when (attempt.reason) {
            RejectReason.METADATA_EXPIRED.name -> R.string.outcome_expired
            else -> R.string.outcome_refused
        }
    }

    private fun date(iso: String, format: (Instant) -> String): String = try {
        format(Instant.parse(iso))
    } catch (unparsed: DateTimeParseException) {
        iso
    }
}
