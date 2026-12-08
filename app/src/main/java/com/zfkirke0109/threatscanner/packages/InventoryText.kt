package com.zfkirke0109.threatscanner.packages

import android.content.Context
import androidx.annotation.StringRes
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict

/**
 * Renders checks of installed apps (issue 08). The engine decides each package's verdict and coverage; this object
 * only chooses localized words. Package and split names are platform-validated identifiers, shown as plain text.
 */
object InventoryText {
    fun render(context: Context, state: InventoryState): String = when (state) {
        InventoryState.Ready -> context.getString(R.string.apps_ready)
        is InventoryState.Busy -> when {
            state.stopping -> context.getString(R.string.apps_stopping)
            state.total == 0 -> context.getString(R.string.apps_listing)
            else -> context.getString(R.string.apps_progress, state.checked, state.total)
        }
        is InventoryState.Failed ->
            context.getString(if (state.reason == Reason.INTERRUPTED) R.string.apps_interrupted else R.string.apps_list_failed)
        is InventoryState.Done -> render(context, state.result)
    }

    fun render(context: Context, result: InventoryResult): String {
        if (result.stopped == Reason.DATABASE_UNAVAILABLE) return context.getString(R.string.apps_no_data)
        val sections = mutableListOf<String>()

        val counts = mutableListOf<String>()
        when (result.stopped) {
            null -> Unit
            Reason.CANCELLED -> counts += context.getString(R.string.apps_stopped_cancelled)
            Reason.TIMED_OUT -> counts += context.getString(R.string.apps_stopped_timed_out)
            else -> counts += context.getString(R.string.apps_stopped)
        }
        val complete = result.reports.count { it.coverage == Coverage.COMPLETE }
        val partial = result.reports.count { it.coverage == Coverage.PARTIAL }
        val failed = result.reports.count { it.coverage == Coverage.INCOMPLETE }
        counts += context.getString(R.string.apps_complete, complete, result.scope.visible)
        if (partial > 0) counts += context.getString(R.string.apps_partial, partial)
        if (failed > 0) counts += context.getString(R.string.apps_failed, failed)
        if (result.notChecked > 0) counts += context.getString(R.string.apps_not_reached, result.notChecked)
        sections += counts.joinToString("\n")

        val findings = result.reports.flatMap { report ->
            report.units.filter { it.report.coverage == Coverage.COMPLETE && it.report.verdict != Verdict.NO_KNOWN_MATCH }
                .map { finding(context, report, it) }
        }
        when {
            findings.isNotEmpty() -> sections += findings.joinToString("\n\n")
            complete + partial > 0 -> sections += context.getString(R.string.apps_no_findings)
        }

        val missed = result.reports.filter { it.coverage != Coverage.COMPLETE }
        if (missed.isNotEmpty()) {
            sections += (listOf(context.getString(R.string.apps_missed_heading)) + missed.map { missed(context, it) }).joinToString("\n")
        }

        val scope = mutableListOf<String>()
        result.database?.let { scope += context.getString(R.string.apps_database, it.generation, it.source, it.revision, it.sourceDate) }
        scope += result.rules?.let { context.getString(R.string.rules_checked, it) } ?: context.getString(R.string.rules_unchecked)
        val visible = result.scope.visible
        scope += if (result.scope.allApps) {
            context.getString(R.string.apps_scope_all, visible)
        } else {
            context.resources.getQuantityString(R.plurals.apps_scope_visible, visible, visible)
        }
        scope += context.getString(R.string.apps_scope_profiles)
        sections += scope.joinToString("\n")
        return sections.joinToString("\n\n")
    }

    /** Issue 10.3: a finding names its app and APK, then its evidence and whatever else was decided, as a file's does. */
    private fun finding(context: Context, report: PackageReport, unit: PackageReport.Unit): String {
        val found = unit.report
        val headline = when (found.verdict) {
            Verdict.REVIEW ->
                if (Decision.Flag.DISAGREEMENT in found.flags) R.string.apps_finding_disagreement else R.string.apps_finding_review
            Verdict.HIGH_CONFIDENCE -> R.string.apps_finding_high_confidence
            Verdict.SELF_TEST -> R.string.apps_finding_self_test
            Verdict.NO_KNOWN_MATCH, Verdict.NONE, null -> error("Not a finding: ${found.verdict}")
        }
        val lines = listOf(context.getString(headline, report.packageName, report.versionCode, unitName(context, unit.split))) +
            ReportText.evidenceLines(context, found) + ReportText.notes(context, found) +
            context.getString(R.string.apps_finding_digest, found.sha256)
        return lines.joinToString("\n")
    }

    private fun missed(context: Context, report: PackageReport): String {
        val what = if (report.units.isEmpty()) {
            context.getString(packageReason(report.reason))
        } else {
            report.units.filter { it.report.coverage == Coverage.INCOMPLETE }.joinToString("; ") {
                context.getString(R.string.apps_unit_missed, unitName(context, it.split), context.getString(unitReason(it.report.reason)))
            }
        }
        return context.getString(R.string.apps_missed, report.packageName, what)
    }

    /** An APK file of an app: its base APK when [split] is null. */
    internal fun unitName(context: Context, split: String?): String =
        split?.let { context.getString(R.string.apps_unit_split, it) } ?: context.getString(R.string.apps_unit_base)

    @StringRes
    private fun packageReason(reason: Reason?): Int = when (reason) {
        Reason.CHANGED -> R.string.apps_package_changed
        Reason.UNAVAILABLE -> R.string.apps_package_unavailable
        else -> unitReason(reason)
    }

    /** Why one APK was not read, in a few words. */
    @StringRes
    fun unitReason(reason: Reason?): Int = when (reason) {
        Reason.CANCELLED -> R.string.apps_reason_cancelled
        Reason.TIMED_OUT -> R.string.apps_reason_timed_out
        Reason.OVERSIZE -> R.string.apps_reason_oversize
        Reason.ACCESS_DENIED -> R.string.apps_reason_access_denied
        Reason.READ_ERROR -> R.string.apps_reason_read_error
        Reason.STALLED -> R.string.apps_reason_stalled
        Reason.UNAVAILABLE -> R.string.apps_reason_unavailable
        Reason.DATABASE_UNAVAILABLE -> R.string.apps_reason_database
        Reason.INTERRUPTED -> R.string.apps_reason_interrupted
        Reason.CHANGED -> R.string.apps_reason_changed
        null -> error("A missed APK always has a reason")
    }
}
