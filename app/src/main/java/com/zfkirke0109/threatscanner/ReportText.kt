package com.zfkirke0109.threatscanner

import android.content.Context
import android.text.format.Formatter
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkText

/** Renders engine reports. The engine decides; this object only chooses localized words. */
object ReportText {
    fun render(context: Context, state: ScreenState): String = when (state) {
        ScreenState.Ready -> context.getString(R.string.ready)
        ScreenState.Busy -> context.getString(R.string.busy)
        is ScreenState.Done -> render(context, state.report) + (state.apk?.let { "\n\n" + ApkText.render(context, it) } ?: "")
    }

    fun render(context: Context, report: ScanReport): String {
        if (report.coverage == Coverage.INCOMPLETE) return context.getString(reasonText(report.reason))
        val headline = when (report.verdict) {
            Verdict.SELF_TEST -> R.string.marker
            Verdict.REVIEW -> R.string.listed
            Verdict.HIGH_CONFIDENCE -> R.string.high_confidence
            Verdict.NO_KNOWN_MATCH -> R.string.no_match
            Verdict.NONE -> error("A complete report always has a verdict")
        }
        val db = report.database
        return context.getString(
            R.string.details,
            context.getString(headline),
            report.sha256,
            Formatter.formatFileSize(context, report.bytesRead),
            context.resources.getQuantityString(R.plurals.indicator_count, db.count, db.count),
            db.revision,
            db.sourceDate,
        )
    }

    fun reasonText(reason: Reason?): Int = when (reason) {
        Reason.CANCELLED -> R.string.cancelled
        Reason.TIMED_OUT -> R.string.timed_out
        Reason.OVERSIZE -> R.string.oversize
        Reason.ACCESS_DENIED -> R.string.access_failed
        Reason.READ_ERROR -> R.string.unreadable
        Reason.STALLED -> R.string.stalled
        Reason.UNAVAILABLE -> R.string.unavailable
        Reason.DATABASE_UNAVAILABLE -> R.string.seed_failed
        Reason.INTERRUPTED -> R.string.interrupted
        Reason.CHANGED -> R.string.changed
        null -> error("An incomplete report always has a reason")
    }
}
