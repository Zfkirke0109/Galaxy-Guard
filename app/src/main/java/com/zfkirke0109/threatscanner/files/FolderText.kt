package com.zfkirke0109.threatscanner.files

import android.content.Context
import androidx.annotation.StringRes
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ArchiveText
import java.text.NumberFormat

/**
 * Issue 11.2: the words for a folder scan. A result names the folder and says how many of the files found were checked;
 * names each finding with its path, digest and evidence, the most serious first; and groups the files not checked, and
 * the folders not listed whole, by why. "No known match" is said only when everything in the folder was checked. Names
 * are data from the app that holds the folder, shown as the names inside an archive are (issue 11.1). The engine
 * decides; this object only chooses the words.
 */
object FolderText {
    /** The most names one group shows; the rest are counted. */
    private const val GROUP_LIMIT = 5

    /** The most findings shown; the rest are counted. */
    private const val FINDING_LIMIT = 10

    private const val INDENT = "  "
    private val BULLET = Char(0x2022)

    /** The scan's limits, as it used them. */
    private val LIMITS = FolderLimits.DEFAULT

    /**
     * The main screen shows the first findings and the first names of each group, and counts the rest; issue 11.3: the
     * details screen shows a result [full].
     */
    fun render(context: Context, state: FolderState, full: Boolean = false): String = when (state) {
        FolderState.Ready -> context.getString(R.string.folder_ready)
        is FolderState.Busy -> busy(context, state)
        is FolderState.Failed -> context.getString(failure(state.reason))
        is FolderState.Restored -> restored(context, state.summary)
        is FolderState.Done -> done(context, state.result, full)
    }

    private fun busy(context: Context, state: FolderState.Busy): String {
        val progress = state.progress
        return when {
            state.stopping -> context.getString(R.string.folder_stopping)
            !progress.listing -> context.getString(R.string.folder_progress, progress.done, progress.found)
            progress.found == 0 -> context.getString(R.string.folder_listing_start)
            else -> context.resources.getQuantityString(R.plurals.folder_listing, progress.found, progress.found)
        }
    }

    @StringRes
    private fun failure(reason: Reason): Int = when (reason) {
        Reason.INTERRUPTED -> R.string.folder_interrupted
        Reason.UNAVAILABLE -> R.string.folder_unavailable
        Reason.DATABASE_UNAVAILABLE -> R.string.folder_no_data
        Reason.READ_ERROR, Reason.CANCELLED, Reason.TIMED_OUT, Reason.OVERSIZE, Reason.ACCESS_DENIED, Reason.STALLED,
        Reason.CHANGED,
        -> R.string.folder_failed
    }

    /** After the process died: the summary, which names nothing, and that the details were not kept. */
    private fun restored(context: Context, summary: FolderSummary): String {
        val lines = listOfNotNull(lead(context, summary), counts(context, summary)).toMutableList()
        if (summary.folders > 0) {
            lines += context.resources.getQuantityString(R.plurals.folder_not_whole_count, summary.folders, summary.folders)
        }
        lines += context.getString(R.string.folder_not_kept)
        return lines.joinToString("\n")
    }

    private fun done(context: Context, result: FolderResult, full: Boolean): String {
        val report = result.report
        val summary = FolderSummary.of(report)
        val lines = listOfNotNull(
            result.name?.let { context.getString(R.string.folder_name, ArchiveText.visible(it)) },
            result.stopped?.let { context.getString(stopped(it)) },
            lead(context, summary),
            counts(context, summary),
        )
        val paragraphs = mutableListOf(lines.joinToString("\n"))
        findings(context, report, full)?.let { paragraphs += it }
        section(context, R.string.folder_not_checked, gaps(context, report, full))?.let { paragraphs += it }
        section(context, R.string.folder_not_whole, notWhole(context, report, full))?.let { paragraphs += it }
        data(context, report)?.let { paragraphs += it }
        return paragraphs.joinToString("\n\n")
    }

    /**
     * Issue 11.3, for a false-positive report about a file in the folder: whether the scan stopped and how many of the
     * files found were checked, then why the others were not, and why folders were not listed whole, each reason with
     * how many. It names no file or folder, not even the one chosen.
     */
    internal fun coverageCounts(context: Context, result: FolderResult): String {
        val report = result.report
        val summary = listOf(context.getString(R.string.report_folder_heading)) +
            listOfNotNull(result.stopped?.let { context.getString(stopped(it)) }, counts(context, FolderSummary.of(report)))
        val missed = byGap(report).map { (gap, paths) -> context.getString(R.string.report_group, label(context, gap), paths.size) }
        val notWhole = byEvent(report).map { (event, paths) -> context.getString(R.string.report_group, label(context, event), paths.size) }
        return listOfNotNull(
            summary.joinToString("\n"),
            section(context, R.string.folder_not_checked, missed),
            section(context, R.string.folder_not_whole, notWhole),
        ).joinToString("\n\n")
    }

    @StringRes
    private fun stopped(event: FolderEvent): Int = when (event) {
        FolderEvent.CANCELLED -> R.string.folder_stopped_cancelled
        FolderEvent.TIMED_OUT -> R.string.folder_stopped_timed_out
        FolderEvent.VIRTUAL, FolderEvent.PARTIAL, FolderEvent.NOT_LOCAL, FolderEvent.CHANGED, FolderEvent.TOO_DEEP,
        FolderEvent.LIMIT, FolderEvent.LOADING, FolderEvent.PROVIDER_ERROR, FolderEvent.ACCESS_DENIED, FolderEvent.READ_ERROR,
        -> throw IllegalArgumentException("Not a reason a scan stops: $event")
    }

    /**
     * The verdict in words. A finding stands whatever was missed, with a note when the folder was not all checked; "no
     * known match" is said only when the engine says it, which it does only when everything was checked.
     */
    private fun lead(context: Context, summary: FolderSummary): String {
        val finding = when (summary.verdict) {
            Verdict.HIGH_CONFIDENCE -> R.string.folder_lead_high
            Verdict.REVIEW -> R.string.folder_lead_review
            Verdict.SELF_TEST -> R.string.folder_lead_marker
            Verdict.NO_KNOWN_MATCH, Verdict.NONE -> null
        }
        if (finding != null) {
            val sentence = context.getString(finding)
            return if (summary.coverage == Coverage.COMPLETE) sentence else sentence + " " + context.getString(R.string.folder_lead_partial)
        }
        return context.getString(
            when {
                summary.verdict == Verdict.NO_KNOWN_MATCH -> if (summary.found == 0) R.string.folder_empty else R.string.folder_lead_no_match
                summary.coverage == Coverage.INCOMPLETE -> R.string.folder_lead_nothing
                else -> R.string.folder_lead_unmatched
            },
        )
    }

    /** How many of the files found were checked; nothing when none was found. */
    private fun counts(context: Context, summary: FolderSummary): String? {
        val found = summary.found
        return when {
            found == 0 -> null
            summary.checked == found -> context.resources.getQuantityString(R.plurals.folder_checked_all, found, found)
            else -> context.resources.getQuantityString(R.plurals.folder_checked_some, found, summary.checked, found)
        }
    }

    /** A document, or a file inside one, that matched, named by its path below the chosen folder. */
    private class Finding(val path: List<String>, val report: ScanReport)

    private fun finding(path: List<String>, report: ScanReport?): Finding? =
        if (report != null && report.coverage == Coverage.COMPLETE && report.verdict != Verdict.NO_KNOWN_MATCH) Finding(path, report) else null

    /** Every finding, the most serious first, with its digest, its evidence and what else its decision says. */
    private fun findings(context: Context, report: FolderReport, full: Boolean): String? {
        val found = report.documents.flatMap { document ->
            listOfNotNull(finding(document.path, document.report)) +
                document.inside?.members.orEmpty().mapNotNull { finding(document.path + it.listed.path, it.report) }
        }.sortedByDescending { ArchiveText.rank(it.report.verdict) }
        if (found.isEmpty()) return null
        val lines = mutableListOf(context.getString(R.string.folder_findings))
        val shown = if (full) found else found.take(FINDING_LIMIT)
        for (finding in shown) {
            val scan = finding.report
            lines += "$BULLET " + ArchiveText.path(finding.path)
            lines += INDENT + context.getString(ArchiveText.headline(scan.verdict))
            lines += INDENT + context.getString(R.string.archive_digest, scan.sha256)
            lines += (ReportText.evidenceLines(context, scan) + ReportText.notes(context, scan)).map { INDENT + it }
        }
        val more = found.size - shown.size
        if (more > 0) lines += context.resources.getQuantityString(R.plurals.archive_more_findings, more, more)
        return lines.joinToString("\n")
    }

    /** Why a document was not checked, or not all of what is inside it, in the order the screen lists them. */
    private enum class Gap {
        VIRTUAL, PARTIAL, NOT_LOCAL, CHANGED, OVERSIZE, ACCESS_DENIED, UNAVAILABLE, STALLED, READ_ERROR,

        /** Read whole, but its lookup failed. */
        LOOKUP,
        TIMED_OUT,

        /** The scan was stopped before the document was read, or during its read. */
        STOPPED,

        /** Checked itself, but not every file inside it was. */
        INSIDE,
    }

    private fun gap(document: FolderReport.Document): Gap? {
        val scan = document.report ?: return gap(document.skipped)
        return when {
            scan.coverage != Coverage.COMPLETE -> gap(scan.reason)
            document.complete() -> null
            else -> Gap.INSIDE
        }
    }

    private fun gap(event: FolderEvent): Gap = when (event) {
        FolderEvent.VIRTUAL -> Gap.VIRTUAL
        FolderEvent.PARTIAL -> Gap.PARTIAL
        FolderEvent.NOT_LOCAL -> Gap.NOT_LOCAL
        FolderEvent.CHANGED -> Gap.CHANGED
        FolderEvent.TIMED_OUT -> Gap.TIMED_OUT
        FolderEvent.CANCELLED -> Gap.STOPPED
        FolderEvent.TOO_DEEP, FolderEvent.LIMIT, FolderEvent.LOADING, FolderEvent.PROVIDER_ERROR, FolderEvent.ACCESS_DENIED,
        FolderEvent.READ_ERROR,
        -> throw IllegalArgumentException("Not a reason a document is not read: $event")
    }

    private fun gap(reason: Reason): Gap = when (reason) {
        Reason.CHANGED -> Gap.CHANGED
        Reason.OVERSIZE -> Gap.OVERSIZE
        Reason.ACCESS_DENIED -> Gap.ACCESS_DENIED
        Reason.UNAVAILABLE -> Gap.UNAVAILABLE
        Reason.STALLED -> Gap.STALLED
        Reason.READ_ERROR -> Gap.READ_ERROR
        Reason.DATABASE_UNAVAILABLE -> Gap.LOOKUP
        Reason.TIMED_OUT -> Gap.TIMED_OUT
        Reason.CANCELLED, Reason.INTERRUPTED -> Gap.STOPPED
    }

    private fun label(context: Context, gap: Gap): String = when (gap) {
        Gap.VIRTUAL -> context.getString(R.string.folder_gap_virtual)
        Gap.PARTIAL -> context.getString(R.string.folder_gap_partial)
        Gap.NOT_LOCAL -> context.getString(R.string.folder_gap_not_local)
        Gap.CHANGED -> context.getString(R.string.folder_gap_changed)
        Gap.OVERSIZE -> context.getString(R.string.folder_gap_oversize, DigestScanner.MAX_BYTES shr 20)
        Gap.ACCESS_DENIED -> context.getString(R.string.folder_gap_access_denied)
        Gap.UNAVAILABLE -> context.getString(R.string.folder_gap_unavailable)
        Gap.STALLED -> context.getString(R.string.folder_gap_stalled)
        Gap.READ_ERROR -> context.getString(R.string.folder_gap_read_error)
        Gap.LOOKUP -> context.getString(R.string.archive_gap_lookup)
        Gap.TIMED_OUT -> context.getString(R.string.folder_gap_timed_out)
        Gap.STOPPED -> context.getString(R.string.folder_gap_stopped)
        Gap.INSIDE -> context.getString(R.string.folder_gap_inside)
    }

    /** Every document that was not checked whole, grouped by why. */
    private fun gaps(context: Context, report: FolderReport, full: Boolean): List<String> =
        byGap(report).flatMap { (gap, paths) -> group(context, label(context, gap), paths, full) }

    /** The paths of the documents not checked whole, by why, in the order the screen lists the reasons. */
    private fun byGap(report: FolderReport): List<Pair<Gap, List<List<String>>>> {
        val byGap = report.documents.mapNotNull { document -> gap(document)?.let { it to document.path } }
            .groupBy({ it.first }, { it.second })
        return Gap.values().filter { it in byGap }.map { it to byGap.getValue(it) }
    }

    private fun label(context: Context, event: FolderEvent): String = when (event) {
        FolderEvent.TOO_DEEP -> context.getString(R.string.folder_event_too_deep, count(context, LIMITS.depth))
        FolderEvent.LIMIT -> context.getString(R.string.folder_event_limit, count(context, LIMITS.entries))
        FolderEvent.LOADING -> context.getString(R.string.folder_event_loading)
        FolderEvent.PROVIDER_ERROR -> context.getString(R.string.folder_event_provider_error)
        FolderEvent.ACCESS_DENIED -> context.getString(R.string.folder_event_access_denied)
        FolderEvent.READ_ERROR -> context.getString(R.string.folder_event_read_error)
        FolderEvent.TIMED_OUT -> context.getString(R.string.folder_event_timed_out)
        FolderEvent.CANCELLED -> context.getString(R.string.folder_event_cancelled)
        FolderEvent.VIRTUAL, FolderEvent.PARTIAL, FolderEvent.NOT_LOCAL, FolderEvent.CHANGED,
        -> throw IllegalArgumentException("Not a reason a folder is not listed whole: $event")
    }

    /** Every folder not listed whole, grouped by why; one with several reasons is listed under each. */
    private fun notWhole(context: Context, report: FolderReport, full: Boolean): List<String> =
        byEvent(report).flatMap { (event, paths) -> group(context, label(context, event), paths, full) }

    /** The paths of the folders not listed whole, by why, in the order the screen lists the reasons. */
    private fun byEvent(report: FolderReport): List<Pair<FolderEvent, List<List<String>>>> = FolderEvent.values().mapNotNull { event ->
        val paths = report.folders.filter { event in it.events }.map { it.path }
        if (paths.isEmpty()) null else event to paths
    }

    /**
     * A group's reason and count, then its paths: the first ones and how many more there are, or all of them. The
     * chosen folder's path is empty.
     */
    private fun group(context: Context, label: String, paths: List<List<String>>, full: Boolean): List<String> {
        val lines = mutableListOf(context.getString(R.string.archive_group, label, paths.size))
        val shown = if (full) paths else paths.take(GROUP_LIMIT)
        for (path in shown) {
            lines += "$BULLET " + if (path.isEmpty()) context.getString(R.string.folder_chosen) else ArchiveText.path(path)
        }
        val more = paths.size - shown.size
        if (more > 0) lines += context.resources.getQuantityString(R.plurals.archive_more_names, more, more)
        return lines
    }

    private fun section(context: Context, @StringRes heading: Int, lines: List<String>): String? =
        if (lines.isEmpty()) null else (listOf(context.getString(heading)) + lines).joinToString("\n")

    /** What the scan checked against: the generation its lookups answered from, and the rules of its decisions. */
    private fun data(context: Context, report: FolderReport): String? {
        val lines = mutableListOf<String>()
        report.database?.let { lines += context.getString(R.string.apps_database, it.generation, it.source, it.revision, it.sourceDate) }
        report.documents.firstNotNullOfOrNull { document -> document.report?.takeIf { it.coverage == Coverage.COMPLETE } }?.let { decided ->
            lines += decided.rules?.let { context.getString(R.string.rules_checked, it) } ?: context.getString(R.string.rules_unchecked)
        }
        return if (lines.isEmpty()) null else lines.joinToString("\n")
    }

    private fun count(context: Context, n: Int): String =
        NumberFormat.getIntegerInstance(context.resources.configuration.locales[0]).format(n)
}
