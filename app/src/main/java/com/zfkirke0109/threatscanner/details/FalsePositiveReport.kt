package com.zfkirke0109.threatscanner.details

import android.content.Context
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderText
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.ArchiveText
import com.zfkirke0109.threatscanner.packages.InventoryText

/**
 * Issue 11.3: the text of a false-positive report about one finding, which the user previews and may share. It holds
 * what a reviewer needs to check the record that matched: the scanner's version; the result and what kind of file was
 * checked; the file's SHA-256 and size; the evidence and whatever else was decided; how much of the scan around the
 * file was checked, as counts by reason; and the data and rules it was checked against. It never holds the file. It
 * names the file or app reported only when asked, and never any other file, folder or app.
 */
object FalsePositiveReport {
    fun text(context: Context, details: Details, finding: Finding, names: Boolean, versionName: String, versionCode: Long): String {
        val scan = finding.report
        val head = mutableListOf(
            context.getString(R.string.report_title, context.getString(R.string.app_name), versionName, versionCode),
            context.getString(if (scan.verdict == Verdict.HIGH_CONFIDENCE) R.string.report_result_high else R.string.report_result_review),
            checked(context, finding.subject),
        )
        if (names) name(context, finding)?.let { head += it }
        head += context.getString(R.string.archive_digest, scan.sha256)
        // A complete check reads at most DigestScanner.MAX_BYTES, so its size is an Int.
        head += context.resources.getQuantityString(R.plurals.report_size, scan.bytesRead.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), scan.bytesRead)
        val paragraphs = mutableListOf(head.joinToString("\n"))
        val evidence = ReportText.evidenceLines(context, scan)
        if (evidence.isNotEmpty()) paragraphs += (listOf(context.getString(R.string.evidence)) + evidence).joinToString("\n")
        val notes = ReportText.notes(context, scan)
        if (notes.isNotEmpty()) paragraphs += notes.joinToString("\n")
        scope(context, details, finding.subject)?.let { paragraphs += it }
        val data = listOfNotNull(scan.database?.let { context.getString(R.string.apps_database, it.generation, it.source, it.revision, it.sourceDate) }) +
            (scan.rules?.let { context.getString(R.string.rules_checked, it) } ?: context.getString(R.string.rules_unchecked))
        paragraphs += data.joinToString("\n")
        return paragraphs.joinToString("\n\n")
    }

    /** Whether names would add anything to a report about [finding]: the app has no name for a file the user picked. */
    fun hasNames(finding: Finding): Boolean = finding.subject != Subject.Picked

    private fun checked(context: Context, subject: Subject): String = when (subject) {
        Subject.Picked -> context.getString(R.string.report_checked_picked)
        is Subject.Inside -> context.getString(R.string.report_checked_inside)
        is Subject.InFolder ->
            context.getString(if (subject.inside.isEmpty()) R.string.report_checked_folder else R.string.report_checked_folder_inside)
        is Subject.App -> context.getString(R.string.report_checked_app, subject.app.versionCode)
    }

    /** The file or app reported, as the details name it. */
    private fun name(context: Context, finding: Finding): String? = when (finding.subject) {
        Subject.Picked -> null
        is Subject.App -> context.getString(R.string.report_app, DetailsText.label(context, finding))
        is Subject.Inside, is Subject.InFolder -> context.getString(R.string.report_name, DetailsText.label(context, finding))
    }

    /** How much of the scan around the file was checked; nothing for a file the user picked, which was read whole. */
    private fun scope(context: Context, details: Details, subject: Subject): String? = when (subject) {
        Subject.Picked -> null
        is Subject.Inside ->
            ((details as? Details.File)?.state?.archive as? ArchiveCheck.Listed)?.let { ArchiveText.coverageCounts(context, it.report) }
        is Subject.InFolder -> (details as? Details.Folder)?.let { FolderText.coverageCounts(context, it.result) }
        is Subject.App -> apks(context, subject.app)
    }

    /** How many of the app's APK files were checked, and why the others were not, each reason with how many. */
    private fun apks(context: Context, app: PackageReport): String {
        val total = app.units.size
        val decided = app.units.count { it.report.coverage == Coverage.COMPLETE }
        val lines = mutableListOf(
            context.getString(R.string.report_app_heading),
            if (decided == total) {
                context.resources.getQuantityString(R.plurals.report_app_checked_all, total, total)
            } else {
                context.resources.getQuantityString(R.plurals.report_app_checked_some, total, decided, total)
            },
        )
        val missed = app.units.filter { it.report.coverage == Coverage.INCOMPLETE }.groupingBy { it.report.reason }.eachCount()
        for (reason in Reason.values()) {
            val count = missed[reason] ?: continue
            lines += context.getString(R.string.report_app_missed, context.getString(InventoryText.unitReason(reason)), count)
        }
        return lines.joinToString("\n")
    }
}
