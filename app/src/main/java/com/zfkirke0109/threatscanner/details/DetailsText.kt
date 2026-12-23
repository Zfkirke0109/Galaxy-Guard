package com.zfkirke0109.threatscanner.details

import android.content.Context
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderState
import com.zfkirke0109.threatscanner.files.FolderText
import com.zfkirke0109.threatscanner.packages.ArchiveText
import com.zfkirke0109.threatscanner.packages.InventoryText

/**
 * Issue 11.3: the words for the details screen. A result reads as it does on the main screen, but whole: every finding
 * and every name that fits, where the main screen stops at 10 findings and 5 names a group. Guidance says that the app
 * only reads, so that what to do is the user's decision, and what the user can do. The engine decides; this object only
 * chooses the words.
 */
object DetailsText {
    fun heading(context: Context, details: Details): String = context.getString(
        when (details) {
            is Details.File -> R.string.details_file
            is Details.Folder -> R.string.details_folder
            is Details.Apps -> R.string.details_apps
        },
    )

    fun render(context: Context, details: Details): String = when (details) {
        is Details.File -> ReportText.render(context, details.state, full = true)
        is Details.Folder -> FolderText.render(context, FolderState.Done(details.result), full = true)
        // The main screen already lists every finding and every app not checked whole of a check of installed apps.
        is Details.Apps -> InventoryText.render(context, details.result)
    }

    /**
     * Always, that the app only reads. With a finding: to review its evidence, that a review is not a confirmed finding
     * when one needs review, and that a report can be previewed. With apps the result names: App Info.
     */
    fun guidance(context: Context, details: Details): String {
        val findings = details.findings()
        val paragraphs = mutableListOf(R.string.details_guidance_read_only)
        if (findings.isNotEmpty()) paragraphs += R.string.details_guidance_finding
        if (findings.any { it.report.verdict == Verdict.REVIEW }) paragraphs += R.string.details_guidance_review
        if (details.apps().isNotEmpty()) paragraphs += R.string.details_guidance_apps
        if (findings.isNotEmpty()) paragraphs += R.string.details_guidance_report
        return paragraphs.joinToString("\n\n") { context.getString(it) }
    }

    /** A finding as the details name it: by its path, shown visibly, or by its app and APK file. */
    fun label(context: Context, finding: Finding): String = when (val subject = finding.subject) {
        Subject.Picked -> context.getString(R.string.details_picked_file)
        is Subject.Inside -> ArchiveText.path(subject.path)
        is Subject.InFolder -> ArchiveText.path(subject.document + subject.inside)
        is Subject.App -> context.getString(R.string.details_app_unit, subject.app.packageName, InventoryText.unitName(context, subject.split))
    }
}
