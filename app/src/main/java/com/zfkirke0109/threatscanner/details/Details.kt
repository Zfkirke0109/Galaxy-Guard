package com.zfkirke0109.threatscanner.details

import com.zfkirke0109.threatscanner.ScreenState
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderResult
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.ArchiveText
import com.zfkirke0109.threatscanner.packages.InventoryResult

/**
 * Issue 11.3: one result that the details screen shows whole: a picked file's, a folder scan's, or a check of installed
 * apps'. It names files and apps, so it is held in memory only (ThreatScannerApp.details).
 */
sealed interface Details {
    /** A picked file's result. After a restart the files inside it were not kept, so only its own check can be reported. */
    data class File(val state: ScreenState.Done) : Details {
        override fun findings(): List<Finding> {
            val own = listOfNotNull(finding(Subject.Picked, state.report))
            val inside = (state.archive as? ArchiveCheck.Listed)?.report?.members.orEmpty()
                .mapNotNull { finding(Subject.Inside(it.listed.path), it.report) }
            return own + mostSeriousFirst(inside)
        }
    }

    data class Folder(val result: FolderResult) : Details {
        override fun findings(): List<Finding> = mostSeriousFirst(
            result.report.documents.flatMap { document ->
                listOfNotNull(finding(Subject.InFolder(document.path, emptyList()), document.report)) +
                    document.inside?.members.orEmpty().mapNotNull { finding(Subject.InFolder(document.path, it.listed.path), it.report) }
            },
        )
    }

    data class Apps(val result: InventoryResult) : Details {
        /** In the order the check lists the apps, and each app's APK files in its order. */
        override fun findings(): List<Finding> = result.reports.flatMap { app ->
            app.units.mapNotNull { unit -> finding(Subject.App(app, unit.split), unit.report) }
        }

        override fun apps(): List<String> {
            val found = result.reports.filter { app ->
                app.units.any { it.report.coverage == Coverage.COMPLETE && it.report.verdict != Verdict.NO_KNOWN_MATCH }
            }
            val missed = result.reports.filter { it.coverage != Coverage.COMPLETE }
            return (found + missed).map { it.packageName }.distinct()
        }
    }

    /**
     * What a false-positive report can be about: each file, or file inside one, whose own check needs review or is
     * high-confidence. The project's self-test marker and "no known match" are no finding to report.
     */
    fun findings(): List<Finding>

    /**
     * The apps the result names, for Android's App Info screen: those with a finding, the self-test marker included, then
     * those not checked whole, each once. Only a check of installed apps names apps.
     */
    fun apps(): List<String> = emptyList()
}

/** One finding: what it is about, and that file's own check. */
data class Finding(val subject: Subject, val report: ScanReport)

/** What a finding is about, by where the result found it. */
sealed interface Subject {
    /** The file the user picked. The app has no name for it. */
    data object Picked : Subject

    /** A file inside the picked file, by its path inside. */
    data class Inside(val path: List<String>) : Subject

    /** A file in the chosen folder, by its path below that folder, or a file inside it, by its path inside too. */
    data class InFolder(val document: List<String>, val inside: List<String>) : Subject

    /** An APK file of an installed app: its base APK when [split] is null. */
    data class App(val app: PackageReport, val split: String?) : Subject
}

private fun finding(subject: Subject, report: ScanReport?): Finding? = report?.takeIf {
    it.coverage == Coverage.COMPLETE && (it.verdict == Verdict.REVIEW || it.verdict == Verdict.HIGH_CONFIDENCE)
}?.let { Finding(subject, it) }

/** The most serious first, as the details list them; findings with the same verdict keep their order. */
private fun mostSeriousFirst(findings: List<Finding>): List<Finding> = findings.sortedByDescending { ArchiveText.rank(it.report.verdict) }
