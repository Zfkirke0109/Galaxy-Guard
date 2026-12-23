package com.zfkirke0109.threatscanner.details

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.View
import android.widget.Switch
import android.widget.TextView
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderResult
import com.zfkirke0109.threatscanner.packages.InventoryResult
import com.zfkirke0109.threatscanner.packages.InventoryScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

/**
 * Issue 13.4: results held in memory for the details and report screens' tests on the JVM and on a device, and what the
 * screens must show and start for them, wherever they run. The checks of a screen run on its main thread. The digests
 * are synthetic: no real file has them.
 */
object ReviewFixture {
    /** The folder scan's one finding, a synthetic one that needs review. */
    const val FLAGGED = "flagged.txt"

    /** The apps of the check, in the order App Info offers them: one with a finding, then one not checked whole. */
    val APPS = listOf("org.example.found", "org.example.moving")

    private const val FOLDER = "ATS review folder"
    private val FLAGGED_SHA256 = hex(1)
    private val DATABASE = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val RULE = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)

    /** A folder scan: the finding, the project's self-test marker and a file with no known match. */
    fun folder() = Details.Folder(
        FolderResult(
            FOLDER,
            FolderReport.of(
                listOf(
                    document(FLAGGED, report(Verdict.REVIEW, FLAGGED_SHA256, RULE)),
                    document("self-test.txt", report(Verdict.SELF_TEST, DigestScanner.SELF_TEST, DocumentScan.SELF_TEST_EVIDENCE)),
                    document("ordinary.txt", report(Verdict.NO_KNOWN_MATCH, hex(2))),
                ),
                emptyList(),
            ),
            null,
        ),
    )

    /** A check of two installed apps: one whose base APK needs review, and one that changed while it was checked. */
    fun apps(): Details.Apps {
        val snapshot = PackageSnapshot(APPS[0], 7, 1_000, "/data/app/${APPS[0]}/base.apk", emptyList(), null)
        val found = PackageReport.of(snapshot, listOf(report(Verdict.REVIEW, hex(3), RULE)))
        val moving = PackageReport.incomplete(APPS[1], Reason.CHANGED)
        return Details.Apps(InventoryResult(InventoryScope(visible = 2, allApps = true), listOf(found, moving), null, DATABASE, 1L))
    }

    /** The details screen shows [details] whole, with its guidance, and offers what can be done about it. */
    fun checkDetails(screen: DetailsActivity, details: Details) {
        assertEquals(DetailsText.heading(screen, details), screen.text(R.id.details_heading))
        val body = screen.text(R.id.details_body)
        assertEquals(DetailsText.render(screen, details), body)
        for (name in if (details is Details.Apps) APPS else listOf(FLAGGED)) assertTrue(name, body.contains(name))
        assertEquals(DetailsText.guidance(screen, details), screen.text(R.id.details_guidance))
        assertEquals("a report", View.VISIBLE, screen.findViewById<View>(R.id.details_report).visibility)
        val appInfo = if (details is Details.Apps) View.VISIBLE else View.GONE
        assertEquals("App Info", appInfo, screen.findViewById<View>(R.id.details_app_info).visibility)
    }

    /** [started] opens the report screen about the folder scan's finding, named by its place among the findings only. */
    fun checkOpensReport(started: Intent) {
        assertEquals(ReportActivity::class.java.name, started.component?.className)
        assertEquals(setOf(ReportActivity.FINDING), started.extras?.keySet())
        assertEquals(0, started.getIntExtra(ReportActivity.FINDING, -1))
    }

    /** [started] opens Android's own App Info screen for [packageName], and asks nothing else of it. */
    fun checkAppInfo(started: Intent, packageName: String) {
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, started.action)
        assertEquals(Uri.fromParts("package", packageName, null), started.data)
        assertNull(started.extras)
    }

    /**
     * The report screen about the folder scan's finding, with names switched on when [names]: the file's digest and the
     * evidence, and the file's name only when asked. Never the folder's name or any other file's.
     */
    fun checkReport(screen: ReportActivity, names: Boolean) {
        assertEquals(screen.getString(R.string.report_intro), screen.text(R.id.report_intro))
        val switch = screen.findViewById<Switch>(R.id.report_names)
        assertEquals(View.VISIBLE, switch.visibility)
        assertEquals(names, switch.isChecked)
        val text = screen.text(R.id.report_preview)
        assertTrue(text, text.contains(FLAGGED_SHA256))
        assertTrue(text, text.contains("record lab-11:v1"))
        assertEquals(text, names, text.contains(FLAGGED))
        for (other in listOf(FOLDER, "self-test.txt", "ordinary.txt")) assertFalse(text, text.contains(other))
        assertEquals(View.VISIBLE, screen.findViewById<View>(R.id.report_share).visibility)
    }

    /** [started] hands Android's share sheet exactly [preview], as plain text, and nothing else. */
    fun checkShare(started: Intent, preview: String) {
        assertEquals(Intent.ACTION_CHOOSER, started.action)
        @Suppress("DEPRECATION")
        val send = checkNotNull(started.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)) { "Nothing to share" }
        assertEquals(Intent.ACTION_SEND, send.action)
        assertEquals("text/plain", send.type)
        assertNull(send.data)
        assertEquals(setOf(Intent.EXTRA_TEXT), send.extras?.keySet())
        assertEquals(preview, send.getStringExtra(Intent.EXTRA_TEXT))
    }

    fun ReportActivity.preview(): String = text(R.id.report_preview)

    private fun android.app.Activity.text(id: Int) = findViewById<TextView>(id).text.toString()

    private fun document(name: String, scan: ScanReport) = FolderReport.Document(listOf(name), scan, null, null, false)

    private fun report(verdict: Verdict, digest: String, vararg evidence: Evidence) =
        ScanReport.complete(verdict, digest, 10, DATABASE, evidence.toList(), emptySet(), 1L)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)
}
