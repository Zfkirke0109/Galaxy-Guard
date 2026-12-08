package com.zfkirke0109.threatscanner.details

import android.content.Intent
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ScreenState
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowAlertDialog

/**
 * Issue 11.3, the plan's `ReviewActionTest`: a picked archive in which one file matched and another was skipped. Both
 * survive rendering, on the details screen, and export, in the report the user can share. The report counts the
 * skipped file under its reason and names no file unless the user asks, and then only the one reported. What is
 * shared is exactly the text shown.
 */
@RunWith(RobolectricTestRunner::class)
class ReviewActionTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)

    @Test
    fun aMatchAndASkippedFileSurviveRenderingAndExport() {
        val match = ScanReport.complete(Verdict.REVIEW, hex(3), 10, db, listOf(rule), emptySet(), 1L)
        val inside = ArchiveReport.of(
            ArchiveListing(
                listOf(
                    ArchiveListing.Member(listOf("payload.bin"), hex(3), 10, emptySet(), null),
                    ArchiveListing.Member(listOf("secret.txt"), null, 0, EnumSet.of(ArchiveEvent.ENCRYPTED), null),
                ),
                emptySet(),
                2,
            ),
            listOf(match, null),
        )
        val own = ScanReport.complete(Verdict.NO_KNOWN_MATCH, hex(1), 2_000, db, emptyList(), emptySet(), 1L)
        app.details = Details.File(ScreenState.Done(own, null, ArchiveCheck.Listed(inside)))

        // Rendering: the details list the match with its digest and evidence, and the skipped file under its reason.
        val details = Robolectric.buildActivity(DetailsActivity::class.java).setup().get()
        val shown = details.findViewById<TextView>(R.id.details_body).text.lines()
        assertTrue(shown.toString(), shown.windowed(5).contains(listOf(
            "$BULLET payload.bin",
            "  Review this file.",
            "  SHA-256 ${hex(3)}",
            "  Malware · exact file hash · from lab · record lab-11:v1",
            "    The rule says: A synthetic rule.",
        )))
        assertTrue(shown.toString(), shown.windowed(2).contains(listOf("Encrypted, which this check never decrypts (1):", "$BULLET secret.txt")))

        // Export: the user picks the finding and sees the report, which names no file until asked.
        details.findViewById<Button>(R.id.details_report).performClick()
        val choice = shadowOf(ShadowAlertDialog.getLatestAlertDialog())
        assertEquals(listOf("payload.bin"), choice.items.map { it.toString() })
        choice.clickOnItem(0)
        val opened = shadowOf(details).nextStartedActivity
        val report = Robolectric.buildActivity(ReportActivity::class.java, opened).setup().get()
        val preview = report.findViewById<TextView>(R.id.report_preview)
        val withoutNames = """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: needs review
            Checked: a file inside a file you picked
            SHA-256 ${hex(3)}
            Size: 10 bytes

            Evidence
            Malware · exact file hash · from lab · record lab-11:v1
              The rule says: A synthetic rule.

            Files inside this archive
            1 of 2 files inside were checked.

            Not checked
            Encrypted, which this check never decrypts (1)

            Checked against generation 1: echap revision 426156175adc84af7fbdd41486c046f9ecb40436, 2026-10-20T19:19:33Z.
            Project rules: revision 1
            """.trimIndent()
        assertEquals(withoutNames, preview.text.toString())

        // With names, only the file reported is named.
        report.findViewById<Switch>(R.id.report_names).performClick()
        val named = withoutNames.replace("you picked\n", "you picked\nName: payload.bin\n")
        assertEquals(named, preview.text.toString())
        assertFalse(named.contains("secret.txt"))

        // What is shared is exactly the text shown.
        report.findViewById<Button>(R.id.report_share).performClick()
        val chooser = shadowOf(report).nextStartedActivity
        assertEquals(Intent.ACTION_CHOOSER, chooser.action)
        val send = chooser.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)!!
        assertEquals(Intent.ACTION_SEND, send.action)
        assertEquals(named, send.getStringExtra(Intent.EXTRA_TEXT))
    }

    private companion object {
        val BULLET = Char(0x2022)
    }
}
