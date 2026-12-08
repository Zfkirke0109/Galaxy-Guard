package com.zfkirke0109.threatscanner.details

import android.content.Intent
import android.view.View
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ScreenState
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController

/**
 * Issue 11.3: the report screen previews the exact text of a false-positive report about one finding. Names are off
 * until the user switches them on. "Share" hands exactly that text to Android's share sheet, and nothing else; the app
 * sends nothing itself. The screen is rebuilt from memory, and without the result in memory there is nothing to share.
 */
@RunWith(RobolectricTestRunner::class)
class ReportActivityTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)

    private fun report(verdict: Verdict, digest: String) = ScanReport.complete(verdict, digest, 10, db, listOf(rule), emptySet(), 1L)

    private val folder = Details.Folder(FolderResult(
        "Download",
        FolderReport.of(
            listOf(
                FolderReport.Document(listOf("sub", "first.txt"), report(Verdict.REVIEW, hex(1)), null, null, false),
                FolderReport.Document(listOf("second.txt"), report(Verdict.REVIEW, hex(2)), null, null, false),
                FolderReport.Document(listOf("cloud.txt"), null, FolderEvent.NOT_LOCAL, null, false),
            ),
            emptyList(),
        ),
        null,
    ))

    private fun open(finding: Int?): ActivityController<ReportActivity> {
        val intent = Intent(app, ReportActivity::class.java)
        if (finding != null) intent.putExtra(ReportActivity.FINDING, finding)
        return Robolectric.buildActivity(ReportActivity::class.java, intent).setup()
    }

    private fun expected(details: Details, index: Int, names: Boolean) =
        FalsePositiveReport.text(app, details, details.findings()[index], names, "0.1.0-dev", 1)

    private fun ReportActivity.text(id: Int) = findViewById<TextView>(id).text.toString()

    private fun ReportActivity.visibility(id: Int) = findViewById<View>(id).visibility

    /** The share sheet gets exactly the text shown, as plain text, and nothing else. */
    private fun shared(screen: ReportActivity): String {
        screen.findViewById<Button>(R.id.report_share).performClick()
        val chooser = shadowOf(screen).nextStartedActivity
        assertEquals(Intent.ACTION_CHOOSER, chooser.action)
        assertEquals("Share the report", chooser.getCharSequenceExtra(Intent.EXTRA_TITLE).toString())
        val send = chooser.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)!!
        assertEquals(Intent.ACTION_SEND, send.action)
        assertEquals("text/plain", send.type)
        assertNull(send.data)
        assertEquals(setOf(Intent.EXTRA_TEXT), send.extras!!.keySet())
        return send.getStringExtra(Intent.EXTRA_TEXT)!!
    }

    @Test
    fun thePreviewIsExactlyWhatIsShared() {
        app.details = folder
        val screen = open(1).get()
        assertEquals("Report a false positive", screen.text(R.id.report_heading))
        assertEquals(
            "This is everything the report contains. It leaves this phone only if you tap Share and choose where it goes. " +
                "It never contains the file itself.",
            screen.text(R.id.report_intro),
        )
        val names = screen.findViewById<Switch>(R.id.report_names)
        assertEquals(View.VISIBLE, names.visibility)
        assertFalse(names.isChecked)
        assertEquals("Include names", names.text.toString())
        assertEquals("Adds the name of the file or app you report. Other files, folders and apps are never named.",
            screen.text(R.id.report_names_note))
        val preview = expected(folder, 1, names = false)
        assertEquals(preview, screen.text(R.id.report_preview))
        assertEquals(preview, shared(screen))
    }

    @Test
    fun namesAreAddedOnlyWhileTheSwitchIsOn() {
        app.details = folder
        val screen = open(0).get()
        val names = screen.findViewById<Switch>(R.id.report_names)
        names.performClick()
        assertTrue(names.isChecked)
        val named = expected(folder, 0, names = true)
        assertTrue(named, named.contains("\nName: sub ${Char(0x203A)} first.txt\n"))
        assertEquals(named, screen.text(R.id.report_preview))
        assertEquals(named, shared(screen))
        names.performClick()
        assertEquals(expected(folder, 0, names = false), screen.text(R.id.report_preview))
        assertEquals(expected(folder, 0, names = false), shared(screen))
    }

    @Test
    fun theSwitchSurvivesRotation() {
        app.details = folder
        val controller = open(0)
        controller.get().findViewById<Switch>(R.id.report_names).performClick()
        controller.recreate()
        val screen = controller.get()
        assertTrue(screen.findViewById<Switch>(R.id.report_names).isChecked)
        assertEquals(expected(folder, 0, names = true), screen.text(R.id.report_preview))
    }

    /** The app has no name for a file the user picked, so there is no switch to offer. */
    @Test
    fun aPickedFileHasNoNameToAdd() {
        val details = Details.File(ScreenState.Done(report(Verdict.REVIEW, hex(3))))
        app.details = details
        val screen = open(0).get()
        assertEquals(View.GONE, screen.visibility(R.id.report_names))
        assertEquals(View.GONE, screen.visibility(R.id.report_names_note))
        assertEquals(expected(details, 0, names = false), screen.text(R.id.report_preview))
    }

    @Test
    fun withoutTheResultInMemoryThereIsNothingToShare() {
        for ((details, finding) in listOf(null to 0, folder to 2, folder to -1, folder to null)) {
            app.details = details
            val screen = open(finding).get()
            assertEquals(
                "This report was not kept, because Android closed the app after the scan. Scan again to report a finding.",
                screen.text(R.id.report_intro),
            )
            for (id in listOf(R.id.report_names, R.id.report_names_note, R.id.report_preview, R.id.report_share)) {
                assertEquals("$details $finding", View.GONE, screen.visibility(id))
            }
        }
    }
}
