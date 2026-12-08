package com.zfkirke0109.threatscanner.details

import android.net.Uri
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.TextView
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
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
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowAlertDialog
import org.robolectric.shadows.ShadowToast

/**
 * Issue 11.3: the details screen shows the one result the main screen handed it, from memory only. It offers Android's
 * own App Info screen for an app the user picks from a check of installed apps, and a report for a finding the user
 * picks. It releases the result when it closes; once Android has ended the app, it says the details were not kept.
 */
@RunWith(RobolectricTestRunner::class)
class DetailsActivityTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)
    private val confirmed = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", null,
        Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)

    private fun report(verdict: Verdict, digest: String, vararg evidence: Evidence) =
        ScanReport.complete(verdict, digest, 10, db, evidence.toList(), emptySet(), 1L)

    private fun folder(vararg documents: FolderReport.Document) =
        Details.Folder(FolderResult("Download", FolderReport.of(documents.toList(), emptyList()), null))

    private fun document(scan: ScanReport, vararg path: String, inside: ArchiveReport? = null) =
        FolderReport.Document(path.toList(), scan, null, inside, false)

    private fun snapshot(name: String, version: Long) = PackageSnapshot(name, version, 1_000, "/data/app/$name/base.apk", emptyList(), null)

    private fun open(): DetailsActivity = Robolectric.buildActivity(DetailsActivity::class.java).setup().get()

    private fun DetailsActivity.text(id: Int) = findViewById<TextView>(id).text.toString()

    private fun DetailsActivity.visibility(id: Int) = findViewById<View>(id).visibility

    @Test
    fun withNothingInMemoryTheScreenSaysSoAndOffersNothing() {
        app.details = null
        val screen = open()
        assertEquals("Details", screen.text(R.id.details_heading))
        assertEquals(
            "These details were not kept, because Android closed the app after the scan. Scan again to see them.",
            screen.text(R.id.details_body),
        )
        for (id in listOf(R.id.details_guidance_heading, R.id.details_guidance, R.id.details_app_info, R.id.details_report)) {
            assertEquals(View.GONE, screen.visibility(id))
        }
    }

    @Test
    fun aResultIsShownWholeWithItsGuidance() {
        val details = folder(document(report(Verdict.REVIEW, hex(1), rule), "flagged.txt"),
            FolderReport.Document(listOf("cloud.txt"), null, FolderEvent.NOT_LOCAL, null, false))
        app.details = details
        val screen = open()
        assertEquals("Folder details", screen.text(R.id.details_heading))
        assertEquals(DetailsText.render(screen, details), screen.text(R.id.details_body))
        assertEquals("What you can do", screen.text(R.id.details_guidance_heading))
        assertEquals(DetailsText.guidance(screen, details), screen.text(R.id.details_guidance))
        assertEquals(View.VISIBLE, screen.visibility(R.id.details_report))
        assertEquals(View.GONE, screen.visibility(R.id.details_app_info))
    }

    /** Only the app the user picks is opened, in Android's own App Info screen, and nothing else is asked of it. */
    @Test
    fun appInfoOpensAndroidsOwnScreenForTheAppTheUserPicks() {
        val found = PackageReport.of(snapshot("org.example.found", 7), listOf(report(Verdict.REVIEW, hex(1), rule)))
        val moving = PackageReport.incomplete("org.example.moving", Reason.CHANGED)
        app.details = Details.Apps(InventoryResult(InventoryScope(visible = 2, allApps = true), listOf(found, moving), null, db, 1L))
        val screen = open()
        assertEquals(View.VISIBLE, screen.visibility(R.id.details_app_info))
        screen.findViewById<Button>(R.id.details_app_info).performClick()
        val choice = shadowOf(ShadowAlertDialog.getLatestAlertDialog())
        assertEquals("Open App Info for which app?", choice.title.toString())
        assertEquals(listOf("org.example.found", "org.example.moving"), choice.items.map { it.toString() })
        choice.clickOnItem(1)
        val started = shadowOf(screen).nextStartedActivity
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, started.action)
        assertEquals(Uri.parse("package:org.example.moving"), started.data)
        assertNull(started.extras)
        assertFalse(screen.isFinishing)
    }

    @Test
    fun aPhoneWithoutAppInfoGetsAMessageInstead() {
        val found = PackageReport.of(snapshot("org.example.found", 7), listOf(report(Verdict.REVIEW, hex(1), rule)))
        app.details = Details.Apps(InventoryResult(InventoryScope(visible = 1, allApps = true), listOf(found), null, db, 1L))
        val screen = open()
        // Robolectric then starts only activities that some installed app declares; nothing here declares App Info.
        shadowOf(app).checkActivities(true)
        screen.findViewById<Button>(R.id.details_app_info).performClick()
        shadowOf(ShadowAlertDialog.getLatestAlertDialog()).clickOnItem(0)
        assertEquals("This phone has no App Info screen for org.example.found.", ShadowToast.getTextOfLatestToast())
        assertNull(shadowOf(screen).nextStartedActivity)
        assertFalse(screen.isFinishing)
    }

    /** The findings offered are those that need review or are high-confidence, the most serious first. */
    @Test
    fun aReportIsOfferedForTheFindingTheUserPicks() {
        val inside = ArchiveReport.of(
            ArchiveListing(listOf(ArchiveListing.Member(listOf("payload.bin"), hex(2), 10, emptySet(), null)), emptySet(), 1),
            listOf(report(Verdict.HIGH_CONFIDENCE, hex(2), confirmed)),
        )
        app.details = folder(
            document(report(Verdict.SELF_TEST, DigestScanner.SELF_TEST, DocumentScan.SELF_TEST_EVIDENCE), "self-test.txt"),
            document(report(Verdict.REVIEW, hex(3), rule), "flagged.txt"),
            document(report(Verdict.NO_KNOWN_MATCH, hex(4)), "a.zip", inside = inside),
        )
        val screen = open()
        screen.findViewById<Button>(R.id.details_report).performClick()
        val choice = shadowOf(ShadowAlertDialog.getLatestAlertDialog())
        assertEquals("Report which finding?", choice.title.toString())
        assertEquals(listOf("a.zip $NEST payload.bin", "flagged.txt"), choice.items.map { it.toString() })
        choice.clickOnItem(1)
        val started = shadowOf(screen).nextStartedActivity
        assertEquals(ReportActivity::class.java.name, started.component?.className)
        assertEquals(setOf(ReportActivity.FINDING), started.extras!!.keySet())
        assertEquals(1, started.getIntExtra(ReportActivity.FINDING, -1))
    }

    /** The self-test marker is no finding to report, and App Info is for a check of installed apps only. */
    @Test
    fun noActionWithoutSomethingToActOn() {
        app.details = folder(document(report(Verdict.SELF_TEST, DigestScanner.SELF_TEST, DocumentScan.SELF_TEST_EVIDENCE), "self-test.txt"))
        val screen = open()
        assertEquals(View.GONE, screen.visibility(R.id.details_report))
        assertEquals(View.GONE, screen.visibility(R.id.details_app_info))
        assertEquals(View.VISIBLE, screen.visibility(R.id.details_guidance))
    }

    /** Turning the phone keeps the result; closing the screen releases it. */
    @Test
    fun closingTheScreenReleasesTheResult() {
        val details = folder(document(report(Verdict.REVIEW, hex(1), rule), "flagged.txt"))
        app.details = details
        val controller = Robolectric.buildActivity(DetailsActivity::class.java).setup()
        controller.recreate()
        assertSame(details, app.details)
        assertEquals(DetailsText.render(app, details), controller.get().text(R.id.details_body))
        controller.get().finish()
        controller.pause().stop().destroy()
        assertNull(app.details)
    }

    /** The details screen in front holds the result it shows, so a report opened from it reads that result. */
    @Test
    fun theScreenInFrontHoldsItsOwnResult() {
        val first = folder(document(report(Verdict.REVIEW, hex(1), rule), "first.txt"))
        val second = folder(document(report(Verdict.REVIEW, hex(2), rule), "second.txt"))
        app.details = first
        val below = Robolectric.buildActivity(DetailsActivity::class.java).setup()
        below.pause().stop()
        app.details = second
        val above = Robolectric.buildActivity(DetailsActivity::class.java).setup()
        above.get().finish()
        above.pause().stop().destroy()
        assertNull(app.details)
        below.restart().resume()
        assertSame(first, app.details)
        assertEquals(DetailsText.render(app, first), below.get().text(R.id.details_body))
    }

    /** A screen below that closes leaves alone the result that the screen in front holds. */
    @Test
    fun closingAScreenBelowLeavesTheResultInFront() {
        val first = folder(document(report(Verdict.REVIEW, hex(1), rule), "first.txt"))
        val second = folder(document(report(Verdict.REVIEW, hex(2), rule), "second.txt"))
        app.details = first
        val below = Robolectric.buildActivity(DetailsActivity::class.java).setup()
        below.pause().stop()
        app.details = second
        Robolectric.buildActivity(DetailsActivity::class.java).setup()
        below.get().finish()
        below.destroy()
        assertSame(second, app.details)
    }

    private companion object {
        val NEST = Char(0x203A)
    }
}
