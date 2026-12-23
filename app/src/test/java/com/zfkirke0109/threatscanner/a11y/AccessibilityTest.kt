package com.zfkirke0109.threatscanner.a11y

import android.app.Activity
import android.content.Intent
import android.os.Looper
import android.provider.DocumentsContract
import android.view.View
import android.widget.Button
import android.widget.TextView
import com.zfkirke0109.threatscanner.MainActivity
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.details.Details
import com.zfkirke0109.threatscanner.details.DetailsActivity
import com.zfkirke0109.threatscanner.details.NoticesActivity
import com.zfkirke0109.threatscanner.details.ReportActivity
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FakeTreeProvider
import com.zfkirke0109.threatscanner.files.FolderResult
import com.zfkirke0109.threatscanner.packages.InventoryResult
import com.zfkirke0109.threatscanner.packages.InventoryScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowAlertDialog

/**
 * Issue 13.2: Google's Accessibility Test Framework checks every screen on the JVM. The main screen is checked as it
 * opens, with a result, and with every element it can show; also the notice before installed apps are checked, the
 * details screen for a folder and for installed apps with its App Info choice, the report screen, the third-party
 * licenses and the privacy policy. Each is checked in the light and dark themes at 100% and 200% font scale on a screen
 * 360 dp wide, and at 100% on one 900 dp wide, each tall enough to show the page whole, except for the licenses, of
 * which it shows the beginning. Contrast is measured on a capture drawn by Robolectric's native graphics. Any error or
 * warning fails the test.
 * TalkBack, rotation and split-screen remain device steps.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h4000dp")
class AccessibilityTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val rule = Evidence("lab", "lab-13:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)

    /**
     * The looks every screen is checked in: a phone 360 dp wide in each theme at 100% and 200% font scale, and a screen
     * 900 dp wide, as a phone held sideways or an unfolded foldable is, where short text fits on one line.
     */
    private enum class Look(val night: Boolean, val fontScale: Float, val widthDp: Int) {
        LIGHT(false, 1f, 360),
        LIGHT_200_PERCENT(false, 2f, 360),
        DARK(true, 1f, 360),
        DARK_200_PERCENT(true, 2f, 360),
        LIGHT_WIDE(false, 1f, 900),
        DARK_WIDE(true, 1f, 900),
        ;

        fun apply() {
            RuntimeEnvironment.setQualifiers("+w${widthDp}dp-h4000dp-" + if (night) "night" else "notnight")
            RuntimeEnvironment.setFontScale(fontScale)
        }
    }

    @Before
    fun register() {
        val provider = FakeTreeProvider.register(AUTHORITY)
        provider.folder("root", "Pick")
        provider.document("d1", "self-test.txt", "root", bytes = MARKER)
    }

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)

    private fun report(verdict: Verdict, digest: String) = ScanReport.complete(verdict, digest, 10, db, listOf(rule), emptySet(), 1L)

    private val folder = Details.Folder(FolderResult(
        "Download",
        FolderReport.of(
            listOf(
                FolderReport.Document(listOf("sub", "first.txt"), report(Verdict.REVIEW, hex(1)), null, null, false),
                FolderReport.Document(listOf("cloud.txt"), null, FolderEvent.NOT_LOCAL, null, false),
            ),
            emptyList(),
        ),
        null,
    ))

    private val apps = Details.Apps(InventoryResult(
        InventoryScope(visible = 2, allApps = true),
        listOf(
            PackageReport.of(PackageSnapshot("org.example.found", 7, 1_000, "/data/app/found/base.apk", emptyList(), null),
                listOf(report(Verdict.REVIEW, hex(2)))),
            PackageReport.incomplete("org.example.moving", Reason.CHANGED),
        ),
        null,
        db,
        1L,
    ))

    /** Checks the window [open] gives in each look, and fails listing every problem found in any of them. */
    private fun inEachLook(open: () -> View) {
        val problems = Look.entries.flatMap { look ->
            look.apply()
            AccessibilityChecks.problems(open()).map { "$look: $it" }
        }
        assertEquals("", problems.joinToString("\n"))
    }

    private fun main(): MainActivity = Robolectric.buildActivity(MainActivity::class.java).setup().get()

    @Test
    fun theMainScreenAsItOpens() = inEachLook { main().window.decorView }

    @Test
    fun theMainScreenWithAResult() = inEachLook {
        val screen = main()
        screen.findViewById<Button>(R.id.pick).performClick()
        val started = shadowOf(screen).nextStartedActivityForResult
        shadowOf(screen).receiveResult(started.intent, Activity.RESULT_OK,
            Intent().setData(DocumentsContract.buildDocumentUri(AUTHORITY, "d1")))
        val status = screen.findViewById<TextView>(R.id.status)
        val deadline = System.nanoTime() + 30_000_000_000
        do {
            shadowOf(Looper.getMainLooper()).idle()
            if (status.text.startsWith("Harmless project self-test marker recognized.")) break
            Thread.sleep(20)
        } while (System.nanoTime() < deadline)
        assertTrue(status.text.toString(), status.text.startsWith("Harmless project self-test marker recognized."))
        assertEquals(View.VISIBLE, screen.findViewById<View>(R.id.file_details).visibility)
        screen.window.decorView
    }

    /**
     * Every element the main screen can show at once. Each status line has the shortest text it can have: the file
     * scan's before a pick, the folder scan's and the app check's as each starts listing, and the update status of a
     * build that does not update and whose database could not be opened.
     */
    @Test
    fun theMainScreenWithEveryElementShown() = inEachLook {
        val screen = main()
        val shown = listOf(R.id.cancel, R.id.file_details, R.id.stop_folder, R.id.folder_details, R.id.stop_apps,
            R.id.apps_details, R.id.update_warning, R.id.update_now, R.id.unmetered_only)
        for (id in shown) screen.findViewById<View>(id).visibility = View.VISIBLE
        screen.findViewById<TextView>(R.id.status).setText(R.string.ready)
        screen.findViewById<TextView>(R.id.folder_status).setText(R.string.folder_listing_start)
        screen.findViewById<TextView>(R.id.apps_status).setText(R.string.apps_listing)
        screen.findViewById<TextView>(R.id.update_status).text =
            screen.getString(R.string.data_unavailable) + "\n" + screen.getString(R.string.updates_unavailable)
        screen.findViewById<TextView>(R.id.update_warning).setText(R.string.stale_warning)
        screen.window.decorView
    }

    @Test
    fun theNoticeBeforeInstalledAppsAreChecked() = inEachLook {
        main().findViewById<Button>(R.id.check_apps).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        ShadowAlertDialog.getLatestAlertDialog().window!!.decorView
    }

    @Test
    fun theDetailsScreenForAFolder() = inEachLook {
        app.details = folder
        Robolectric.buildActivity(DetailsActivity::class.java).setup().get().window.decorView
    }

    @Test
    fun theDetailsScreenForInstalledApps() = inEachLook {
        app.details = apps
        Robolectric.buildActivity(DetailsActivity::class.java).setup().get().window.decorView
    }

    @Test
    fun theChoiceOfAppForAppInfo() = inEachLook {
        app.details = apps
        val screen = Robolectric.buildActivity(DetailsActivity::class.java).setup().get()
        screen.findViewById<Button>(R.id.details_app_info).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        ShadowAlertDialog.getLatestAlertDialog().window!!.decorView
    }

    @Test
    fun theReportScreen() = inEachLook {
        app.details = folder
        val intent = Intent(app, ReportActivity::class.java).putExtra(ReportActivity.FINDING, 0)
        Robolectric.buildActivity(ReportActivity::class.java, intent).setup().get().window.decorView
    }

    @Test
    fun theThirdPartyLicenses() = inEachLook { notices(privacy = false) }

    @Test
    fun thePrivacyPolicy() = inEachLook { notices(privacy = true) }

    private fun notices(privacy: Boolean): View {
        val intent = Intent(app, NoticesActivity::class.java).putExtra(NoticesActivity.PRIVACY, privacy)
        return Robolectric.buildActivity(NoticesActivity::class.java, intent).setup().get().window.decorView
    }

    private companion object {
        const val AUTHORITY = "com.zfkirke0109.threatscanner.test.a11y"
        val MARKER = "Android Threat Scanner benign self-test v1\n".toByteArray()
    }
}
