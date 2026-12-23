package com.zfkirke0109.threatscanner.details

import android.content.Intent
import android.widget.Button
import android.widget.Switch
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.details.ReviewFixture.preview
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowAlertDialog

/**
 * Issue 13.4: the shared review fixture through the details and report screens on the JVM, step by step as
 * `ReviewScreensTest` takes them on a device, where key presses choose in the dialog instead of Robolectric.
 */
@RunWith(RobolectricTestRunner::class)
class ReviewFixtureTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp

    @Test
    fun aFolderScansFindingIsReportedAndSharedOnlyAsShown() {
        val details = ReviewFixture.folder()
        app.details = details
        val controller = Robolectric.buildActivity(DetailsActivity::class.java).setup()
        val screen = controller.get()
        ReviewFixture.checkDetails(screen, details)
        screen.findViewById<Button>(R.id.details_report).performClick()
        shadowOf(ShadowAlertDialog.getLatestAlertDialog()).clickOnItem(0)
        val opened = shadowOf(screen).nextStartedActivity
        ReviewFixture.checkOpensReport(opened)
        val report = Robolectric.buildActivity(ReportActivity::class.java, Intent(opened)).setup().get()
        ReviewFixture.checkReport(report, names = false)
        report.findViewById<Switch>(R.id.report_names).performClick()
        ReviewFixture.checkReport(report, names = true)
        report.findViewById<Button>(R.id.report_share).performClick()
        ReviewFixture.checkShare(shadowOf(report).nextStartedActivity, report.preview())
        // Turning the phone keeps the result; closing the screen releases it.
        controller.recreate()
        assertSame(details, app.details)
        ReviewFixture.checkDetails(controller.get(), details)
        controller.get().finish()
        controller.pause().stop().destroy()
        assertNull(app.details)
    }

    @Test
    fun appInfoOpensForTheSecondAppOfTheCheck() {
        val details = ReviewFixture.apps()
        app.details = details
        val controller = Robolectric.buildActivity(DetailsActivity::class.java).setup()
        val screen = controller.get()
        ReviewFixture.checkDetails(screen, details)
        screen.findViewById<Button>(R.id.details_app_info).performClick()
        shadowOf(ShadowAlertDialog.getLatestAlertDialog()).clickOnItem(1)
        ReviewFixture.checkAppInfo(shadowOf(screen).nextStartedActivity, ReviewFixture.APPS[1])
        screen.finish()
        controller.pause().stop().destroy()
        assertNull(app.details)
    }
}
