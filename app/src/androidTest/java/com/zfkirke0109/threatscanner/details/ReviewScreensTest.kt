package com.zfkirke0109.threatscanner.details

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.os.SystemClock
import android.provider.Settings
import android.view.KeyEvent
import android.widget.Button
import android.widget.Switch
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.details.ReviewFixture.preview
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 13.4: the details and report screens on a device, over the shared review fixture's results in memory, step by
 * step as `ReviewFixtureTest` takes them on the JVM. Key presses choose in the screens' dialog, as a user with a keyboard
 * would. App Info and the share sheet are other apps' screens: an activity monitor records the intents that would open
 * them and keeps either from opening.
 */
@RunWith(AndroidJUnit4::class)
class ReviewScreensTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext as ThreatScannerApp
    private val started = LinkedBlockingQueue<Intent>()

    /** Records each activity started; stops App Info and the share sheet before they open. */
    private val outside = object : Instrumentation.ActivityMonitor() {
        override fun onStartActivity(intent: Intent): Instrumentation.ActivityResult? {
            started += Intent(intent)
            return if (intent.action in BLOCKED) Instrumentation.ActivityResult(Activity.RESULT_CANCELED, null) else null
        }
    }

    @Before
    fun watch() {
        instrumentation.addMonitor(outside)
    }

    @After
    fun release() {
        instrumentation.removeMonitor(outside)
        instrumentation.runOnMainSync { app.details = null }
    }

    @Test
    fun aFolderScansFindingIsReportedAndSharedOnlyAsShown() {
        val details = ReviewFixture.folder()
        instrumentation.runOnMainSync { app.details = details }
        ActivityScenario.launch(DetailsActivity::class.java).use { scenario ->
            scenario.onActivity { ReviewFixture.checkDetails(it, details) }
            val reports = instrumentation.addMonitor(ReportActivity::class.java.name, null, false)
            try {
                started.clear()
                scenario.onActivity { it.findViewById<Button>(R.id.details_report).performClick() }
                choose(scenario, 0, of = 1)
                ReviewFixture.checkOpensReport(next())
                val report = checkNotNull(reports.waitForActivityWithTimeout(TIMEOUT_MS) as ReportActivity?) { "No report screen" }
                instrumentation.runOnMainSync { ReviewFixture.checkReport(report, names = false) }
                instrumentation.runOnMainSync { report.findViewById<Switch>(R.id.report_names).performClick() }
                instrumentation.runOnMainSync { ReviewFixture.checkReport(report, names = true) }
                var preview = ""
                started.clear()
                instrumentation.runOnMainSync {
                    preview = report.preview()
                    report.findViewById<Button>(R.id.report_share).performClick()
                }
                ReviewFixture.checkShare(next(), preview)
                instrumentation.runOnMainSync { report.finish() }
            } finally {
                instrumentation.removeMonitor(reports)
            }
            awaitFocus(scenario, focused = true)
            // Recreated, as turning the phone does: the screen keeps its result.
            scenario.recreate()
            instrumentation.runOnMainSync { assertSame(details, app.details) }
            scenario.onActivity { ReviewFixture.checkDetails(it, details) }
        }
        // Closing the screen released the result.
        instrumentation.runOnMainSync { assertNull(app.details) }
    }

    @Test
    fun appInfoOpensForTheSecondAppOfTheCheck() {
        val details = ReviewFixture.apps()
        instrumentation.runOnMainSync { app.details = details }
        ActivityScenario.launch(DetailsActivity::class.java).use { scenario ->
            scenario.onActivity { ReviewFixture.checkDetails(it, details) }
            started.clear()
            scenario.onActivity { it.findViewById<Button>(R.id.details_app_info).performClick() }
            choose(scenario, 1, of = ReviewFixture.APPS.size)
            ReviewFixture.checkAppInfo(next(), ReviewFixture.APPS[1])
        }
        instrumentation.runOnMainSync { assertNull(app.details) }
    }

    /**
     * Chooses item [index] of the [of] items in the dialog in front of the screen with key presses: up past the first item,
     * which the first press selects whether or not the screen was in touch mode, then down to the one wanted.
     */
    private fun choose(scenario: ActivityScenario<DetailsActivity>, index: Int, of: Int) {
        awaitFocus(scenario, focused = false)
        repeat(of) { instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_DPAD_UP) }
        repeat(index) { instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_DPAD_DOWN) }
        instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_DPAD_CENTER)
    }

    /** Waits until the screen's own window has the focus, or, when not [focused], until a dialog above it has taken it. */
    private fun awaitFocus(scenario: ActivityScenario<DetailsActivity>, focused: Boolean) {
        val deadline = SystemClock.uptimeMillis() + TIMEOUT_MS
        while (true) {
            var now = !focused
            scenario.onActivity { now = it.hasWindowFocus() }
            if (now == focused) return
            check(SystemClock.uptimeMillis() < deadline) { if (focused) "The screen never took the focus back" else "No dialog took the focus" }
            SystemClock.sleep(50)
        }
    }

    private fun next(): Intent = checkNotNull(started.poll(TIMEOUT_MS, TimeUnit.MILLISECONDS)) { "Nothing was started" }

    private companion object {
        const val TIMEOUT_MS = 10_000L
        val BLOCKED = setOf(Intent.ACTION_CHOOSER, Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
    }
}
