package com.zfkirke0109.threatscanner

import android.content.Intent
import android.graphics.Rect
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.ListView
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.zfkirke0109.threatscanner.details.Details
import com.zfkirke0109.threatscanner.details.DetailsActivity
import com.zfkirke0109.threatscanner.details.NoticesActivity
import com.zfkirke0109.threatscanner.details.ReportActivity
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Since Android 15 every screen of an app that targets it reaches under the system bars. On each screen of this app,
 * nothing in view stands under the bars or a display cutout, at the top of the page or at its end. The phone is held
 * sideways, so that each page is taller than the screen.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w640dp-h360dp-land")
class SystemBarsTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp
    private val bars = WindowInsetsCompat.Builder()
        .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, 50, 0, 0))
        .setInsets(WindowInsetsCompat.Type.navigationBars(), Insets.of(0, 0, 0, 60))
        .setInsets(WindowInsetsCompat.Type.displayCutout(), Insets.of(70, 0, 40, 0))
        .build()

    /** A synthetic finding, so that the details and the report have something to show. No real file has the digest. */
    private val folder = Details.Folder(FolderResult(
        "Download",
        FolderReport.of(
            listOf(FolderReport.Document(listOf("first.txt"), ScanReport.complete(
                Verdict.REVIEW, "1".repeat(64), 10, DatabaseIdentity("lab", "1", "2026-10-20T19:19:33Z", 1, 1),
                listOf(Evidence("lab", "lab-14:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)), emptySet(), 1L,
            ), null, null, false)),
            emptyList(),
        ),
        null,
    ))

    /** The parts of the window that each text and control in [view] takes up. */
    private fun inView(view: View): List<Rect> = when {
        view is ViewGroup -> (0 until view.childCount).flatMap { inView(view.getChildAt(it)) }
        else -> listOfNotNull(Rect().takeIf { view.isShown && view.getGlobalVisibleRect(it) })
    }

    @Test
    fun nothingInViewStandsUnderTheBarsOrACutout() {
        app.details = folder
        val problems = ArrayList<String>()
        for ((screen, page) in listOf(
            MainActivity::class to R.id.root,
            DetailsActivity::class to R.id.details_root,
            ReportActivity::class to R.id.report_root,
            NoticesActivity::class to R.id.notices,
        )) {
            val activity = Robolectric.buildActivity(screen.java, Intent().putExtra(ReportActivity.FINDING, 0)).setup().get()
            val window = activity.window.decorView
            ViewCompat.dispatchApplyWindowInsets(window, bars)
            shadowOf(Looper.getMainLooper()).idle()
            val safe = Rect(70, 50, window.width - 40, window.height - 60)
            val scrolling = activity.findViewById<View>(page)
            for (place in listOf("top", "end")) {
                val here = "${screen.simpleName}, $place"
                val parts = inView(activity.findViewById(android.R.id.content))
                assertTrue("$here: only ${parts.size} in view", parts.size > 1)
                problems += parts.filterNot(safe::contains).map { "$here: $it is not inside $safe" }
                assertEquals(here, place == "top", scrolling.canScrollVertically(1))
                if (scrolling is ListView) scrolling.setSelection(scrolling.count - 1) else scrolling.scrollTo(0, Int.MAX_VALUE / 2)
                shadowOf(Looper.getMainLooper()).idle()
            }
        }
        assertEquals("", problems.joinToString("\n"))
    }
}
