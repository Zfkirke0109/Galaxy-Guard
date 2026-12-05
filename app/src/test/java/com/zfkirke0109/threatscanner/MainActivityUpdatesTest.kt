package com.zfkirke0109.threatscanner

import android.os.Looper
import android.view.View
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf

/**
 * Issue 07.3 on the main screen: a build without an update repository names the data its scans use and says that
 * it does not update, with no update controls.
 */
@RunWith(RobolectricTestRunner::class)
class MainActivityUpdatesTest {
    @Test
    fun aBuildWithoutARepositoryShowsItsDataAndNoUpdateControls() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val status = activity.findViewById<TextView>(R.id.update_status)
        val deadline = System.nanoTime() + 30_000_000_000
        while (status.text.isNullOrEmpty() && System.nanoTime() < deadline) {
            Thread.sleep(20)
            shadowOf(Looper.getMainLooper()).idle()
        }
        val lines = status.text.lines()
        assertTrue(lines.toString(), lines.first().startsWith("Generation 1, data as of "))
        assertTrue(lines.toString(), lines[1].startsWith("echap: 3228 indicators, revision 426156175adc, source date "))
        assertEquals("Automatic updates are not available in this build. Scans use the bundled data.", lines.last())
        for (id in listOf(R.id.update_now, R.id.unmetered_only, R.id.update_warning)) {
            assertEquals(activity.resources.getResourceEntryName(id), View.GONE, activity.findViewById<View>(id).visibility)
        }
    }
}
