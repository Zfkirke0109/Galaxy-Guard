package com.zfkirke0109.threatscanner.details

import android.app.UiAutomation
import android.os.SystemClock
import android.view.accessibility.AccessibilityManager
import android.widget.Button
import android.widget.ListView
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.MainActivity
import com.zfkirke0109.threatscanner.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 14.3: on a device, the third-party licenses and the privacy policy open from the main screen and scroll to their
 * last line, and a screen reader is told that their rows are text: neither disabled nor something to tap.
 */
@RunWith(AndroidJUnit4::class)
class NoticesOnDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    /** Android describes rows to a screen reader only while one is connected. This connection leaves the user's own as they are. */
    @Before
    fun connectAsAScreenReader() {
        instrumentation.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)
        val manager = instrumentation.targetContext.getSystemService(AccessibilityManager::class.java)
        val deadline = SystemClock.uptimeMillis() + TIMEOUT_MS
        while (!manager.isEnabled && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(50)
        assertTrue("no accessibility service is connected", manager.isEnabled)
    }

    @Test
    fun eachDocumentOpensFromTheMainScreenAndScrollsToItsEnd() {
        for ((button, asset) in listOf(R.id.licenses to "NOTICES.txt", R.id.privacy to "PRIVACY.txt")) {
            val lines = instrumentation.targetContext.assets.open("notices/$asset").bufferedReader().use { it.readLines() }
            ActivityScenario.launch(MainActivity::class.java).use { main ->
                val screens = instrumentation.addMonitor(NoticesActivity::class.java.name, null, false)
                try {
                    main.onActivity { it.findViewById<Button>(button).performClick() }
                    val screen = checkNotNull(screens.waitForActivityWithTimeout(TIMEOUT_MS)) { "$asset did not open" }
                    instrumentation.waitForIdleSync() // Android names a screen once it is created, before it lays it out.
                    lateinit var list: ListView
                    instrumentation.runOnMainSync {
                        list = screen.findViewById(R.id.notices)
                        assertEquals(lines.first().removePrefix("# "), (list.getChildAt(0) as TextView).text.toString())
                        // Without touch mode, setSelection passes over rows that cannot be chosen, and none here can.
                        while (list.canScrollList(1)) {
                            list.checkRows()
                            list.scrollListBy(list.height)
                        }
                    }
                    instrumentation.waitForIdleSync()
                    instrumentation.runOnMainSync {
                        assertEquals(list.count - 1, list.lastVisiblePosition)
                        list.checkRows()
                        val last = list.getChildAt(list.childCount - 1) as TextView
                        assertEquals(lines.last { it.isNotBlank() }, last.text.lines().last())
                        screen.finish()
                    }
                } finally {
                    instrumentation.removeMonitor(screens)
                }
            }
        }
    }

    /** What a screen reader is told about the rows in view. */
    private fun ListView.checkRows() {
        for (i in 0 until childCount) {
            val row = getChildAt(i)
            val info = row.createAccessibilityNodeInfo()
            assertTrue("disabled: ${info.text}", info.isEnabled)
            assertFalse("to tap: ${info.text}", info.isClickable)
            assertEquals("a heading: ${info.text}", row.isAccessibilityHeading, info.isHeading)
        }
    }

    private companion object {
        const val TIMEOUT_MS = 10_000L
    }
}
