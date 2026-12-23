package com.zfkirke0109.threatscanner.details

import android.content.Intent
import android.os.Looper
import android.view.KeyEvent
import android.view.View
import android.view.accessibility.AccessibilityManager
import android.widget.AdapterView
import android.widget.Button
import android.widget.ListView
import android.widget.TextView
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.MainActivity
import com.zfkirke0109.threatscanner.R
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.GraphicsMode

/**
 * Issue 14.3: the third-party licenses and the privacy policy, each opened from the main screen and shown whole, as the
 * repository holds them. A line that starts with "#" there is a heading here, also to a screen reader. The texts can be
 * read and scrolled, and nothing in them can be tapped.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class NoticesActivityTest {
    private val app get() = RuntimeEnvironment.getApplication()

    private fun document(privacy: Boolean): String = File(System.getProperty("user.dir")!!)
        .resolveSibling(if (privacy) "docs/Privacy_Policy.md" else "third_party/NOTICES.txt").readText()

    private fun open(privacy: Boolean): NoticesActivity =
        Robolectric.buildActivity(NoticesActivity::class.java, Intent().putExtra(NoticesActivity.PRIVACY, privacy)).setup().get()

    private val NoticesActivity.list get() = findViewById<ListView>(R.id.notices)

    /** A row's text, whether it is a heading to a screen reader, and whether it looks like one. */
    private fun look(row: TextView) = Triple(row.text.toString(), row.isAccessibilityHeading, row.typeface?.isBold == true)

    /** Every row in order, each built over an earlier row of its kind, as the list does while it scrolls. */
    private fun <T> ListView.eachRow(read: (TextView) -> T): List<T> {
        val used = HashMap<Int, View>()
        return (0 until adapter.count).map { position ->
            val row = adapter.getView(position, used[adapter.getItemViewType(position)], this)
            used[adapter.getItemViewType(position)] = row
            read(row as TextView)
        }
    }

    @Test
    fun eachDocumentIsShownWholeWithItsHeadings() {
        for (privacy in listOf(false, true)) {
            val lines = document(privacy).lines().filter { it.isNotBlank() }
            val headings = lines.filter { it.startsWith("#") }
            assertTrue("$headings", headings.size > 3 && headings.first().startsWith("# "))
            assertTrue("$headings", headings.drop(1).all { it.startsWith("## ") })
            val list = open(privacy).list
            assertEquals(
                lines.map { it.removePrefix("# ").removePrefix("## ") },
                list.eachRow { it.text.toString() }.flatMap { it.lines() }.filter { it.isNotBlank() },
            )
            assertTrue("a paragraph is one row", list.eachRow { it.text.toString() }.any { it.lines().size > 1 })
            val shown = list.eachRow(::look)
            for ((what, marked) in listOf("heading" to shown.filter { it.second }, "bold" to shown.filter { it.third })) {
                assertEquals(what, headings.map { it.trimStart('#', ' ') }, marked.map { it.first })
            }
        }
    }

    @Test
    fun theMainScreenOpensEachUnderItsName() {
        val main = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        for ((button, first) in listOf(R.id.licenses to "Third-party licenses", R.id.privacy to "Privacy policy of Android Threat Scanner")) {
            main.findViewById<Button>(button).performClick()
            val screen = Robolectric.buildActivity(NoticesActivity::class.java, shadowOf(main).nextStartedActivity).setup().get()
            assertEquals(first, screen.list.eachRow { it.text.toString() }.first())
            assertEquals(main.findViewById<Button>(button).text.toString(), screen.title.toString())
        }
    }

    /**
     * Up to Android 12, a list tells a screen reader that a row which cannot be chosen is disabled, unless the row has an
     * accessibility delegate of its own, and it takes that delegate from a row that it uses again. This test runs on
     * Android 17's framework, which tells a screen reader no such thing but still takes the delegate, so it also asks for
     * the delegate; on a device, NoticesOnDeviceTest asks what a screen reader is told.
     */
    @Test
    fun aRowIsTextToAScreenReader() {
        shadowOf(app.getSystemService(AccessibilityManager::class.java)).setEnabled(true)
        for (privacy in listOf(false, true)) {
            val list = open(privacy).list
            val rows = HashSet<View>()
            do {
                for (row in (0 until list.childCount).map(list::getChildAt)) {
                    val info = row.createAccessibilityNodeInfo()
                    assertFalse("${info.text}", info.isClickable)
                    assertTrue("${info.text}", info.isEnabled)
                    assertEquals("${info.text}", row.isAccessibilityHeading, info.isHeading)
                    assertEquals("${info.text}", View.AccessibilityDelegate::class.java, row.accessibilityDelegate?.javaClass)
                    rows += row
                }
                val more = list.canScrollList(1)
                list.scrollListBy(list.height)
            } while (more)
            assertEquals(list.count - 1, list.lastVisiblePosition)
            assertTrue("${rows.size} rows for ${list.count} paragraphs", rows.size < list.count)
        }
    }

    /** The list uses the rows that leave the screen again, each for a paragraph of its kind. No row is ever selected. */
    @Test
    fun theArrowKeyScrollsThroughTheWholeText() {
        // The first key press takes a phone out of touch mode, and only then does a list select rows.
        InstrumentationRegistry.getInstrumentation().setInTouchMode(false)
        for (privacy in listOf(false, true)) {
            val list = open(privacy).list
            assertFalse(list.isInTouchMode)
            assertTrue(list.requestFocus())
            val seen = sortedMapOf<Int, Triple<String, Boolean, Boolean>>()
            do {
                for (i in 0 until list.childCount) seen[list.firstVisiblePosition + i] = look(list.getChildAt(i) as TextView)
                val before = list.firstVisiblePosition to list.getChildAt(0).top
                list.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_DOWN))
                shadowOf(Looper.getMainLooper()).idle()
                assertEquals(AdapterView.INVALID_POSITION, list.selectedItemPosition)
            } while (before != list.firstVisiblePosition to list.getChildAt(0).top)
            assertEquals(list.eachRow(::look), seen.values.toList())
        }
    }
}
