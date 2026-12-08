package com.zfkirke0109.threatscanner.a11y

import android.app.Activity
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Looper
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.widget.Button
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Issue 13.2: the checks find what they are meant to find, so that a screen passing them means something. Each case
 * builds one window with one known problem: text too pale for the window behind it, a button too small to touch, two
 * buttons with the same label, an image button without a label, and a page taller than its window. A window with none
 * of them passes. Text lower on the screen is measured where it is: dark text there passes and pale text there is found.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h4000dp")
class AccessibilityChecksTest {
    /** A window holding [content], drawn on white by the window itself rather than by any view. */
    private fun window(content: (Activity) -> View): View {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        activity.window.setBackgroundDrawable(ColorDrawable(Color.WHITE))
        activity.setContentView(content(activity))
        return activity.window.decorView
    }

    private fun Activity.dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun Activity.column(vararg views: View) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(24), dp(24), dp(24), dp(24))
        for (view in views) addView(view)
    }

    private fun Activity.text(color: Int) = TextView(this).apply {
        text = "A line of text to read."
        textSize = 17f
        setTextColor(color)
    }

    private fun Activity.button(heightDp: Int) = Button(this).apply {
        text = "Check a file"
        setTextColor(Color.BLACK)
        minHeight = 0
        minimumHeight = 0
        layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, dp(heightDp))
    }

    private fun assertFound(window: View, check: String) {
        val problems = AccessibilityChecks.problems(window)
        assertTrue("Expected $check among: $problems", problems.any { it.contains(check) })
    }

    @Test
    fun aWindowWithoutProblemsPasses() {
        val window = window { it.column(it.text(Color.BLACK), it.button(48)) }
        assertEquals(emptyList<String>(), AccessibilityChecks.problems(window))
    }

    @Test
    fun textTooPaleForTheWindowBehindItIsFound() {
        assertFound(window { it.column(it.text(0xFFBBBBBB.toInt())) }, "TextContrastCheck")
    }

    @Test
    fun aButtonTooSmallToTouchIsFound() {
        assertFound(window { it.column(it.text(Color.BLACK), it.button(24)) }, "TouchTargetSizeCheck")
    }

    /** A warning counts as much as an error: two buttons that say the same are told apart only by where they are. */
    @Test
    fun twoButtonsWithTheSameLabelAreFound() {
        assertFound(window { it.column(it.button(48), it.button(48)) }, "WARNING DuplicateSpeakableTextCheck")
    }

    @Test
    fun anImageButtonWithoutALabelIsFound() {
        assertFound(window {
            it.column(ImageButton(it).apply {
                setImageDrawable(ColorDrawable(Color.BLACK))
                layoutParams = LinearLayout.LayoutParams(it.dp(48), it.dp(48))
            })
        }, "SpeakableTextPresentCheck")
    }

    /**
     * A view lower on the screen, on white of its own. Robolectric puts every window at the top of the screen, so only a
     * view below it shows that the capture draws what is checked where it is.
     */
    private fun lowerOnTheScreen(color: Int): View {
        lateinit var lower: View
        window {
            lower = LinearLayout(it).apply {
                setBackgroundColor(Color.WHITE)
                addView(it.text(color))
            }
            it.column(View(it).apply { layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, it.dp(600)) }, lower)
        }
        shadowOf(Looper.getMainLooper()).idle()
        val at = IntArray(2).also { lower.getLocationOnScreen(it) }
        assertTrue("The view is at ${at.toList()}", at[1] > 0)
        return lower
    }

    @Test
    fun darkTextLowerOnTheScreenPasses() {
        assertEquals(emptyList<String>(), AccessibilityChecks.problems(lowerOnTheScreen(Color.BLACK)))
    }

    @Test
    fun paleTextLowerOnTheScreenIsFound() {
        assertFound(lowerOnTheScreen(0xFFBBBBBB.toInt()), "TextContrastCheck")
    }

    @Test
    fun aPageTallerThanItsWindowIsFound() {
        val window = window {
            ScrollView(it).apply { addView(it.column(it.text(Color.BLACK)).apply { minimumHeight = it.dp(5_000) }) }
        }
        assertFound(window, "PAGE")
    }
}
