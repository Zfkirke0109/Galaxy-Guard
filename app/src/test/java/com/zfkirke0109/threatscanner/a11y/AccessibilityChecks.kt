package com.zfkirke0109.threatscanner.a11y

import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.ScrollView
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckPreset
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResult.AccessibilityCheckResultType
import com.google.android.apps.common.testing.accessibility.framework.Parameters
import com.google.android.apps.common.testing.accessibility.framework.uielement.AccessibilityHierarchyAndroid
import com.google.android.apps.common.testing.accessibility.framework.utils.contrast.BitmapImage
import java.util.Locale
import org.robolectric.Shadows.shadowOf

/**
 * Issue 13.2: runs every check in the latest preset of Google's Accessibility Test Framework on one window. The checks
 * get a capture of the window as Robolectric's native graphics draw it, so contrast is measured on pixels. The result
 * lists each error and warning as a line naming the check, the element and the message; an empty list means the window
 * passed.
 *
 * The checks skip whatever is not on screen, so a page taller than its window is itself a problem here: the tests give
 * the screen enough height for each page to fit whole.
 */
object AccessibilityChecks {
    private val checks = AccessibilityCheckPreset.getAccessibilityHierarchyChecksForPreset(AccessibilityCheckPreset.LATEST)

    fun problems(window: View): List<String> {
        shadowOf(Looper.getMainLooper()).idle()
        val parameters = Parameters()
        parameters.putScreenCapture(BitmapImage(capture(window)))
        val hierarchy = AccessibilityHierarchyAndroid.newBuilder(window).build()
        val found = checks.flatMap { it.runCheckOnHierarchy(hierarchy, null, parameters) }
            .filter { it.type == AccessibilityCheckResultType.ERROR || it.type == AccessibilityCheckResultType.WARNING }
            .map { result ->
                val element = result.element
                val name = element?.resourceName?.substringAfter(":id/") ?: element?.className ?: "the window"
                "${result.type} ${result.sourceCheckClass.simpleName} on $name: ${result.getMessage(Locale.ENGLISH)}"
            }
        return cutOff(window) + found
    }

    /** The window drawn at its place on the screen, in a capture the size of the screen. */
    private fun capture(window: View): Bitmap {
        val metrics = window.resources.displayMetrics
        val bitmap = Bitmap.createBitmap(metrics.widthPixels, metrics.heightPixels, Bitmap.Config.ARGB_8888)
        val at = IntArray(2)
        window.getLocationOnScreen(at)
        val canvas = Canvas(bitmap)
        canvas.translate(at[0].toFloat(), at[1].toFloat())
        window.draw(canvas)
        return bitmap
    }

    /** Each scrolling page in [view] whose content is taller than the page, which the checks would see only in part. */
    private fun cutOff(view: View): List<String> {
        val own = if (view is ScrollView && view.childCount == 1 && view.getChildAt(0).height > view.height) {
            val name = if (view.id == View.NO_ID) "a page" else view.resources.getResourceEntryName(view.id)
            listOf("PAGE $name is ${view.getChildAt(0).height} px tall in a window of ${view.height} px: only part was checked")
        } else {
            emptyList()
        }
        val children = if (view is ViewGroup) (0 until view.childCount).flatMap { cutOff(view.getChildAt(it)) } else emptyList()
        return own + children
    }
}
