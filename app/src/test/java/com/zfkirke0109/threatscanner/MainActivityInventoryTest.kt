package com.zfkirke0109.threatscanner

import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.TextView
import com.zfkirke0109.threatscanner.packages.InventoryConsent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

/** Issue 08 on the main screen: "Check installed apps" runs one check and shows its result with its scope. */
@RunWith(RobolectricTestRunner::class)
class MainActivityInventoryTest {
    @Test
    fun checkingInstalledAppsShowsTheResultAndItsScope() {
        // InventoryDisclosureTest covers the notice before the first check.
        InventoryConsent.of(RuntimeEnvironment.getApplication()).give()
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val status = activity.findViewById<TextView>(R.id.apps_status)
        val check = activity.findViewById<Button>(R.id.check_apps)
        val stop = activity.findViewById<Button>(R.id.stop_apps)
        assertEquals(activity.getString(R.string.apps_ready), status.text.toString())
        assertEquals(View.GONE, stop.visibility)

        check.performClick()
        shadowOf(Looper.getMainLooper()).idle()
        val deadline = System.nanoTime() + 30_000_000_000
        while (!status.text.startsWith("Checked completely:") && System.nanoTime() < deadline) {
            Thread.sleep(20)
            shadowOf(Looper.getMainLooper()).idle()
        }
        val lines = status.text.lines()
        assertTrue(lines.toString(), lines.first().startsWith("Checked completely:"))
        // Robolectric grants no permission, so on Android 17 either channel sees only some apps here, and says so.
        assertTrue(lines.toString(), lines.any { it.startsWith("In scope: only the ") })
        assertEquals(activity.getString(R.string.apps_scope_profiles), lines.last())
        assertTrue(check.isEnabled)
        assertEquals(View.GONE, stop.visibility)
    }
}
