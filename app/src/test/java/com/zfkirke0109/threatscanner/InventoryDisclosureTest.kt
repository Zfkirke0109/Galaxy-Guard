package com.zfkirke0109.threatscanner

import android.app.AlertDialog
import android.os.Looper
import android.widget.Button
import android.widget.TextView
import com.zfkirke0109.threatscanner.packages.InventoryConsent
import com.zfkirke0109.threatscanner.packages.InventoryScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowAlertDialog
import org.robolectric.shadows.ShadowDialog

/**
 * Google Play treats the list of installed apps as personal and sensitive user data. An app that holds
 * QUERY_ALL_PACKAGES must show a prominent disclosure and have the user's consent before it reads that list, and
 * leaving the notice is not consent. Both channels ask before their first check of installed apps.
 */
@RunWith(RobolectricTestRunner::class)
class InventoryDisclosureTest {
    private val app get() = RuntimeEnvironment.getApplication()

    @Test
    fun theFirstCheckAsksBeforeReadingAnything() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        activity.findViewById<Button>(R.id.check_apps).performClick()
        idle()
        val notice = ShadowAlertDialog.getLatestAlertDialog()
        assertTrue(notice.isShowing)
        assertEquals("Check installed apps?", shadowOf(notice).title.toString())
        assertEquals(VISIBLE_APPS_NOTICE, shadowOf(notice).message.toString())
        assertEquals("Allow and check", notice.getButton(AlertDialog.BUTTON_POSITIVE).text.toString())
        assertEquals("Not now", notice.getButton(AlertDialog.BUTTON_NEGATIVE).text.toString())
        // No app is listed or read while the notice is open.
        assertEquals(activity.getString(R.string.apps_ready), activity.findViewById<TextView>(R.id.apps_status).text.toString())
        assertFalse(InventoryConsent.of(app).given)
    }

    @Test
    fun aQuickSecondTapOpensNoSecondNotice() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val check = activity.findViewById<Button>(R.id.check_apps)
        check.performClick()
        check.performClick()
        idle()
        assertEquals(1, ShadowDialog.getShownDialogs().count { it.isShowing })
    }

    @Test
    fun theNoticeNamesEveryAppWhenThisBuildSeesThemAll() {
        shadowOf(app).grantPermissions(InventoryScope.QUERY_ALL_PACKAGES)
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        activity.findViewById<Button>(R.id.check_apps).performClick()
        idle()
        assertEquals(ALL_APPS_NOTICE, shadowOf(ShadowAlertDialog.getLatestAlertDialog()).message.toString())
    }

    @Test
    fun decliningOrLeavingTheNoticeIsNotConsent() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val check = activity.findViewById<Button>(R.id.check_apps)
        check.performClick()
        idle()
        val declined = ShadowAlertDialog.getLatestAlertDialog()
        declined.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
        idle()
        assertFalse(declined.isShowing)
        // Back, or a tap outside the notice, cancels it.
        check.performClick()
        idle()
        val left = ShadowAlertDialog.getLatestAlertDialog()
        assertNotSame(declined, left)
        left.cancel()
        idle()
        assertFalse(left.isShowing)
        assertEquals(activity.getString(R.string.apps_ready), activity.findViewById<TextView>(R.id.apps_status).text.toString())
        assertFalse(InventoryConsent.of(app).given)
    }

    @Test
    fun allowingRecordsConsentAndStartsTheCheck() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        activity.findViewById<Button>(R.id.check_apps).performClick()
        idle()
        ShadowAlertDialog.getLatestAlertDialog().getButton(AlertDialog.BUTTON_POSITIVE).performClick()
        idle()
        assertTrue(InventoryConsent.of(app).given)
        awaitResult(activity.findViewById(R.id.apps_status))
    }

    @Test
    fun onceAllowedLaterChecksStartWithoutAsking() {
        InventoryConsent.of(app).give()
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        activity.findViewById<Button>(R.id.check_apps).performClick()
        idle()
        assertNull(ShadowAlertDialog.getLatestAlertDialog())
        awaitResult(activity.findViewById(R.id.apps_status))
    }

    @Test
    fun theNoticeClosesWithItsScreen() {
        val screen = Robolectric.buildActivity(MainActivity::class.java).setup()
        screen.get().findViewById<Button>(R.id.check_apps).performClick()
        idle()
        val notice = ShadowAlertDialog.getLatestAlertDialog()
        screen.pause().stop().destroy()
        idle()
        assertFalse(notice.isShowing)
        assertFalse(InventoryConsent.of(app).given)
    }

    private fun awaitResult(status: TextView) {
        val deadline = System.nanoTime() + 30_000_000_000
        while (!status.text.startsWith("Checked completely:") && System.nanoTime() < deadline) {
            Thread.sleep(20)
            idle()
        }
        assertTrue(status.text.toString(), status.text.startsWith("Checked completely:"))
    }

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()

    private companion object {
        const val VISIBLE_APPS_NOTICE = "To look for known malware, this app reads the list of apps installed for this user " +
            "that Android lets it see. For each app it reads the version, the time of its last update, the signing " +
            "certificates, the permissions the app requests, the services and receivers it declares, and its APK files. " +
            "It compares the SHA-256 digest of each APK file with the indicator data on this phone, and the rest with the " +
            "rules that come with this app. The update time only shows whether an app changed during the check." +
            "\n\nThe check runs only on this phone, and only when you start it. This app does not save, upload or share " +
            "the list of apps or the results."
        const val ALL_APPS_NOTICE = "To look for known malware, this app reads the list of every app installed for this " +
            "user. For each app it reads the version, the time of its last update, the signing certificates, the " +
            "permissions the app requests, the services and receivers it declares, and its APK files. It compares the " +
            "SHA-256 digest of each APK file with the indicator data on this phone, and the rest with the rules that come " +
            "with this app. The update time only shows whether an app changed during the check.\n\nThe check runs only on " +
            "this phone, and only when you start it. This app does not save, upload or share the list of apps or the " +
            "results."
    }
}
