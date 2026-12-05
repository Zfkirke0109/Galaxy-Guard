package com.zfkirke0109.threatscanner.packages

import android.content.Context
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** The user's consent to checks of installed apps: kept for this install, and asked again when the notice changes. */
@RunWith(RobolectricTestRunner::class)
class InventoryConsentTest {
    private val prefs get() = RuntimeEnvironment.getApplication().getSharedPreferences("consent-test", Context.MODE_PRIVATE)

    @Test
    fun consentIsKeptForThisInstall() {
        assertFalse(InventoryConsent.of(RuntimeEnvironment.getApplication()).given)
        InventoryConsent.of(RuntimeEnvironment.getApplication()).give()
        assertTrue(InventoryConsent.of(RuntimeEnvironment.getApplication()).given)
    }

    @Test
    fun aChangedNoticeAsksAgain() {
        InventoryConsent(prefs, notice = 1).give()
        assertTrue(InventoryConsent(prefs, notice = 1).given)
        assertFalse(InventoryConsent(prefs, notice = 2).given)
    }
}
