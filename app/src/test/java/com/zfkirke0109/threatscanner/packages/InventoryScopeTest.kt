package com.zfkirke0109.threatscanner.packages

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

/**
 * Issue 08: what a check of installed apps can cover. From Android 11, an app sees only some other apps unless it
 * holds QUERY_ALL_PACKAGES; before that, it sees every app of its user. Other profiles are never in scope.
 */
@RunWith(RobolectricTestRunner::class)
class InventoryScopeTest {
    @Test
    fun fromAndroid11OnlyBroadVisibilityCoversEveryApp() {
        assertTrue(InventoryScope.allAppsVisible(sdkInt = 28, queryAllPackages = false))
        assertTrue(InventoryScope.allAppsVisible(sdkInt = 29, queryAllPackages = false))
        assertFalse(InventoryScope.allAppsVisible(sdkInt = 30, queryAllPackages = false))
        assertFalse(InventoryScope.allAppsVisible(sdkInt = 37, queryAllPackages = false))
        assertTrue(InventoryScope.allAppsVisible(sdkInt = 37, queryAllPackages = true))
    }

    /**
     * The test runs in both channels, and Robolectric grants neither of them anything by itself. On a device the
     * inventory channel holds QUERY_ALL_PACKAGES from installation and the base channel never does (ChannelScopeTest
     * in each channel's device tests).
     */
    @Test
    fun theScopeFollowsWhatThisBuildHolds() {
        val context = RuntimeEnvironment.getApplication()
        shadowOf(context).denyPermissions(InventoryScope.QUERY_ALL_PACKAGES)
        assertEquals(InventoryScope(visible = 5, allApps = false), InventoryScope.of(context, 5))
        shadowOf(context).grantPermissions(InventoryScope.QUERY_ALL_PACKAGES)
        assertEquals(InventoryScope(visible = 5, allApps = true), InventoryScope.of(context, 5))
    }
}
