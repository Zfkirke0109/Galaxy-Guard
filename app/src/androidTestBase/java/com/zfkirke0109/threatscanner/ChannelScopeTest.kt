package com.zfkirke0109.threatscanner

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.packages.InventoryScope
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 08.3 on a device: the base channel never holds QUERY_ALL_PACKAGES, so from Android 11 a check of installed
 * apps covers only the apps that Android shows it, and says so.
 */
@RunWith(AndroidJUnit4::class)
class ChannelScopeTest {
    @Test
    fun theBaseChannelCoversOnlyTheAppsAndroidShowsIt() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals(PackageManager.PERMISSION_DENIED, context.checkSelfPermission(InventoryScope.QUERY_ALL_PACKAGES))
        assertEquals(Build.VERSION.SDK_INT < Build.VERSION_CODES.R, InventoryScope.of(context, 0).allApps)
    }
}
