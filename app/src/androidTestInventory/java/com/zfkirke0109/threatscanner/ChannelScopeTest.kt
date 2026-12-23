package com.zfkirke0109.threatscanner

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.packages.InventoryScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 08.3 on a device: a check of installed apps in the inventory channel covers every app of this user. Android 11
 * brought QUERY_ALL_PACKAGES, which has the normal protection level, so from then on the channel holds it from
 * installation. Before that Android does not know the permission, and shows every app without it.
 */
@RunWith(AndroidJUnit4::class)
class ChannelScopeTest {
    @Test
    fun theInventoryChannelCoversEveryAppOfItsUser() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val known = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
        assertEquals(
            if (known) PackageManager.PERMISSION_GRANTED else PackageManager.PERMISSION_DENIED,
            context.checkSelfPermission(InventoryScope.QUERY_ALL_PACKAGES),
        )
        assertTrue(InventoryScope.of(context, 0).allApps)
    }
}
