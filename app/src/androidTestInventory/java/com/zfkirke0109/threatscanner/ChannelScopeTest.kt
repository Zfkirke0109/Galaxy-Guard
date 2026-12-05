package com.zfkirke0109.threatscanner

import android.content.pm.PackageManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.packages.InventoryScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 08.3 on a device: QUERY_ALL_PACKAGES has the normal protection level, so the inventory channel holds it from
 * installation and a check of installed apps covers every app of this user.
 */
@RunWith(AndroidJUnit4::class)
class ChannelScopeTest {
    @Test
    fun theInventoryChannelCoversEveryAppOfItsUser() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals(PackageManager.PERMISSION_GRANTED, context.checkSelfPermission(InventoryScope.QUERY_ALL_PACKAGES))
        assertTrue(InventoryScope.of(context, 0).allApps)
    }
}
