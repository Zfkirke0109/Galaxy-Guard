package com.zfkirke0109.threatscanner.updates

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.update.TufBridge
import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

/** The packaged TUF bridge loads for this device's ABI, and its JNI calls and typed failures work. */
@RunWith(AndroidJUnit4::class)
class TufBridgeOnDeviceTest {
    @Test
    fun thePackagedBridgeLoadsAndAnswers() {
        System.loadLibrary("tuf_bridge")
        val datastore = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "tuf-on-device-test")
        datastore.deleteRecursively()
        datastore.mkdirs()
        // Nothing is trusted yet, so no role has an expiry.
        assertArrayEquals(arrayOfNulls<String>(4), TufBridge.trustedExpiry(datastore.path))
        // A plain-http repository is refused before any download.
        val refused = assertThrows(TufBridge.TufException::class.java) {
            TufBridge.refreshAndFetch(
                ByteArray(0), datastore.path, "http://repository.invalid/metadata/", "https://repository.invalid/targets/",
                emptyArray(), 1, TufBridge.Fetcher { _, _ -> throw AssertionError("nothing may be fetched") },
            )
        }
        assertEquals("invalid_argument", refused.kind())
    }
}
