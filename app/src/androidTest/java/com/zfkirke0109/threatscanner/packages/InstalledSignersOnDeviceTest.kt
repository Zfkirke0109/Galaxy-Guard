package com.zfkirke0109.threatscanner.packages

import android.content.pm.PackageManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 09.3 on a device: a snapshot of an installed app carries the signers that Android verified, and each one is a
 * certificate that Android itself confirms for the package. Robolectric returns signers whatever a test asks for, so
 * only a device shows that the app asks for them. The app checks itself, signed with this build's key.
 */
@RunWith(AndroidJUnit4::class)
class InstalledSignersOnDeviceTest {
    @Test
    fun thisAppsSignersAreTheOnesAndroidConfirms() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val packages = context.packageManager
        val signers = InstalledArtifactSource(packages).snapshot(context.packageName)?.signers
        assertNotNull("Android reported no signers for ${context.packageName}", signers)
        assertEquals(SignerIdentity.Status.VERIFIED, signers!!.status)
        for (digest in signers.current.digests()) {
            assertTrue(digest, packages.hasSigningCertificate(context.packageName, bytes(digest), PackageManager.CERT_INPUT_SHA256))
        }
        assertFalse("a certificate that did not sign the app",
            packages.hasSigningCertificate(context.packageName, ByteArray(32), PackageManager.CERT_INPUT_SHA256))
    }

    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
