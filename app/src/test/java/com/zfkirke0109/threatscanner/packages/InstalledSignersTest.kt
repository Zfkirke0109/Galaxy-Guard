package com.zfkirke0109.threatscanner.packages

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import com.zfkirke0109.threatscanner.engine.identity.PackageIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.packages.TestApks.PACKAGE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowSigningInfo

/**
 * Issue 09.3: who signed an installed app, as Android reports it in `SigningInfo`. The current signers, a single
 * signer's rotation history and multiple signers are kept apart, as for an APK file. An old certificate, one of
 * several signers or a name alone never confirms an identity. The certificates are disposable test certificates.
 * [PackageInfoOnRequest] returns signers, as Android does, only to a caller that asks for them.
 */
@RunWith(RobolectricTestRunner::class)
@Config(shadows = [PackageInfoOnRequest::class])
class InstalledSignersTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()

    private fun set(vararg keys: TestApks.Key) = SignerSet.ofCertificates(keys.map { it.certificate.encoded })

    private fun digest(key: TestApks.Key) = set(key).digests().single()

    private fun expected(vararg keys: TestApks.Key) = PackageIdentity(PACKAGE, set(*keys))

    /** What the platform reports: the APK's current signers and, for a single signer, its history, oldest first. */
    private fun signingInfo(current: List<TestApks.Key>, history: List<TestApks.Key>? = null): SigningInfo =
        SigningInfo().also { info ->
            val shadow = Shadow.extract<ShadowSigningInfo>(info)
            shadow.setSignatures(current.map { Signature(it.certificate.encoded) }.toTypedArray())
            history?.let { keys -> shadow.setPastSigningCertificates(keys.map { Signature(it.certificate.encoded) }.toTypedArray()) }
        }

    private fun install(signing: SigningInfo?, updated: Long = 1_000) = shadowOf(context.packageManager).installPackage(
        PackageInfo().apply {
            packageName = PACKAGE
            longVersionCode = 1
            lastUpdateTime = updated
            applicationInfo = ApplicationInfo().apply {
                packageName = PACKAGE
                sourceDir = "/data/app/harmless/base.apk"
                publicSourceDir = sourceDir
            }
            signingInfo = signing
        },
    )

    private fun signers(): SignerIdentity? = InstalledArtifactSource(context.packageManager).snapshot(PACKAGE)!!.signers

    @Test fun anAppWithOneSignerIsIdentifiedByIt() {
        install(signingInfo(listOf(A)))
        assertEquals(SignerIdentity.verified(set(A), emptyList()), signers())
        assertTrue(expected(A).isConfirmedBy(PACKAGE, signers()))
        assertFalse(expected(B).isConfirmedBy(PACKAGE, signers()))
        assertFalse("another package's name", PackageIdentity("org.example.other", set(A)).isConfirmedBy(PACKAGE, signers()))
    }

    @Test fun aRotatedAppIsIdentifiedByItsCurrentSigner() {
        install(signingInfo(listOf(B), history = listOf(A, B)))
        assertEquals(SignerIdentity.verified(set(B), listOf(digest(A))), signers())
        assertTrue(expected(B).isConfirmedBy(PACKAGE, signers()))
        assertFalse("an old certificate alone", expected(A).isConfirmedBy(PACKAGE, signers()))
        assertFalse("history and current signer together", expected(A, B).isConfirmedBy(PACKAGE, signers()))
    }

    @Test fun aLongerHistoryIsOldestFirst() {
        install(signingInfo(listOf(C), history = listOf(A, B, C)))
        assertEquals(SignerIdentity.verified(set(C), listOf(digest(A), digest(B))), signers())
        assertFalse(expected(B).isConfirmedBy(PACKAGE, signers()))
    }

    @Test fun severalSignersAreOneSetAndNeitherAloneConfirms() {
        install(signingInfo(listOf(A, B)))
        assertEquals(SignerIdentity.verified(set(A, B), emptyList()), signers())
        assertTrue(expected(A, B).isConfirmedBy(PACKAGE, signers()))
        assertFalse("a shared signer alone", expected(A).isConfirmedBy(PACKAGE, signers()))
        assertFalse("a shared signer alone", expected(B).isConfirmedBy(PACKAGE, signers()))
    }

    @Test fun aHistoryThatDoesNotEndInTheCurrentSignerIsLeftOut() {
        // The platform never reports these; if it did, the history would be guessed at, so it is dropped.
        install(signingInfo(listOf(B), history = listOf(A, C)))
        assertEquals(SignerIdentity.verified(set(B), emptyList()), signers())
        install(signingInfo(listOf(B), history = listOf(A, A, B)))
        assertEquals("a certificate twice", SignerIdentity.verified(set(B), emptyList()), signers())
        install(signingInfo(listOf(B), history = listOf(B, A, B)))
        assertEquals("the current signer in its own past", SignerIdentity.verified(set(B), emptyList()), signers())
    }

    @Test fun anAppWithoutReportedSignersHasNoIdentity() {
        install(null)
        assertNull(signers())
        assertFalse(expected(A).isConfirmedBy(PACKAGE, signers()))
        install(signingInfo(emptyList()))
        assertNull("no current signer", signers())
    }

    @Test fun anotherSignerIsAnotherInstall() {
        // Nothing but the signing key differs, so a check that read the package in between must read it again.
        val source = InstalledArtifactSource(context.packageManager)
        install(signingInfo(listOf(A)))
        val before = source.snapshot(PACKAGE)
        install(signingInfo(listOf(B), history = listOf(A, B)))
        assertNotEquals(before, source.snapshot(PACKAGE))
    }

    companion object {
        private val A = TestApks.key("Harmless test key A")
        private val B = TestApks.key("Harmless test key B", rsa = true)
        private val C = TestApks.key("Harmless test key C")
    }
}
