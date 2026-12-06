package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.identity.PackageIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.packages.TestApks.PACKAGE
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Issue 09.4: the reference decision for each test APK, from generated harmless APKs signed with disposable keys:
 * good, corrupted, unsigned, rotated (v3 lineage and Android 13's v3.1), two signers, a split signed by another key,
 * and the same package name signed by another key. A name, an old certificate or a shared signer alone never
 * confirms an identity.
 */
class SignerIdentityTest {
    @get:Rule val folder = TemporaryFolder()

    private fun base() = TestApks.template("base", folder.root)

    private fun signed(name: String, vararg keys: TestApks.Key) = TestApks.sign(base(), File(folder.root, name), keys.toList())

    private fun set(vararg keys: TestApks.Key) = SignerSet.ofCertificates(keys.map { it.certificate.encoded })

    private fun digest(key: TestApks.Key) = set(key).digests().single()

    private fun expected(vararg keys: TestApks.Key) = PackageIdentity(PACKAGE, set(*keys))

    private fun checked(apk: File, platform: Int = ANDROID_17): ApkInspection.Checked =
        when (val inspection = ApkIdentityInspector(platform).inspect(apk)) {
            is ApkInspection.Checked -> inspection
            is ApkInspection.NotChecked -> fail("${apk.name} was not checked: ${inspection.reason}") as Nothing
            ApkInspection.NotAnApk -> fail("${apk.name} is not an APK") as Nothing
        }

    private fun ApkInspection.Checked.confirms(identity: PackageIdentity) = identity.isConfirmedBy(packageName, this.identity)

    @Test fun aGoodApkIsIdentifiedByItsSigner() {
        val apk = checked(signed("good.apk", A))
        assertEquals(SignerIdentity.verified(set(A), emptyList()), apk.identity)
        assertEquals(PACKAGE, apk.packageName)
        assertEquals(1L, apk.versionCode)
        assertTrue(apk.confirms(expected(A)))
    }

    @Test fun anRsaKeyIsIdentifiedAlike() {
        val apk = checked(signed("rsa.apk", B))
        assertEquals(SignerIdentity.verified(set(B), emptyList()), apk.identity)
        assertTrue(apk.confirms(expected(B)))
    }

    @Test fun theSameNameSignedByAnotherKeyIsNotConfirmed() {
        val apk = checked(signed("other.apk", C))
        assertEquals(SignerIdentity.verified(set(C), emptyList()), apk.identity)
        assertEquals("the name is the same", PACKAGE, apk.packageName)
        assertFalse(apk.confirms(expected(A)))
    }

    @Test fun aCorruptedApkHasNoIdentity() {
        val apk = checked(TestApks.corrupt(signed("good.apk", A), File(folder.root, "corrupted.apk")))
        assertEquals(SignerIdentity.invalid(), apk.identity)
        assertNull("a broken file's name is not reported", apk.packageName)
        assertNull(apk.versionCode)
        assertFalse(apk.confirms(expected(A)))
    }

    @Test fun anUnsignedApkHasNoIdentity() {
        val apk = checked(base())
        assertEquals(SignerIdentity.unsigned(), apk.identity)
        assertNull("an unsigned file can declare any name", apk.packageName)
        assertFalse(apk.confirms(expected(A)))
    }

    @Test fun aRotatedKeyIsTheCurrentSignerAndTheOldOneOnlyHistory() {
        val rotated = TestApks.sign(base(), File(folder.root, "rotated.apk"), listOf(A, B), lineage = listOf(A, B), rotationMinSdk = 28)
        for (platform in listOf(28, 30, ANDROID_17)) {
            val apk = checked(rotated, platform)
            assertEquals("on API $platform", SignerIdentity.verified(set(B), listOf(digest(A))), apk.identity)
            assertTrue(apk.confirms(expected(B)))
            assertFalse("an old certificate alone", apk.confirms(expected(A)))
            assertFalse("history and current signer together", apk.confirms(expected(A, B)))
        }
    }

    @Test fun aLongerHistoryIsOldestFirst() {
        val rotated = TestApks.sign(base(), File(folder.root, "twice.apk"), listOf(A, B, C), lineage = listOf(A, B, C), rotationMinSdk = 28)
        val apk = checked(rotated)
        assertEquals(SignerIdentity.verified(set(C), listOf(digest(A), digest(B))), apk.identity)
        assertFalse(apk.confirms(expected(B)))
        assertTrue(apk.confirms(expected(C)))
    }

    @Test fun androidThirteenRotationDependsOnThePlatform() {
        // apksig's default rotation targets Android 13 with scheme v3.1; earlier releases keep verifying the first key.
        val rotated = TestApks.sign(base(), File(folder.root, "v31.apk"), listOf(A, B), lineage = listOf(A, B))
        val now = checked(rotated, ANDROID_17)
        assertEquals(SignerIdentity.verified(set(B), listOf(digest(A))), now.identity)
        assertTrue(now.confirms(expected(B)))
        assertFalse(now.confirms(expected(A)))
        val before = checked(rotated, 30)
        assertEquals("Android 11 has not rotated", SignerIdentity.verified(set(A), emptyList()), before.identity)
        assertTrue(before.confirms(expected(A)))
        assertFalse(before.confirms(expected(B)))
    }

    @Test fun signersTargetedAtNewerReleasesFollowThePlatform() {
        // One signer per range of releases: A for Android 9 to 12L, B from 13, C from 15. apksig's own summary of such
        // an APK names B for every range that reaches 13, though Android 15 and later use C.
        val targeted = TestApks.signTargeted(base(), File(folder.root, "targeted.apk"), A, listOf(33 to listOf(A, B), 35 to listOf(A, B, C)))
        assertEquals(SignerIdentity.verified(set(C), listOf(digest(A), digest(B))), checked(targeted, ANDROID_17).identity)
        assertEquals(SignerIdentity.verified(set(C), listOf(digest(A), digest(B))), checked(targeted, 35).identity)
        assertEquals(SignerIdentity.verified(set(B), listOf(digest(A))), checked(targeted, 34).identity)
        assertEquals(SignerIdentity.verified(set(B), listOf(digest(A))), checked(targeted, 33).identity)
        assertEquals(SignerIdentity.verified(set(A), emptyList()), checked(targeted, 32).identity)
        assertEquals(SignerIdentity.verified(set(A), emptyList()), checked(targeted, 28).identity)
        assertFalse(checked(targeted, ANDROID_17).confirms(expected(B)))
    }

    @Test fun aRotationForADevelopmentReleaseWaitsForTheNextRelease() {
        val preview = TestApks.sign(base(), File(folder.root, "preview.apk"), listOf(A, B), lineage = listOf(A, B),
            rotationMinSdk = ANDROID_17, rotationTargetsDevRelease = true)
        assertEquals("the release build of Android 17 keeps the first key",
            SignerIdentity.verified(set(A), emptyList()), checked(preview, ANDROID_17).identity)
        assertEquals(SignerIdentity.verified(set(B), listOf(digest(A))), checked(preview, ANDROID_17 + 1).identity)
    }

    @Test fun anApkForNewerReleasesIsCheckedFromItsOwnMinimum() {
        // Signed with scheme v3 alone, for Android 13 and later: its signer covers no earlier release, and Android 9 to
        // 12L could not install it anyway. Checked from Android 9, the same file would read as invalid.
        val newer = TestApks.sign(TestApks.template("newer", folder.root), File(folder.root, "newer.apk"), listOf(A), v3Only = true,
            minSdk = 33, signerMinSdk = 33)
        val apk = checked(newer)
        assertEquals(SignerIdentity.verified(set(A), emptyList()), apk.identity)
        assertEquals(2L, apk.versionCode)
        assertEquals("before its minimum, the first platform it supports decides",
            SignerIdentity.verified(set(A), emptyList()), checked(newer, 30).identity)
    }

    @Test fun twoSignersAreOneSetAndNeitherAloneConfirms() {
        val apk = checked(signed("two.apk", A, B))
        assertEquals(SignerIdentity.verified(set(A, B), emptyList()), apk.identity)
        assertTrue(apk.confirms(expected(A, B)))
        assertFalse("a shared signer alone", apk.confirms(expected(A)))
        assertFalse("a shared signer alone", apk.confirms(expected(B)))
        assertFalse(apk.confirms(expected(A, B, C)))
    }

    @Test fun aSplitSignedByAnotherKeyLeavesThePackageUnconfirmed() {
        val base = checked(signed("base.apk", A))
        val feature = checked(TestApks.sign(TestApks.template("feature", folder.root), File(folder.root, "feature.apk"), listOf(B)))
        assertEquals(PACKAGE, feature.packageName)
        assertEquals(SignerIdentity.verified(set(B), emptyList()), feature.identity)
        val mismatched = SignerIdentity.ofPackage(base.identity, listOf(feature.identity))
        assertEquals(SignerIdentity.Status.INCONSISTENT, mismatched.status)
        for (identity in listOf(expected(A), expected(B), expected(A, B))) {
            assertFalse(identity.isConfirmedBy(PACKAGE, mismatched))
        }
        val matching = checked(TestApks.sign(TestApks.template("feature", folder.root), File(folder.root, "feature-a.apk"), listOf(A)))
        assertTrue(expected(A).isConfirmedBy(PACKAGE, SignerIdentity.ofPackage(base.identity, listOf(matching.identity))))
    }

    @Test fun aSignatureOnlyOldAndroidAcceptsIsInvalid() {
        // The templates target API 37; Android 11 and later need scheme v2 or newer for that, as apksig checks.
        val apk = checked(TestApks.sign(base(), File(folder.root, "v1.apk"), listOf(A), v1Only = true))
        assertEquals(SignerIdentity.invalid(), apk.identity)
        assertFalse(apk.confirms(expected(A)))
    }

    @Test fun aFileThatIsNotAnApkIsInvalid() {
        val text = File(folder.root, "notes.txt").apply { writeText("harmless text, not an APK\n") }
        assertEquals(SignerIdentity.invalid(), checked(text).identity)
        val empty = File(folder.root, "empty.apk").apply { writeBytes(ByteArray(0)) }
        assertEquals(SignerIdentity.invalid(), checked(empty).identity)
    }

    @Test fun aZipWithoutAnAppManifestIsNotAnApk() {
        // Documents, archives and app bundles are ZIP files too. Android installs an APK only with AndroidManifest.xml
        // at its root; without one, the file is not an app at all rather than an app with a broken signature.
        val zip = zipOf(File(folder.root, "photos.zip"), "notes.txt")
        assertEquals(ApkInspection.NotAnApk, ApkIdentityInspector(ANDROID_17).inspect(zip))
        val bundle = zipOf(File(folder.root, "app.aab"), "base/manifest/AndroidManifest.xml")
        assertEquals(ApkInspection.NotAnApk, ApkIdentityInspector(ANDROID_17).inspect(bundle))
        val lowerCase = zipOf(File(folder.root, "lower.apk"), "androidmanifest.xml")
        assertEquals("Android looks the name up exactly", ApkInspection.NotAnApk, ApkIdentityInspector(ANDROID_17).inspect(lowerCase))
        val textManifest = zipOf(File(folder.root, "text.apk"), "AndroidManifest.xml")
        assertEquals("a manifest Android cannot read", SignerIdentity.invalid(), checked(textManifest).identity)
    }

    /** A ZIP file of harmless text entries named [names]. */
    private fun zipOf(file: File, vararg names: String): File {
        java.util.zip.ZipOutputStream(file.outputStream()).use { out ->
            for (name in names) {
                out.putNextEntry(java.util.zip.ZipEntry(name))
                out.write("Harmless text, not an app.\n".toByteArray())
                out.closeEntry()
            }
        }
        return file
    }

    companion object {
        private const val ANDROID_17 = 37
        private val A = TestApks.key("Harmless test key A")
        private val B = TestApks.key("Harmless test key B", rsa = true)
        private val C = TestApks.key("Harmless test key C")
    }
}
