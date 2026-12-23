package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.report.Reason
import java.io.File
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Issue 09.2: a picked APK is data from anywhere, so its check is bounded. apksig reads some entries, the central
 * directory and the APK Signing Block whole into memory, and it inflates every entry a JAR signature covers. A file
 * past those limits, a check past its time budget and a cancelled check end without an identity, and each says why.
 */
class ApkIdentityLimitsTest {
    @get:Rule val folder = TemporaryFolder()

    private fun good() = TestApks.sign(TestApks.template("base", folder.root), File(folder.root, "good.apk"), listOf(KEY))

    @Test fun aManifestThatClaimsTooManyBytesIsNotRead() {
        // Without the limit apksig would allocate the claimed size, about 2 GiB, before reading a byte of it.
        val apk = TestApks.claimSize(good(), "AndroidManifest.xml", Int.MAX_VALUE.toLong(), File(folder.root, "claims.apk"))
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), ApkIdentityInspector(ANDROID_17).inspect(apk))
    }

    @Test fun aSignatureFileThatClaimsTooManyBytesIsNotRead() {
        val v1 = TestApks.sign(TestApks.template("base", folder.root), File(folder.root, "v1.apk"), listOf(KEY), v1Only = true)
        val signatureFile = java.util.zip.ZipFile(v1).use { zip ->
            zip.entries().asSequence().map { it.name }.single { it.startsWith("META-INF/") && it.endsWith(".SF") }
        }
        val apk = TestApks.claimSize(v1, signatureFile, ApkIdentityInspector.MAX_WHOLE_ENTRY + 1, File(folder.root, "claims.apk"))
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), ApkIdentityInspector(ANDROID_17).inspect(apk))
    }

    @Test fun aSigningBlockPastTheLimitIsNotRead() {
        val padded = TestApks.padSigningBlock(good(), (ApkIdentityInspector.MAX_SIGNING_BLOCK + 4096).toInt(), File(folder.root, "padded.apk"))
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), ApkIdentityInspector(ANDROID_17).inspect(padded))
        // The same padding within the limit still verifies: the limit, not the padding, stops the check.
        val within = TestApks.padSigningBlock(good(), 64 * 1024, File(folder.root, "within.apk"))
        val checked = ApkIdentityInspector(ANDROID_17).inspect(within) as ApkInspection.Checked
        assertEquals(SignerIdentity.Status.VERIFIED, checked.identity.status)
    }

    @Test fun aCentralDirectoryPastTheLimitIsNotRead() {
        // A ZIP entry comment can hold 64 KiB, so a few hundred empty entries make a directory past the limit.
        val zip = File(folder.root, "comments.apk")
        java.util.zip.ZipOutputStream(zip.outputStream()).use { out ->
            val comment = "c".repeat(0xffff)
            for (i in 0..(ApkIdentityInspector.MAX_DIRECTORY / 0xffff).toInt()) {
                out.putNextEntry(java.util.zip.ZipEntry("empty-$i").apply { this.comment = comment })
                out.closeEntry()
            }
        }
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), ApkIdentityInspector(ANDROID_17).inspect(zip))
    }

    @Test fun aSignatureThatNestsTooDeepIsNotChecked() {
        // apksig reads one ASN.1 value inside another by recursion, and ends in a StackOverflowError. That does not say
        // that the signature is invalid: another reader could get past it.
        val apk = TestApks.withNestedSignature(TestApks.template("base", folder.root), File(folder.root, "nested.apk"))
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), ApkIdentityInspector(ANDROID_17).inspect(apk))
    }

    @Test fun aFileThatNeedsMoreMemoryThanThereIsIsNotChecked() {
        // Every file here is within the limits above, and still 6 MB of them can take apksig past a heap of 256 MiB.
        val inspection = ApkIdentityInspector(ANDROID_17).inspect(good()) { throw OutOfMemoryError("while apksig reads") }
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), inspection)
    }

    @Test fun aFileLargerThanAScanReadsIsNotChecked() {
        val big = File(folder.root, "big.apk")
        java.io.RandomAccessFile(big, "rw").use { it.setLength(ApkIdentityInspector.MAX_FILE + 1) }
        assertEquals(ApkInspection.NotChecked(Reason.OVERSIZE), ApkIdentityInspector(ANDROID_17).inspect(big))
    }

    @Test fun aCancelledCheckEndsWithoutAnIdentity() {
        assertEquals(ApkInspection.NotChecked(Reason.CANCELLED), ApkIdentityInspector(ANDROID_17).inspect(good()) { true })
    }

    @Test fun aCheckCancelledWhileApksigReadsEndsWithoutAnIdentity() {
        // apksig turns some read failures into verification errors; a cancelled read must still read as cancelled.
        for (reads in 1..12) {
            var count = 0
            val inspection = ApkIdentityInspector(ANDROID_17).inspect(good()) { ++count > reads }
            assertTrue("cancelled after $reads reads: $inspection",
                inspection == ApkInspection.NotChecked(Reason.CANCELLED) || (inspection as ApkInspection.Checked).identity.status == SignerIdentity.Status.VERIFIED)
        }
        var cancelled = false
        var count = 0
        val inspection = ApkIdentityInspector(ANDROID_17).inspect(good()) { if (++count > 4) cancelled = true; cancelled }
        assertEquals(ApkInspection.NotChecked(Reason.CANCELLED), inspection)
    }

    @Test fun aCheckPastItsBudgetEndsWithoutAnIdentity() {
        var now = 0L
        val clock = { now.also { now += TimeUnit.SECONDS.toNanos(1) } }
        val inspector = ApkIdentityInspector(ANDROID_17, budgetNanos = TimeUnit.SECONDS.toNanos(5), clock = clock)
        assertEquals(ApkInspection.NotChecked(Reason.TIMED_OUT), inspector.inspect(good()))
    }

    @Test fun aLongReadIsCheckedAsItGoes() {
        // A JAR signature check digests every entry it covers, so a cancel must not wait for the end of a large one.
        val large = TestApks.withStoredEntry(TestApks.template("base", folder.root), "assets/large.bin", ByteArray(8 shl 20),
            File(folder.root, "large-unsigned.apk"))
        val v1 = TestApks.sign(large, File(folder.root, "large.apk"), listOf(KEY), v1Only = true)
        val checks = java.util.concurrent.atomic.AtomicInteger()
        ApkIdentityInspector(ANDROID_17).inspect(v1) { checks.incrementAndGet(); false }
        assertTrue("${checks.get()} checks", checks.get() >= (8 shl 20) / (64 * 1024))
    }

    @Test fun aMissingFileIsAReadErrorNotABrokenSignature() {
        assertEquals(ApkInspection.NotChecked(Reason.READ_ERROR), ApkIdentityInspector(ANDROID_17).inspect(File(folder.root, "missing.apk")))
    }

    companion object {
        private const val ANDROID_17 = 37
        private val KEY = TestApks.key("Harmless test key")
    }
}
