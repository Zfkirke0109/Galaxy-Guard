package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.engine.rules.RuleFormatException
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import com.zfkirke0109.threatscanner.packages.TestApks.PACKAGE
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Issue 09.5: a picked APK's signature is checked on the bytes its digest describes. The file is copied into
 * app-private storage while it is hashed, and the check reads that copy, so a file changed by another app after the
 * hash cannot change the result. Only a complete scan of a file that starts like an APK is checked, and no copy is
 * left behind. Every APK here is a harmless test APK signed with a disposable key.
 */
class PickedFileTest {
    @get:Rule val folder = TemporaryFolder()

    private val stagingDir: File get() = File(folder.root, "staging")
    /** 64 GiB free, whatever the host has, except in the test without room. */
    private val staging get() = ApkStaging(stagingDir, usableSpace = { 64L shl 30 })
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val lookup = DocumentScan.Lookup { DocumentScan.LookupResult(false, db) }
    private val noRules = RuleSet.parse("""{"format":"ats-rules-v1","revision":1,"rules":[]}""".toByteArray())
    private val inspector = ApkIdentityInspector(ANDROID_17)

    private fun signed(name: String, vararg keys: TestApks.Key) =
        TestApks.sign(TestApks.template("base", folder.root), File(folder.root, name), keys.toList())

    private fun set(vararg keys: TestApks.Key) = SignerSet.ofCertificates(keys.map { it.certificate.encoded })

    private fun verified(vararg keys: TestApks.Key) =
        ApkCheck.Inspected(ApkInspection.Checked(SignerIdentity.verified(set(*keys), emptyList()), PACKAGE, 1))

    private fun sha256(file: File) = MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }

    private fun leftovers(): List<String> = stagingDir.list().orEmpty().toList()

    private fun check(
        file: File,
        staging: ApkStaging = this.staging,
        cancelled: () -> Boolean = { false },
        maxBytes: Long = DigestScanner.MAX_BYTES,
        rules: () -> RuleSet = { noRules },
        inspect: (File, () -> Boolean) -> ApkInspection = inspector::inspect,
    ): DocumentResult = PickedFile.check(DocumentScan.Opener { file.inputStream() }, lookup, rules, cancelled, maxBytes, staging, inspect)

    /** Issue 10.4: the project's rule set is checked too, and the report names the revision it was checked against. */
    @Test fun aRuleThatMatchesThePickedFileIsEvidence() {
        val apk = signed("good.apk", A)
        val rules = RuleSet.parse(("""{"format":"ats-rules-v1","revision":7,"rules":[{"id":"lab-77","version":2,""" +
            """"kind":"exact-hash","category":"malware","explanation":"Sends text messages without asking.","source":"lab",""" +
            """"group":"lab","match":{"sha256":"${sha256(apk)}"}}]}""").toByteArray())
        val result = check(apk, rules = { rules })
        assertEquals(Verdict.REVIEW, result.report.verdict)
        assertEquals(7L, result.report.rules)
        assertEquals("lab-77:v2", result.report.evidence.single().evidenceId)
        assertEquals("Sends text messages without asking.", result.report.evidence.single().explanation)
        assertEquals("the signature is still checked", verified(A), result.apk)
        assertEquals(1L, check(signed("other.apk", A)).report.rules)
    }

    /** A file checked against rules that could not be read has no verdict, so it is not read at all. */
    @Test fun aRuleSetThatCannotBeReadStampsNoVerdict() {
        val apk = signed("good.apk", A)
        var opened = false
        val result = PickedFile.check(DocumentScan.Opener { opened = true; apk.inputStream() }, lookup,
            { throw RuleFormatException("synthetic: refused") }, { false }, DigestScanner.MAX_BYTES, staging, inspector::inspect)
        assertEquals(Coverage.INCOMPLETE, result.report.coverage)
        assertEquals(Reason.DATABASE_UNAVAILABLE, result.report.reason)
        assertNull(result.apk)
        assertFalse("the file is not read without the rules to check it against", opened)
        assertEquals(emptyList<String>(), leftovers())
    }

    /** A release of the test package signed by key A, the signer A, and the test package's name: rules only an app matches. */
    private val releaseRules: RuleSet by lazy {
        val a = set(A).digests().single()
        RuleSet.parse(
            listOf(
                appRule("release-rule", "release", "malware", """{"package":"$PACKAGE","signers":["$a"],"min_version":1,"max_version":1}"""),
                appRule("signer-rule", "signer", "pua", """{"certificate":"$a"}"""),
                appRule("name-rule", "package-name", "pua", """{"package":"$PACKAGE"}"""),
            ).joinToString(",", """{"format":"ats-rules-v1","revision":9,"rules":[""", "]}").toByteArray(),
        )
    }

    private fun appRule(id: String, kind: String, category: String, match: String) =
        """{"id":"$id","version":1,"kind":"$kind","category":"$category","explanation":"A synthetic $kind rule.",""" +
            """"source":"lab","group":"lab","match":$match}"""

    /**
     * Issue 10.5: a picked APK whose signature verified is decided again as the release it declares, with its package
     * name, its exact current signers and its version code, which that signature covers. A release, signer or
     * package-name rule can then match it.
     */
    @Test fun aVerifiedApkIsCheckedAsItsRelease() {
        val result = check(signed("good.apk", A), rules = { releaseRules })
        assertEquals(listOf("release-rule:v1", "signer-rule:v1", "name-rule:v1"), result.report.evidence.map { it.evidenceId })
        assertEquals(Verdict.REVIEW, result.report.verdict)
        assertEquals(9L, result.report.rules)
        assertEquals(verified(A), result.apk)
    }

    /** Without a verified signature, a valid declared name and a version, a picked APK is only a file to the rules. */
    @Test fun anApkThatIsNotAVerifiedReleaseIsOnlyAFile() {
        val apk = signed("good.apk", A)
        val identity = SignerIdentity.verified(set(A), emptyList())
        listOf(
            ApkInspection.Checked(SignerIdentity.unsigned(), PACKAGE, 1),
            ApkInspection.Checked(SignerIdentity.invalid(), PACKAGE, 1),
            ApkInspection.Checked(identity, null, 1),
            ApkInspection.Checked(identity, PACKAGE, null),
            ApkInspection.Checked(identity, "1$PACKAGE", 1),
            ApkInspection.NotChecked(Reason.TIMED_OUT),
        ).forEach { inspection ->
            val result = check(apk, rules = { releaseRules }) { _, _ -> inspection }
            assertEquals(inspection.toString(), Verdict.NO_KNOWN_MATCH, result.report.verdict)
            assertEquals(inspection.toString(), emptyList<String>(), result.report.evidence.map { it.evidenceId })
            assertEquals(inspection.toString(), 9L, result.report.rules)
            assertEquals(ApkCheck.Inspected(inspection), result.apk)
        }
    }

    @Test fun aSignedApkIsCheckedOnTheBytesThatWereHashed() {
        val apk = signed("good.apk", A)
        var inspected: File? = null
        var inspectedDigest: String? = null
        val result = check(apk) { file, cancelled ->
            inspected = file
            inspectedDigest = sha256(file)
            inspector.inspect(file, cancelled)
        }
        assertEquals(Verdict.NO_KNOWN_MATCH, result.report.verdict)
        assertEquals(sha256(apk), result.report.sha256)
        assertEquals("the check read the bytes the digest describes", result.report.sha256, inspectedDigest)
        assertEquals("a private copy, not the picked file", stagingDir.canonicalFile, inspected!!.canonicalFile.parentFile)
        assertEquals(verified(A), result.apk)
        assertEquals("no copy outlives its check", emptyList<String>(), leftovers())
    }

    @Test fun aFileChangedAfterItsReadIsCheckedAsItWasRead() {
        // Another app rewrites the picked file between the hash and the signature check.
        val apk = signed("good.apk", A)
        val good = apk.readBytes()
        val result = check(apk) { file, cancelled ->
            TestApks.corrupt(apk, File(folder.root, "corrupted.apk")).copyTo(apk, overwrite = true)
            inspector.inspect(file, cancelled)
        }
        assertFalse(good.contentEquals(apk.readBytes()))
        assertEquals(verified(A), result.apk)
    }

    @Test fun unsignedAndCorruptedApksAreReportedAsSuch() {
        assertEquals(ApkCheck.Inspected(ApkInspection.Checked(SignerIdentity.unsigned(), null, null)),
            check(TestApks.template("base", folder.root)).apk)
        val corrupted = TestApks.corrupt(signed("good.apk", A), File(folder.root, "corrupted.apk"))
        assertEquals(ApkCheck.Inspected(ApkInspection.Checked(SignerIdentity.invalid(), null, null)), check(corrupted).apk)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun aFileThatIsNotAnApkHasNoSignatureCheck() {
        val text = File(folder.root, "notes.txt").apply { writeText("Harmless text, not an app.\n") }
        val result = check(text) { _, _ -> error("a text file was inspected") }
        assertEquals(Verdict.NO_KNOWN_MATCH, result.report.verdict)
        assertNull(result.apk)
    }

    @Test fun aZipThatIsNotAnAppHasNoSignatureCheck() {
        val zip = File(folder.root, "photos.zip")
        ZipOutputStream(zip.outputStream()).use { out ->
            out.putNextEntry(ZipEntry("notes.txt"))
            out.write("Harmless text, not an app.\n".toByteArray())
            out.closeEntry()
        }
        val result = check(zip)
        assertEquals(Coverage.COMPLETE, result.report.coverage)
        assertNull(result.apk)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun anIncompleteReadHasNoSignatureCheck() {
        val apk = signed("good.apk", A)
        val failing = DocumentScan.Opener { FailingAfter(apk.readBytes(), 8_192) }
        val broken = PickedFile.check(failing, lookup, { noRules }, { false }, DigestScanner.MAX_BYTES, staging) { _, _ -> error("inspected part of a file") }
        assertEquals(Reason.READ_ERROR, broken.report.reason)
        assertNull(broken.apk)
        assertEquals(emptyList<String>(), leftovers())

        val oversize = check(apk, maxBytes = 1_024) { _, _ -> error("inspected an oversize file") }
        assertEquals(Reason.OVERSIZE, oversize.report.reason)
        assertNull(oversize.apk)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun aScanWithoutAVerdictHasNoSignatureCheck() {
        val closed = DocumentScan.Lookup { throw IOException("synthetic: database closed") }
        val result = PickedFile.check(DocumentScan.Opener { signed("good.apk", A).inputStream() }, closed, { noRules }, { false },
            DigestScanner.MAX_BYTES, staging) { _, _ -> error("inspected without a verdict") }
        assertEquals(Reason.DATABASE_UNAVAILABLE, result.report.reason)
        assertNull(result.apk)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun withoutRoomAnApkIsNotCheckedAndSaysSo() {
        val full = ApkStaging(stagingDir, usableSpace = { 0 })
        val result = check(signed("good.apk", A), staging = full) { _, _ -> error("inspected without a copy") }
        assertEquals(Verdict.NO_KNOWN_MATCH, result.report.verdict)
        assertEquals(ApkCheck.NotCopied, result.apk)
        val text = File(folder.root, "notes.txt").apply { writeText("Harmless text.\n") }
        assertNull("only an APK needs a copy", check(text, staging = full).apk)
    }

    @Test fun cancellationReachesTheSignatureCheck() {
        var cancelled = false
        val result = check(signed("good.apk", A), cancelled = { cancelled }) { file, isCancelled ->
            cancelled = true
            inspector.inspect(file, isCancelled)
        }
        assertEquals(ApkCheck.Inspected(ApkInspection.NotChecked(Reason.CANCELLED)), result.apk)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun aCheckThatFailsLeavesNoCopy() {
        try {
            check(signed("good.apk", A)) { _, _ -> throw IllegalStateException("synthetic failure") }
            fail("the failure was hidden")
        } catch (_: IllegalStateException) {
        }
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun theSignatureCheckEndsBeforeTheScanTimesOut() {
        val second = TimeUnit.SECONDS.toNanos(1)
        assertEquals(ApkIdentityInspector.DEFAULT_BUDGET_NANOS, PickedFile.budget(deadline = 100 * second, now = 0))
        assertEquals(5 * second, PickedFile.budget(deadline = 105 * second, now = 100 * second))
        assertTrue("past the deadline, no time is left", PickedFile.budget(deadline = 100 * second, now = 101 * second) <= 0)
        val apk = signed("good.apk", A)
        assertEquals(ApkInspection.NotChecked(Reason.TIMED_OUT), ApkIdentityInspector(ANDROID_17, budgetNanos = -second).inspect(apk))
    }

    /** Serves [bytes] up to [failAt], then fails like a provider whose connection dropped. */
    private class FailingAfter(private val bytes: ByteArray, private val failAt: Int) : InputStream() {
        private var position = 0

        override fun read(): Int = throw UnsupportedOperationException("bulk reads only")

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (position >= failAt) throw IOException("synthetic: connection dropped")
            val n = minOf(len, failAt - position)
            bytes.copyInto(b, off, position, position + n)
            position += n
            return n
        }
    }

    companion object {
        private const val ANDROID_17 = 37
        private val A = TestApks.key("Harmless test key A")
    }
}
