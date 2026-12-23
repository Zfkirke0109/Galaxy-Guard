package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.ScreenState
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 09.5: how a picked APK's signature check reads. A valid signature names every current signer by the SHA-256
 * of its certificate and any keys it rotated from, oldest first. The name an APK gives is shown only when it is
 * signed and Android would accept it as a package name, always with the caution that a name proves nothing. A file
 * whose signature was not checked says why. The digests here are synthetic.
 */
@RunWith(RobolectricTestRunner::class)
class ApkTextTest {
    private val context get() = RuntimeEnvironment.getApplication()

    private fun render(check: ApkCheck) = ApkText.render(context, check)

    private fun checked(identity: SignerIdentity, name: String? = null, version: Long? = null) =
        ApkCheck.Inspected(ApkInspection.Checked(identity, name, version))

    private fun verified(vararg digests: String, past: List<String> = emptyList()) =
        SignerIdentity.verified(SignerSet.ofDigests(digests.toList()), past)

    @Test fun aValidSignatureNamesItsSignerAndTheNameTheAppGives() {
        assertEquals(
            """
            App signature
            The signature is valid: the app's contents are unchanged since it was signed with the key whose certificate has this SHA-256 digest:
            $A
            The app calls itself org.example.harmless, version 7. Any app can use any name; only the signing key shows who published it.
            A valid signature shows who signed the app, not that it is safe.
            """.trimIndent(),
            render(checked(verified(A), "org.example.harmless", 7)),
        )
    }

    /** A crafted APK can prove that it replaced thousands of keys. As in every group, the main screen names the first five. */
    @Test fun aLongHistoryOfKeysIsCounted() {
        val past = (1..1_000).map { String.format("%064x", it) }
        val report = ScanReport.complete(Verdict.NO_KNOWN_MATCH, B, 10, DatabaseIdentity("echap", "0".repeat(40), "2026-10-20T19:19:33Z", 3228, 1), emptyList())
        val state = ScreenState.Done(report, checked(verified(A, past = past)))
        val named = { full: Boolean ->
            ReportText.render(context, state, full).lines().dropWhile { it != "That key replaced these earlier keys, oldest first:" }.drop(1).dropLast(1)
        }
        assertEquals(past.take(5) + "and 995 more", named(false))
        assertEquals(past, named(true))
    }

    @Test fun aRotatedKeyListsTheKeysItReplacedOldestFirst() {
        assertEquals(
            """
            App signature
            The signature is valid: the app's contents are unchanged since it was signed with the key whose certificate has this SHA-256 digest:
            $C
            That key replaced these earlier keys, oldest first:
            $A
            $B
            The app calls itself org.example.harmless, version 2. Any app can use any name; only the signing key shows who published it.
            A valid signature shows who signed the app, not that it is safe.
            """.trimIndent(),
            render(checked(verified(C, past = listOf(A, B)), "org.example.harmless", 2)),
        )
    }

    @Test fun severalSignersAreNamedTogether() {
        assertEquals(
            """
            App signature
            The signature is valid: the app's contents are unchanged since it was signed with all of these keys together, listed by the SHA-256 digests of their certificates:
            $A
            $B
            A valid signature shows who signed the app, not that it is safe.
            """.trimIndent(),
            render(checked(verified(B, A))),
        )
    }

    @Test fun aNameAndroidWouldRefuseIsNotShown() {
        val refused = listOf(
            "org.example.\u202eevil", "org.example harmless", "org.example\nharmless", "harmless", "org.1example", "org._example",
            "org.example-app", "org.exämple", "a".repeat(220) + ".bcd", ".", "..", "",
        )
        for (name in refused) {
            val text = render(checked(verified(A), name, 1))
            assertTrue(name, text.contains(context.getString(R.string.apk_package_invalid)))
            assertFalse(name, text.contains("calls itself"))
        }
        // Android's own rule allows these.
        for (name in listOf("com.Example_1.app2", "a.b", "a" + ".b".repeat(111), "org..example")) {
            assertTrue(name, render(checked(verified(A), name, 1)).contains("The app calls itself $name, version 1."))
        }
    }

    @Test fun aMissingNameOrVersionIsLeftOut() {
        val unnamed = render(checked(verified(A), null, 3))
        assertFalse(unnamed.contains("calls itself"))
        assertFalse(unnamed.contains(context.getString(R.string.apk_package_invalid)))
        assertTrue(unnamed.endsWith(context.getString(R.string.apk_not_safe)))
        assertTrue(render(checked(verified(A), "org.example.harmless", null))
            .contains("The app calls itself org.example.harmless. Any app can use any name"))
    }

    @Test fun anUnsignedOrBrokenFileSaysAndroidWouldRefuseIt() {
        assertEquals("App signature\nNot signed. Android would not install this file.", render(checked(SignerIdentity.unsigned())))
        assertEquals(
            "App signature\nNot valid. Android would not install this file: its signature does not verify, or the file is damaged.",
            render(checked(SignerIdentity.invalid())),
        )
    }

    @Test fun aCheckThatStoppedSaysWhy() {
        val expected = mapOf(
            Reason.CANCELLED to "Not checked. The check was stopped.",
            Reason.TIMED_OUT to "Not checked. The check reached its time limit.",
            Reason.OVERSIZE to "Not checked. Parts of this file are larger than the check accepts.",
            Reason.READ_ERROR to "Not checked. The private copy could not be read.",
            Reason.STALLED to "Not checked. The check did not finish.",
        )
        for ((reason, line) in expected) {
            assertEquals("App signature\n$line", render(ApkCheck.Inspected(ApkInspection.NotChecked(reason))))
        }
    }

    @Test fun noCopyOrNoSavedResultSaysWhatToDo() {
        assertEquals("App signature\nNot checked. There was not enough free storage for the private copy the check reads.",
            render(ApkCheck.NotCopied))
        assertEquals("App signature\nThe result of this check was not kept. Choose the file again to see it.", render(ApkCheck.NotKept))
    }

    @Test fun theScreenShowsTheSignatureCheckAfterTheScan() {
        val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
        val report = ScanReport.complete(Verdict.NO_KNOWN_MATCH, "d".repeat(64), 69, db, emptyList())
        assertEquals(ReportText.render(context, report), ReportText.render(context, ScreenState.Done(report)))
        assertEquals(
            ReportText.render(context, report) + "\n\n" + render(ApkCheck.NotKept),
            ReportText.render(context, ScreenState.Done(report, ApkCheck.NotKept)),
        )
    }

    private companion object {
        val A = "a".repeat(64)
        val B = "b".repeat(64)
        val C = "c".repeat(64)
    }
}
