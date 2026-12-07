package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 08: how a check of installed apps reads. A finding names the app, its version, the APK it is in and the
 * source; every app that was not fully read is listed with each missed APK; the scope says what was not covered.
 */
@RunWith(RobolectricTestRunner::class)
class InventoryTextTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("alpha", "rev-alpha", "2026-11-30T00:00:00Z", 1, 2)

    private fun clean(n: Int) = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest(n), 10, db, emptyList())

    private fun listed(n: Int) =
        ScanReport.complete(Verdict.REVIEW, digest(n), 10, db, listOf(Evidence("alpha", digest(n), Evidence.EXACT_HASH, "surveillance-associated")))

    private fun snapshot(name: String, version: Long, vararg splits: String) = PackageSnapshot(
        name, version, 1_000, "/data/app/$name/base.apk", splits.map { PackageSnapshot.Split(it, "/data/app/$name/split_$it.apk") }, null,
    )

    private fun render(state: InventoryState) = InventoryText.render(context, state)

    @Test
    fun aStoppedCheckListsFindingsMissesAndScope() {
        val reports = listOf(
            PackageReport.of(snapshot("org.example.clean", 1), listOf(clean(1))),
            PackageReport.of(snapshot("org.example.found", 7, "feature"), listOf(clean(2), listed(3))),
            PackageReport.incomplete("org.example.moving", Reason.CHANGED),
            PackageReport.of(
                snapshot("org.example.partial", 3, "config.arm64_v8a"),
                listOf(clean(4), ScanReport.incomplete(Reason.UNAVAILABLE, 0, db)),
            ),
        )
        val result = InventoryResult(InventoryScope(visible = 5, allApps = false), reports, Reason.CANCELLED, db, 9)
        assertEquals(
            """
            You stopped the check before it finished.
            Checked completely: 2 of 5
            Checked in part: 1
            Could not be checked: 1
            Not reached: 1

            Review: org.example.found, version 7, split “feature”.
            Surveillance-associated · exact file hash · from alpha
            SHA-256 ${digest(3)}

            Not fully checked:
            org.example.moving: changed during the check, for example by an update. Check again.
            org.example.partial: split “config.arm64_v8a” not read (file missing).

            Checked against generation 2: alpha revision rev-alpha, 2026-11-30T00:00:00Z.
            Project rules: revision 9
            In scope: only the 5 installed apps that Android lets this version of the app see. Apps hidden from it are not covered.
            Apps in another profile or user, such as a work profile or Secure Folder, are not in scope.
            """.trimIndent(),
            render(InventoryState.Done(result)),
        )
    }

    @Test
    fun aCompleteCheckWithoutFindingsSaysSoAndKeepsTheScope() {
        val reports = listOf(
            PackageReport.of(snapshot("org.example.a", 1), listOf(clean(1))),
            PackageReport.of(snapshot("org.example.b", 2, "feature"), listOf(clean(2), clean(3))),
        )
        val result = InventoryResult(InventoryScope(visible = 2, allApps = true), reports, null, db, 9)
        assertEquals(
            """
            Checked completely: 2 of 2

            No checked APK file matches the indicator data.

            Checked against generation 2: alpha revision rev-alpha, 2026-11-30T00:00:00Z.
            Project rules: revision 9
            In scope: every app installed for this user (2).
            Apps in another profile or user, such as a work profile or Secure Folder, are not in scope.
            """.trimIndent(),
            render(InventoryState.Done(result)),
        )
    }

    @Test
    fun aFindingInAnAppThatWasReadInPartIsKeptAndItsMissesAreListed() {
        val found = PackageReport.of(
            snapshot("org.example.found", 4, "a", "b"),
            listOf(ScanReport.incomplete(Reason.ACCESS_DENIED, 0, db), listed(5), ScanReport.incomplete(Reason.OVERSIZE, 0, db)),
        )
        val result = InventoryResult(InventoryScope(visible = 1, allApps = true), listOf(found), Reason.TIMED_OUT, db, 9)
        assertEquals(
            """
            The check stopped at its time limit.
            Checked completely: 0 of 1
            Checked in part: 1

            Review: org.example.found, version 4, split “a”.
            Surveillance-associated · exact file hash · from alpha
            SHA-256 ${digest(5)}

            Not fully checked:
            org.example.found: base APK not read (access denied); split “b” not read (larger than 256 MiB).

            Checked against generation 2: alpha revision rev-alpha, 2026-11-30T00:00:00Z.
            Project rules: revision 9
            In scope: every app installed for this user (1).
            Apps in another profile or user, such as a work profile or Secure Folder, are not in scope.
            """.trimIndent(),
            render(InventoryState.Done(result)),
        )
    }

    /** Issue 10.3: a finding says what its evidence is, whether its sources disagree, and what else was decided. */
    @Test
    fun aFindingSaysWhatItsEvidenceIsAndWhetherItsSourcesDisagree() {
        val lab = Evidence("lab", "lab-77", Evidence.EXACT_HASH, "malware")
        val confirmed = Evidence("lab", "lab-77", Evidence.EXACT_HASH, "malware", null,
            Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)
        val store = Evidence("store", "store-12", Evidence.EXACT_HASH, "pua")
        val reports = listOf(
            PackageReport.of(snapshot("org.example.both", 2), listOf(
                ScanReport.complete(Verdict.REVIEW, digest(1), 10, db, listOf(lab, store), EnumSet.of(Decision.Flag.DISAGREEMENT)),
            )),
            PackageReport.of(snapshot("org.example.known", 3), listOf(
                ScanReport.complete(Verdict.HIGH_CONFIDENCE, digest(2), 10, db, listOf(confirmed), EnumSet.of(Decision.Flag.EXCEPTED)),
            )),
            PackageReport.of(snapshot("org.example.ads", 4), listOf(ScanReport.complete(Verdict.REVIEW, digest(3), 10, db, listOf(store)))),
        )
        val result = InventoryResult(InventoryScope(visible = 3, allApps = true), reports, null, db, 9)
        assertEquals(
            """
            Checked completely: 3 of 3

            Review, sources disagree: org.example.both, version 2, base APK.
            Malware · exact file hash · from lab · record lab-77
            Potentially unwanted · exact file hash · from store · record store-12
            SHA-256 ${digest(1)}

            High confidence: org.example.known, version 3, base APK.
            Malware · exact file hash · from lab · record lab-77
              Confirmed by lab-reviewer (independent-lab) on 2026-11-30, independently of its source.
            An exception you set covers this evidence. It does not change the result.
            SHA-256 ${digest(2)}

            Review: org.example.ads, version 4, base APK.
            Potentially unwanted · exact file hash · from store · record store-12
            SHA-256 ${digest(3)}

            Checked against generation 2: alpha revision rev-alpha, 2026-11-30T00:00:00Z.
            Project rules: revision 9
            In scope: every app installed for this user (3).
            Apps in another profile or user, such as a work profile or Secure Folder, are not in scope.
            """.trimIndent(),
            render(InventoryState.Done(result)),
        )
    }

    /** Issue 10.5: a result names the revision of the project's rules its apps were checked against, or says there was none. */
    @Test
    fun aResultSaysWhetherItsAppsWereCheckedAgainstTheRules() {
        val reports = listOf(PackageReport.of(snapshot("org.example.a", 1), listOf(clean(1))))
        val result = InventoryResult(InventoryScope(visible = 1, allApps = true), reports, null, db, null)
        assertEquals(
            """
            Checked completely: 1 of 1

            No checked APK file matches the indicator data.

            Checked against generation 2: alpha revision rev-alpha, 2026-11-30T00:00:00Z.
            Project rules: not checked
            In scope: every app installed for this user (1).
            Apps in another profile or user, such as a work profile or Secure Folder, are not in scope.
            """.trimIndent(),
            render(InventoryState.Done(result)),
        )
    }

    @Test
    fun everyStateHasItsOwnText() {
        assertEquals(
            "Checks the APK files of the apps installed for this user that this app can see. The check runs on this phone only.",
            render(InventoryState.Ready),
        )
        assertEquals("Listing installed apps…", render(InventoryState.Busy(0, 0)))
        assertEquals("Checking installed apps: 3 of 10…", render(InventoryState.Busy(3, 10)))
        assertEquals("Stopping after the current app…", render(InventoryState.Busy(3, 10, stopping = true)))
        assertEquals("The check of installed apps was interrupted. Check again.", render(InventoryState.Failed(Reason.INTERRUPTED)))
        assertEquals("The list of installed apps could not be read. No app was checked.", render(InventoryState.Failed(Reason.READ_ERROR)))
        val noData = InventoryResult(InventoryScope(visible = 4, allApps = true), emptyList(), Reason.DATABASE_UNAVAILABLE, null, null)
        assertEquals(
            "The local indicator data could not be opened, or the project's rules could not be read. No app was checked.",
            render(InventoryState.Done(noData)),
        )
    }

    @Test
    fun everyReasonForAMissedApkHasItsOwnWords() {
        val words = Reason.entries.associateWith { context.getString(InventoryText.unitReason(it)) }
        assertEquals(Reason.entries.size, words.values.toSet().size)
    }
}
