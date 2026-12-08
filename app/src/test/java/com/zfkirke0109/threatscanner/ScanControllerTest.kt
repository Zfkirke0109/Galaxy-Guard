package com.zfkirke0109.threatscanner

import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.ApkInspection
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanControllerTest {
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val digest = "d3425048c5fdc33ebcb759480c72a20229d16b78ba81e10ddad6f9355314f85f"
    private val clean = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest, 69, db, emptyList())
    private val checkedApk = ApkCheck.Inspected(
        ApkInspection.Checked(SignerIdentity.verified(SignerSet.ofDigests(listOf(APK_SIGNER)), emptyList()), APK_PACKAGE, 7),
    )

    private val ui = FakeUi()
    private val worker = ManualWorker()
    private val store = MapStore()
    private val published = mutableListOf<ScreenState>()

    private fun controller(timeoutMs: Long = 120_000) =
        ScanController(store, ui, worker, timeoutMs) { published += it }

    @Test fun completedScanPublishesReportAndPersistsScreenStateOnly() {
        val c = controller()
        assertTrue(c.start { DocumentResult(clean) })
        assertEquals(ScreenState.Busy, c.state)
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean), c.state)
        assertEquals(listOf(ScreenState.Busy, ScreenState.Done(clean)), published)
        assertTrue(store.map.keys.none { it.contains("uri", ignoreCase = true) })
        assertTrue(ui.delayed.isEmpty())
    }

    @Test fun cancelledJobCannotPublishLate() {
        val c = controller()
        var sawCancel = false
        c.start { job -> job.onCancel { sawCancel = true }; DocumentResult(clean) }
        c.cancel()
        assertEquals(Reason.CANCELLED, (c.state as ScreenState.Done).report.reason)
        worker.runNext(); ui.drain()          // the hook registers on the worker after cancel and still runs
        assertTrue(sawCancel)
        assertEquals(Reason.CANCELLED, (c.state as ScreenState.Done).report.reason)
    }

    @Test fun olderJobCannotReplaceNewerResult() {
        val c = controller()
        val newer = ScanReport.complete(Verdict.SELF_TEST, DocumentScanSelfTest.MARKER, 43, db,
            listOf(DocumentScan.SELF_TEST_EVIDENCE))
        c.start { DocumentResult(clean) }
        c.cancel()
        assertTrue(c.start { DocumentResult(newer) })
        worker.runNext(); ui.drain()          // old job finishes while the new one is active
        assertEquals(ScreenState.Busy, c.state)
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(newer), c.state)
    }

    @Test fun onlyOneReadAtATime() {
        val c = controller()
        assertTrue(c.start { DocumentResult(clean) })
        assertFalse(c.start { DocumentResult(clean) })
        assertEquals(1, worker.queue.size)
    }

    @Test fun timeoutStopsTheJobAndDiscardsItsResult() {
        val c = controller(timeoutMs = 1_000)
        var sawCancel = false
        c.start { job -> job.onCancel { sawCancel = true }; DocumentResult(clean) }
        ui.advance(999)
        assertEquals(ScreenState.Busy, c.state)
        ui.advance(1)
        assertEquals(Reason.TIMED_OUT, (c.state as ScreenState.Done).report.reason)
        worker.runNext(); ui.drain()
        assertTrue(sawCancel)
        assertEquals(Reason.TIMED_OUT, (c.state as ScreenState.Done).report.reason)
    }

    @Test fun workerFailureBecomesIncompleteNotClean() {
        val c = controller()
        c.start { throw IllegalStateException("bug") }
        worker.runNext(); ui.drain()
        val report = (c.state as ScreenState.Done).report
        assertEquals(Reason.READ_ERROR, report.reason)
        assertNull(report.sha256)
    }

    @Test fun processDeathDuringReadRestoresInterrupted() {
        controller().start { DocumentResult(clean) }          // saved state says busy, then the process dies
        val restored = controller()
        assertEquals(Reason.INTERRUPTED, (restored.state as ScreenState.Done).report.reason)
        assertTrue(worker.queue.size == 1)     // the dead job is never resumed
    }

    @Test fun processDeathAfterResultRestoresTheSameReport() {
        val listed = ScanReport.complete(Verdict.REVIEW, digest, 69, db,
            listOf(Evidence("echap", digest, Evidence.EXACT_HASH, "surveillance-associated")))
        val c = controller()
        c.start { DocumentResult(listed) }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(listed), controller().state)
    }

    /** Issue 10.3: what the decision said is kept with its report. */
    @Test fun processDeathKeepsWhatTheDecisionSaid() {
        val listing = Evidence("echap", digest, Evidence.EXACT_HASH, "surveillance-associated")
        val disagreement = ScanReport.complete(Verdict.REVIEW, digest, 69, db, listOf(listing, DocumentScan.SELF_TEST_EVIDENCE),
            EnumSet.of(Decision.Flag.DISAGREEMENT))
        val corrected = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest, 69, db, emptyList(),
            EnumSet.of(Decision.Flag.WITHDRAWN, Decision.Flag.SET_ASIDE))
        for (report in listOf(disagreement, corrected)) {
            val c = controller()
            c.start { DocumentResult(report) }
            worker.runNext(); ui.drain()
            assertEquals(ScreenState.Done(report), controller().state)
        }
    }

    /** Issue 10.4: a rule's explanation, each review, what was confirmed and the rule set checked are kept. */
    @Test fun processDeathKeepsEvidenceReviewsAndTheRuleSet() {
        val listing = Evidence("echap", digest, Evidence.EXACT_HASH, "surveillance-associated")
        val confirmed = Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "Sends text messages without asking.",
            Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)
        val held = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", null,
            Review("lab-reviewer", "independent-lab", "2026-11-30", false), false)
        val high = ScanReport.complete(Verdict.HIGH_CONFIDENCE, digest, 69, db, listOf(listing, confirmed), emptySet(), 7L)
        val review = ScanReport.complete(Verdict.REVIEW, digest, 69, db, listOf(held), emptySet(), 1L)
        for (report in listOf(high, review)) {
            val c = controller()
            c.start { DocumentResult(report) }
            worker.runNext(); ui.drain()
            assertEquals(ScreenState.Done(report), controller().state)
        }
    }

    /** State saved before issue 10.4 has four fields per piece of evidence and no rule set: it was checked against none. */
    @Test fun stateSavedBeforeRulesRestoresWithoutThem() {
        val listed = ScanReport.complete(Verdict.REVIEW, digest, 69, db,
            listOf(Evidence("echap", digest, Evidence.EXACT_HASH, "surveillance-associated")))
        val c = controller()
        c.start { DocumentResult(listed) }
        worker.runNext(); ui.drain()
        val sep = Char(31).toString()
        store.map["report.evidence"] = ArrayList((store.map["report.evidence"] as List<*>).map { "$it".split(sep).take(4).joinToString(sep) })
        store.map.remove("report.rules")
        assertEquals(ScreenState.Done(listed), controller().state)
    }

    /** Saved evidence and rule sets are read back as strictly as the engine writes them. */
    @Test fun savedReviewsTheEngineCannotHaveWrittenFallBackToReady() {
        val confirmed = Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "Sends text messages without asking.",
            Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)
        val high = ScanReport.complete(Verdict.HIGH_CONFIDENCE, digest, 69, db, listOf(confirmed), emptySet(), 7L)
        val sep = Char(31).toString()
        fun fields(m: MutableMap<String, Any?>, change: (MutableList<String>) -> Unit) {
            m["report.evidence"] = ArrayList((m["report.evidence"] as List<*>).map { "$it".split(sep).toMutableList().also(change).joinToString(sep) })
        }
        val corruptions = listOf<(MutableMap<String, Any?>) -> Unit>(
            { m -> fields(m) { it[8] = "yes" } },                   // promotes is true or false
            { m -> fields(m) { it[8] = "false" } },                 // confirmed needs a review that promotes
            { m -> fields(m) { it[9] = "maybe" } },
            { m -> fields(m) { it[4] = "Two" + Char(10) + "lines." } }, // an explanation is one line of printable ASCII
            { m -> fields(m) { it[7] = "2026-02-30" } },            // a review's date exists
            { m -> fields(m) { it.removeAt(9) } },                  // ten fields, or the four of older state
            { m -> fields(m) { it[5] = ""; it[6] = ""; it[7] = ""; it[8] = "" } }, // confirmed without a review
            { it["report.rules"] = 0L },
            { it["report.rules"] = "7" },
            { it["report.verdict"] = "REVIEW" },                    // confirmed evidence is high confidence
        )
        val held = ScanReport.complete(Verdict.REVIEW, digest, 69, db, listOf(Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware",
            null, Review("lab-reviewer", "independent-lab", "2026-11-30", false), false)), emptySet(), 1L)
        // A review that holds, and evidence it did not confirm, are written "false", exactly.
        val strict = listOf<(MutableMap<String, Any?>) -> Unit>({ m -> fields(m) { it[8] = "False" } }, { m -> fields(m) { it[9] = "FALSE" } })
        for ((n, corrupt) in (corruptions.map { high to it } + strict.map { held to it }).withIndex()) {
            val (report, change) = corrupt
            val c = controller()
            c.start { DocumentResult(report) }
            worker.runNext(); ui.drain()
            assertEquals(ScreenState.Done(report), controller().state)
            change(store.map)
            assertEquals("corruption $n", ScreenState.Ready, controller().state)
        }
    }

    @Test fun stateSavedBeforeFlagsRestoresWithNone() {
        val c = controller()
        c.start { DocumentResult(clean) }
        worker.runNext(); ui.drain()
        store.map.remove("report.flags")
        assertEquals(ScreenState.Done(clean), controller().state)
    }

    /** Saved state is read back as strictly as the engine writes it: anything else starts over. */
    @Test fun savedStateTheEngineCannotHaveWrittenFallsBackToReady() {
        val listed = ScanReport.complete(Verdict.REVIEW, digest, 69, db,
            listOf(Evidence("echap", digest, Evidence.EXACT_HASH, "surveillance-associated")))
        val corruptions = listOf<(MutableMap<String, Any?>) -> Unit>(
            { it["report.flags"] = arrayListOf("NOT_A_FLAG") },
            { it["report.flags"] = arrayListOf("DISAGREEMENT") },     // a disagreement needs both sides
            { m -> m["report.evidence"] = ArrayList((m["report.evidence"] as List<*>).map { "$it".replace("surveillance-associated", "trojan") }) },
            { m -> m["report.evidence"] = ArrayList((m["report.evidence"] as List<*>).map { "$it".replace("exact-hash", "exact-ish") }) },
        )
        for ((n, corrupt) in corruptions.withIndex()) {
            val c = controller()
            c.start { DocumentResult(listed) }
            worker.runNext(); ui.drain()
            assertEquals(ScreenState.Done(listed), controller().state)
            corrupt(store.map)
            assertEquals("corruption $n", ScreenState.Ready, controller().state)
        }
    }

    @Test fun rejectedSelectionIsIncomplete() {
        val c = controller()
        c.reject(Reason.UNAVAILABLE)
        assertEquals(Reason.UNAVAILABLE, (c.state as ScreenState.Done).report.reason)
    }

    @Test fun corruptSavedStateFallsBackToReady() {
        store.map["phase"] = "done"
        store.map["report.verdict"] = "NOT_A_VERDICT"
        assertEquals(ScreenState.Ready, controller().state)
    }
    @Test fun aSignatureCheckIsPublishedWithItsReport() {
        val c = controller()
        c.start { DocumentResult(clean, checkedApk) }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean, checkedApk), c.state)
        assertEquals(listOf(ScreenState.Busy, ScreenState.Done(clean, checkedApk)), published)
    }

    @Test fun processDeathKeepsTheReportButNotWhatTheApkSays() {
        val c = controller()
        c.start { DocumentResult(clean, checkedApk) }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean, ApkCheck.NotKept), controller().state)
        // Nothing read from inside the APK is saved: neither the name it gives nor its signers.
        val saved = store.map.values.joinToString(" ")
        assertFalse(saved, saved.contains(APK_PACKAGE))
        assertFalse(saved, saved.contains(APK_SIGNER))
    }

    @Test fun aReportWithoutASignatureCheckRestoresWithoutOne() {
        val c = controller()
        c.start { DocumentResult(clean, checkedApk) }
        worker.runNext(); ui.drain()
        c.start { DocumentResult(clean) }
        worker.runNext(); ui.drain()
        assertEquals("a later scan clears the saved check", ScreenState.Done(clean), controller().state)
        store.map.remove("report.apk")
        assertEquals("state saved by an earlier version", ScreenState.Done(clean), controller().state)
    }

    /** Issue 11.1: two files inside a ZIP, one matched for review and one encrypted, so not read. */
    private val flaggedArchive = ArchiveCheck.Listed(
        ArchiveReport.of(
            ArchiveListing(
                listOf(
                    ArchiveListing.Member(listOf(MEMBER_NAME), MEMBER_DIGEST, 69, emptySet(), null),
                    ArchiveListing.Member(listOf("locked.txt"), null, 0, EnumSet.of(ArchiveEvent.ENCRYPTED), null),
                ),
                emptySet(),
                2,
            ),
            listOf(ScanReport.complete(Verdict.REVIEW, MEMBER_DIGEST, 69, db, listOf(Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware"))), null),
        ),
    )

    @Test fun anArchiveCheckIsPublishedWithItsReport() {
        val c = controller()
        c.start { DocumentResult(clean, null, flaggedArchive) }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean, null, flaggedArchive), c.state)
        assertEquals(listOf(ScreenState.Busy, ScreenState.Done(clean, null, flaggedArchive)), published)
    }

    /** After the process dies, an archive's verdict and coverage are kept, so the result still says what was found, but nothing named inside it. */
    @Test fun processDeathKeepsTheArchivesVerdictButNoNameFromInsideIt() {
        val c = controller()
        c.start { DocumentResult(clean, null, flaggedArchive) }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean, null, ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.PARTIAL)), controller().state)
        val saved = store.map.values.joinToString(" ")
        assertFalse(saved, saved.contains(MEMBER_NAME))
        assertFalse(saved, saved.contains("locked.txt"))
        assertFalse(saved, saved.contains(MEMBER_DIGEST))
        assertFalse(saved, saved.contains("lab-11"))
        // What was restored is saved again as it was.
        assertEquals(ScreenState.Done(clean, null, ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.PARTIAL)), controller().state)
    }

    @Test fun anArchiveThatWasNotCopiedRestoresAsSuch() {
        val c = controller()
        c.start { DocumentResult(clean, ApkCheck.NotCopied, ArchiveCheck.NotCopied) }
        worker.runNext(); ui.drain()
        assertEquals(ScreenState.Done(clean, ApkCheck.NotKept, ArchiveCheck.NotCopied), controller().state)
    }

    @Test fun aReportWithoutAnArchiveCheckRestoresWithoutOne() {
        val c = controller()
        c.start { DocumentResult(clean, null, flaggedArchive) }
        worker.runNext(); ui.drain()
        c.start { DocumentResult(clean) }
        worker.runNext(); ui.drain()
        assertEquals("a later scan clears the saved check", ScreenState.Done(clean), controller().state)
        store.map.remove("report.archive")
        assertEquals("state saved by an earlier version", ScreenState.Done(clean), controller().state)
    }

    /** Only what an archive check can produce is restored: anything else restores the empty screen. */
    @Test fun savedArchiveStateTheEngineCannotHaveWrittenFallsBackToReady() {
        val c = controller()
        c.start { DocumentResult(clean, null, flaggedArchive) }
        worker.runNext(); ui.drain()
        val good = HashMap(store.map)
        listOf(
            arrayListOf("NONE", "COMPLETE"),
            arrayListOf("NO_KNOWN_MATCH", "PARTIAL"),
            arrayListOf("REVIEW", "INCOMPLETE"),
            arrayListOf("NO_KNOWN_MATCH", "INCOMPLETE"),
            arrayListOf("SUSPICIOUS", "PARTIAL"),
            arrayListOf("REVIEW"),
            arrayListOf("REVIEW", "PARTIAL", "notes.txt"),
            arrayListOf("not-kept"),
            "not-copied",
        ).forEach { saved ->
            store.map.clear(); store.map.putAll(good)
            store.map["report.archive"] = saved
            assertEquals(saved.toString(), ScreenState.Ready, controller().state)
        }
        store.map.clear(); store.map.putAll(good)
        store.map["report.coverage"] = "INCOMPLETE"
        store.map["report.reason"] = "CANCELLED"
        assertEquals("a scan without a verdict checked nothing inside", ScreenState.Ready, controller().state)
        store.map.clear(); store.map.putAll(good)
        assertEquals(ScreenState.Done(clean, null, ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.PARTIAL)), controller().state)
    }

    private companion object {
        const val APK_PACKAGE = "org.example.harmless"
        val APK_SIGNER = "e".repeat(64)
        const val MEMBER_NAME = "invoice-harmless.txt"
        val MEMBER_DIGEST = "7".repeat(64)
    }
}

/** Shared constant for tests: SHA-256 of fixtures/self-test.txt. */
object DocumentScanSelfTest {
    const val MARKER = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07"
}
