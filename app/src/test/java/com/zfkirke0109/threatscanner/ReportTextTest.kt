package com.zfkirke0109.threatscanner

import android.text.format.Formatter
import com.zfkirke0109.threatscanner.engine.policy.Category
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Kind
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 10.3: a result says what kind of evidence it rests on. Surveillance-associated, potentially unwanted,
 * malware and the test marker each have their own words; a review whose sources disagree says so and lists both
 * sides; and whatever else the decision says is shown. Issue 10.4: a high-confidence result names what an independent
 * reviewer confirmed, a rule's explanation and each review are shown as written, and the result names the rule set it
 * was checked against. The engine decides; these are only the words.
 */
@RunWith(RobolectricTestRunner::class)
class ReportTextTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    /** A synthetic digest: no real file has it. */
    private val file = "5".repeat(64)

    private fun evidence(category: String, strength: String = Evidence.EXACT_HASH, source: String = "echap", id: String = file) =
        Evidence(source, id, strength, category)

    private fun report(verdict: Verdict, evidence: List<Evidence>, flags: Set<Decision.Flag> = emptySet(), rules: Long? = null) =
        ScanReport.complete(verdict, file, 69, db, evidence, flags, rules)

    private val promotes = Review("lab-reviewer", "independent-lab", "2026-11-30", true)
    private val sms = Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "Sends text messages without asking.", promotes, true)

    private fun render(report: ScanReport) = ReportText.render(context, report)

    /** Everything above the digest: the headline, the evidence and whatever else the decision says. */
    private fun top(report: ScanReport) = render(report).substringBefore("\n\nSHA-256\n")

    private fun headline(report: ScanReport) = top(report).substringBefore("\n\n")

    @Test
    fun aListingIsAReviewOfASurveillanceAssociationWithItsEvidence() {
        assertEquals(
            """
            Review this file. A source associates it with surveillance apps (stalkerware or watchware). This association alone does not establish malicious use.

            Evidence
            Surveillance-associated · exact file hash · from echap

            SHA-256
            $file

            Coverage: whole file, ${Formatter.formatFileSize(context, 69)} read
            Database checked: Échap · 3228 indicators
            Source revision: 426156175adc84af7fbdd41486c046f9ecb40436
            Source commit date: 2026-10-20T19:19:33Z
            Project rules: not checked
            """.trimIndent(),
            render(report(Verdict.REVIEW, listOf(evidence("surveillance-associated")))),
        )
    }

    /** Issue 10.4: a result names the revision of the project's rule set it was checked against. */
    @Test
    fun theRuleSetCheckedIsNamed() {
        assertEquals("Project rules: revision 7", render(report(Verdict.NO_KNOWN_MATCH, emptyList(), rules = 7)).lines().last())
    }

    /** Issue 10.5: a verdict needs the indicator data and the project's rules, and a file checked without them says so. */
    @Test
    fun withoutItsDataOrRulesAFileHasNoVerdict() {
        assertEquals(
            "The local indicator database could not be verified or opened, or the project's rules could not be read. " +
                "No verdict is available.",
            render(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, 0, null)),
        )
    }

    @Test
    fun aDisagreementSaysSoAndListsBothSides() {
        val bothSides = listOf(evidence("surveillance-associated"), DocumentScan.SELF_TEST_EVIDENCE)
        assertEquals(
            """
            Review this file. Its sources disagree, so this is neither a confirmed finding nor a clean result. Both sides are listed under Evidence. A source associates it with surveillance apps (stalkerware or watchware). This association alone does not establish malicious use.

            Evidence
            Surveillance-associated · exact file hash · from echap
            Project self-test marker · exact file hash · from project-self-test · record self-test-v1
            """.trimIndent(),
            top(report(Verdict.REVIEW, bothSides, EnumSet.of(Decision.Flag.DISAGREEMENT))),
        )
        val release = Evidence("project", "vetted-release:v2", "release", "known-good")
        assertEquals(
            """
            Review this file. Its sources disagree, so this is neither a confirmed finding nor a clean result. Both sides are listed under Evidence. A source labels it malware. No independent review has confirmed this.

            Evidence
            Malware · exact file hash · from lab · record lab-77
            Known-good release · release: package, signers and version · from project · record vetted-release:v2
            """.trimIndent(),
            top(report(Verdict.REVIEW, listOf(evidence("malware", source = "lab", id = "lab-77"), release), EnumSet.of(Decision.Flag.DISAGREEMENT))),
        )
        assertEquals(
            "Review this file. Its sources disagree, so this is neither a confirmed finding nor a clean result. Both sides are listed under Evidence. " +
                "A source labels it malware. No independent review has confirmed this. " +
                "A source labels it potentially unwanted. That label alone does not say it is malicious.",
            headline(report(Verdict.REVIEW, listOf(evidence("malware"), evidence("pua", source = "store")), EnumSet.of(Decision.Flag.DISAGREEMENT))),
        )
    }

    @Test
    fun eachCategoryOfReviewHasItsOwnWords() {
        assertEquals(
            "Review this file. A source labels it potentially unwanted. That label alone does not say it is malicious.",
            headline(report(Verdict.REVIEW, listOf(evidence("pua")))),
        )
        assertEquals(
            "Review this file. A source labels it malware. No independent review has confirmed this.",
            headline(report(Verdict.REVIEW, listOf(evidence("malware")))),
        )
        // Every category a review rests on is named, the most serious first, whatever the order of the evidence.
        assertEquals(
            """
            Review this file. A source labels it malware. No independent review has confirmed this. A source associates it with surveillance apps (stalkerware or watchware). This association alone does not establish malicious use.

            Evidence
            Surveillance-associated · exact file hash · from echap
            Malware · permission · from rules · record watch-sms:v1
            """.trimIndent(),
            top(report(Verdict.REVIEW, listOf(evidence("surveillance-associated"), evidence("malware", "permission", "rules", "watch-sms:v1")))),
        )
    }

    /** Issue 10.4: high confidence names each category a reviewer confirmed, the most serious first, and by whom. */
    @Test
    fun highConfidenceNamesWhatAReviewerConfirmed() {
        assertEquals(
            """
            High-confidence finding. A source labels it malware, and an independent reviewer confirmed that label. Review the details before acting.

            Evidence
            Surveillance-associated · exact file hash · from echap
            Malware · exact file hash · from lab · record lab-77:v2
              The rule says: Sends text messages without asking.
              Confirmed by lab-reviewer (independent-lab) on 2026-11-30, independently of its source.
            """.trimIndent(),
            top(report(Verdict.HIGH_CONFIDENCE, listOf(evidence("surveillance-associated"), sms), rules = 7)),
        )
        val watch = Evidence("lab-b", "watch-1:v1", Evidence.EXACT_HASH, "surveillance-associated", null,
            Review("lab-a-reviewer", "lab-a", "2026-11-02", true), true)
        assertEquals(
            "High-confidence finding. A source labels it malware, and an independent reviewer confirmed that label. " +
                "A source associates it with surveillance apps (stalkerware or watchware), and an independent reviewer confirmed that association. " +
                "Review the details before acting.",
            headline(report(Verdict.HIGH_CONFIDENCE, listOf(watch, sms))),
        )
    }

    /** A rule's explanation and a review are data: shown as written, never as markup or a format. */
    @Test
    fun aRulesExplanationAndItsReviewAreShownAsWritten() {
        val held = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", "Shows <b>ads</b> at 100% and %1\$s.",
            Review("lab-reviewer", "independent-lab", "2026-11-30", false), false)
        assertEquals(
            """
            Evidence
            Malware · exact file hash · from lab · record lab-12:v1
              The rule says: Shows <b>ads</b> at 100% and %1${'$'}s.
              Reviewed by lab-reviewer (independent-lab) on 2026-11-30, without confirming this result.
            """.trimIndent(),
            top(report(Verdict.REVIEW, listOf(held))).substringAfter("\n\n"),
        )
    }

    @Test
    fun theMarkerListsItsEvidence() {
        assertEquals(
            """
            Harmless project self-test marker recognized.

            Evidence
            Project self-test marker · exact file hash · from project-self-test · record self-test-v1
            """.trimIndent(),
            top(report(Verdict.SELF_TEST, listOf(DocumentScan.SELF_TEST_EVIDENCE))),
        )
    }

    @Test
    fun whatElseTheDecisionSaysIsShown() {
        assertEquals(
            "No known match in this database. The whole-file hash was checked. Other threats may be present.",
            top(report(Verdict.NO_KNOWN_MATCH, emptyList())),
        )
        assertEquals(
            """
            No known match in this database. The whole-file hash was checked. Other threats may be present.

            A source withdrew a record that matched. It is no longer counted.
            This is a release the project vetted as known good, so weaker signals that matched it were set aside: a signing certificate, package name, permission or manifest component.
            """.trimIndent(),
            top(report(Verdict.NO_KNOWN_MATCH, emptyList(), EnumSet.of(Decision.Flag.WITHDRAWN, Decision.Flag.SET_ASIDE))),
        )
        assertEquals(
            """
            Review this file. A source associates it with surveillance apps (stalkerware or watchware). This association alone does not establish malicious use.

            Evidence
            Surveillance-associated · exact file hash · from echap

            An exception you set covers this evidence. It does not change the result.
            """.trimIndent(),
            top(report(Verdict.REVIEW, listOf(evidence("surveillance-associated")), EnumSet.of(Decision.Flag.EXCEPTED))),
        )
    }

    @Test
    fun everyCategoryAndStrengthHasItsOwnWords() {
        val categories = Category.values().map { context.getString(ReportText.categoryText(it)) }
        assertEquals(categories.toString(), Category.values().size, categories.toSet().size)
        val strengths = Kind.values().map { context.getString(ReportText.strengthText(it)) }
        assertEquals(strengths.toString(), Kind.values().size, strengths.toSet().size)
    }

    private fun done(report: ScanReport, archive: ArchiveCheck, apk: ApkCheck? = null) =
        ReportText.render(context, ScreenState.Done(report, apk, archive))

    private val clean get() = report(Verdict.NO_KNOWN_MATCH, emptyList())

    private val noMatch = "No known match in this database. The whole-file hash was checked. Other threats may be present."

    /** Issue 11.1: what was found inside an archive leads the result when the archive's own hash found less. */
    @Test
    fun aFindingInsideAnArchiveLeadsTheResult() {
        mapOf(
            Verdict.HIGH_CONFIDENCE to "A file inside this archive has a high-confidence finding.",
            Verdict.REVIEW to "A file inside this archive needs review.",
            Verdict.SELF_TEST to "A file inside this archive is the harmless project self-test marker.",
        ).forEach { (verdict, lead) ->
            val text = done(clean, ArchiveCheck.NotKept(verdict, Coverage.COMPLETE))
            assertEquals(lead, text.substringBefore("\n\n"))
            assertTrue(text, text.contains("\n\n$noMatch\n\n"))
        }
    }

    /** "No known match" is never said alone about an archive whose contents were not all checked. */
    @Test
    fun noKnownMatchIsNeverSaidAloneWhenTheContentsWereNotCheckedCompletely() {
        listOf(ArchiveCheck.NotKept(Verdict.NONE, Coverage.PARTIAL), ArchiveCheck.NotKept(Verdict.NONE, Coverage.INCOMPLETE)).forEach { check ->
            assertEquals(check.toString(), "The contents of this archive were not checked completely.", done(clean, check).substringBefore("\n\n"))
        }
        assertEquals(
            "A file inside this archive needs review. The contents of this archive were not checked completely.",
            done(clean, ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.PARTIAL)).substringBefore("\n\n"),
        )
        assertEquals(
            "The contents of this archive were not checked: there was not enough free storage for the private copy the check reads.",
            done(clean, ArchiveCheck.NotCopied, ApkCheck.NotCopied).substringBefore("\n\n"),
        )
        val marker = report(Verdict.SELF_TEST, listOf(DocumentScan.SELF_TEST_EVIDENCE))
        assertEquals("the marker is no threat either", "The contents of this archive were not checked completely.",
            done(marker, ArchiveCheck.NotKept(Verdict.NONE, Coverage.PARTIAL)).substringBefore("\n\n"))
    }

    /** The file's own finding keeps the lead unless the archive found something more serious. */
    @Test
    fun aFileFindingAtLeastAsSeriousKeepsTheLead() {
        val high = report(Verdict.HIGH_CONFIDENCE, listOf(sms))
        assertTrue(done(high, ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.PARTIAL)).startsWith("High-confidence finding."))
        val review = report(Verdict.REVIEW, listOf(evidence("malware")))
        assertTrue(done(review, ArchiveCheck.NotKept(Verdict.NONE, Coverage.PARTIAL)).startsWith("Review this file."))
        assertTrue(done(review, ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.COMPLETE)).startsWith("Review this file."))
        assertTrue(done(review, ArchiveCheck.NotCopied).startsWith("Review this file."))
        assertEquals("A file inside this archive has a high-confidence finding.",
            done(review, ArchiveCheck.NotKept(Verdict.HIGH_CONFIDENCE, Coverage.COMPLETE)).substringBefore("\n\n"))
    }

    @Test
    fun aCompleteCheckWithNoMatchInsideAddsNoLeadAndItsSectionComesLast() {
        val text = done(clean, ArchiveCheck.NotKept(Verdict.NO_KNOWN_MATCH, Coverage.COMPLETE), ApkCheck.NotKept)
        assertEquals(noMatch, text.substringBefore("\n\n"))
        assertTrue(text, text.indexOf("\n\nApp signature\n") in 0 until text.indexOf("\n\nFiles inside this archive\n"))
        assertTrue(text, text.endsWith("\n\nFiles inside this archive\nWhat was found inside was not kept. Choose the file again to see it."))
    }

    /** A scan without a verdict checked nothing inside; its reason stands alone. */
    @Test
    fun anIncompleteScanSaysOnlyWhy() {
        assertEquals(
            ReportText.render(context, ScanReport.incomplete(Reason.CANCELLED, 0, null)),
            ReportText.render(context, ScreenState.Done(ScanReport.incomplete(Reason.CANCELLED, 0, null))),
        )
    }
}
