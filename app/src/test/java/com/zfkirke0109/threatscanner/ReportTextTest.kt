package com.zfkirke0109.threatscanner

import android.text.format.Formatter
import com.zfkirke0109.threatscanner.engine.policy.Category
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Kind
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 10.3: a result says what kind of evidence it rests on. Surveillance-associated, potentially unwanted,
 * malware and the test marker each have their own words; a review whose sources disagree says so and lists both
 * sides; and whatever else the decision says is shown. The engine decides; these are only the words.
 */
@RunWith(RobolectricTestRunner::class)
class ReportTextTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    /** A synthetic digest: no real file has it. */
    private val file = "5".repeat(64)

    private fun evidence(category: String, strength: String = Evidence.EXACT_HASH, source: String = "echap", id: String = file) =
        Evidence(source, id, strength, category)

    private fun report(verdict: Verdict, evidence: List<Evidence>, flags: Set<Decision.Flag> = emptySet()) =
        ScanReport.complete(verdict, file, 69, db, evidence, flags)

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
            """.trimIndent(),
            render(report(Verdict.REVIEW, listOf(evidence("surveillance-associated")))),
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

    @Test
    fun highConfidenceAndTheMarkerListTheirEvidence() {
        assertEquals(
            """
            High-confidence finding from independently reviewed evidence. Review the details before acting.

            Evidence
            Malware · exact file hash · from lab · record lab-77
            """.trimIndent(),
            top(report(Verdict.HIGH_CONFIDENCE, listOf(evidence("malware", source = "lab", id = "lab-77")))),
        )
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
}
