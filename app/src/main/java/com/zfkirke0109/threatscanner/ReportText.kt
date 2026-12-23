package com.zfkirke0109.threatscanner

import android.content.Context
import android.text.format.Formatter
import androidx.annotation.StringRes
import com.zfkirke0109.threatscanner.engine.policy.Category
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Kind
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkText
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.ArchiveText
import com.zfkirke0109.threatscanner.packages.Space

/** Renders engine reports. The engine decides; this object only chooses localized words. */
object ReportText {
    /** Issue 11.3: [full] lists every file inside a picked archive that matched or was not checked, for the details screen. */
    fun render(context: Context, state: ScreenState, full: Boolean = false): String = when (state) {
        ScreenState.Ready -> context.getString(R.string.ready)
        ScreenState.Busy -> context.getString(R.string.busy)
        is ScreenState.Done -> {
            val space = if (full) Space.details() else Space.summary()
            render(context, state.report, state.archive) +
                (state.apk?.let { "\n\n" + ApkText.render(context, it, space) } ?: "") +
                (state.archive?.let { "\n\n" + ArchiveText.render(context, it, space) } ?: "")
        }
    }

    /**
     * Issue 11.1: when the files inside an archive found more than the archive's own hash, or were not all checked while
     * it found no threat, that leads the result, so "no known match" is never said alone about such an archive.
     */
    fun render(context: Context, report: ScanReport, archive: ArchiveCheck? = null): String {
        if (report.coverage == Coverage.INCOMPLETE) return context.getString(reasonText(report.reason))
        val paragraphs = listOfNotNull(archive?.let { ArchiveText.lead(context, report.verdict, it) }).toMutableList()
        paragraphs +=
            when (report.verdict) {
                Verdict.SELF_TEST -> context.getString(R.string.marker)
                Verdict.REVIEW -> review(context, report)
                Verdict.HIGH_CONFIDENCE -> highConfidence(context, report)
                Verdict.NO_KNOWN_MATCH -> context.getString(R.string.no_match)
                Verdict.NONE -> error("A complete report always has a verdict")
            }
        val evidence = evidenceLines(context, report)
        if (evidence.isNotEmpty()) paragraphs += (listOf(context.getString(R.string.evidence)) + evidence).joinToString("\n")
        val notes = notes(context, report)
        if (notes.isNotEmpty()) paragraphs += notes.joinToString("\n")
        val db = report.database
        return context.getString(
            R.string.details,
            paragraphs.joinToString("\n\n"),
            report.sha256,
            Formatter.formatFileSize(context, report.bytesRead),
            context.resources.getQuantityString(R.plurals.indicator_count, db.count, db.count),
            db.revision,
            db.sourceDate,
            report.rules?.let { context.getString(R.string.rules_checked, it) } ?: context.getString(R.string.rules_unchecked),
        )
    }

    /**
     * Issue 10.4: high confidence names each category that an independent reviewer confirmed, the most serious first.
     * The engine marks what was confirmed; this never works it out again.
     */
    private fun highConfidence(context: Context, report: ScanReport): String {
        val sentences = mutableListOf(context.getString(R.string.high_confidence))
        report.evidence.filter { it.confirmed }.map { Category.of(it.category) }.distinct().sortedBy(::seriousness)
            .forEach { category -> confirmedText(category)?.let { sentences += context.getString(it) } }
        sentences += context.getString(R.string.high_confidence_act)
        return sentences.joinToString(" ")
    }

    /** What high confidence says about a confirmed category. Only harmful categories can be confirmed. */
    @StringRes
    private fun confirmedText(category: Category): Int? = when (category) {
        Category.MALWARE -> R.string.confirmed_malware
        Category.SURVEILLANCE -> R.string.confirmed_surveillance
        Category.PUA, Category.KNOWN_GOOD, Category.TEST_MARKER -> null
    }

    /**
     * Issue 10.3: a review names each category of threat its evidence has, the most serious first, and says when its
     * sources disagree. It never claims more than a source said: a review is not a confirmed finding.
     */
    private fun review(context: Context, report: ScanReport): String {
        val sentences = mutableListOf(context.getString(R.string.review))
        if (Decision.Flag.DISAGREEMENT in report.flags) sentences += context.getString(R.string.review_disagreement)
        report.evidence.map { Category.of(it.category) }.distinct().sortedBy(::seriousness)
            .forEach { category -> reviewText(category)?.let { sentences += context.getString(it) } }
        return sentences.joinToString(" ")
    }

    private fun seriousness(category: Category): Int = when (category) {
        Category.MALWARE -> 0
        Category.SURVEILLANCE -> 1
        Category.PUA -> 2
        Category.KNOWN_GOOD, Category.TEST_MARKER -> 3
    }

    /** What a review says about a category of threat; the other side of a disagreement is in its evidence. */
    @StringRes
    private fun reviewText(category: Category): Int? = when (category) {
        Category.MALWARE -> R.string.review_malware
        Category.SURVEILLANCE -> R.string.review_surveillance
        Category.PUA -> R.string.review_pua
        Category.KNOWN_GOOD, Category.TEST_MARKER -> null
    }

    /**
     * One line per piece of evidence: what it says, how much it pins down, its source and its record. A record named by
     * the file's own digest is not repeated, because the digest is shown with the result. Issue 10.4: under it, indented,
     * a rule's explanation and the record's review, and whether that review confirmed the result. Explanations and
     * names are data, shown as written.
     */
    fun evidenceLines(context: Context, report: ScanReport): List<String> = report.evidence.flatMap { e ->
        val category = context.getString(categoryText(Category.of(e.category)))
        val strength = context.getString(strengthText(Kind.of(e.strength)))
        val line = if (e.evidenceId == report.sha256) {
            context.getString(R.string.evidence_line, category, strength, e.source)
        } else {
            context.getString(R.string.evidence_line_record, category, strength, e.source, e.evidenceId)
        }
        val review = e.review?.let { r ->
            context.getString(if (e.confirmed) R.string.evidence_confirmed else R.string.evidence_reviewed, r.reviewer, r.independenceGroup, r.date)
        }
        listOf(line) + listOfNotNull(e.explanation?.let { context.getString(R.string.evidence_explanation, it) }, review).map { INDENT + it }
    }

    /** How far a piece of evidence's explanation and review are indented under it. */
    private const val INDENT = "  "

    /** Whatever else the decision says, one line each. A disagreement is said in the headline instead. */
    fun notes(context: Context, report: ScanReport): List<String> = report.flags.mapNotNull { flag ->
        when (flag) {
            Decision.Flag.WITHDRAWN -> R.string.flag_withdrawn
            Decision.Flag.SET_ASIDE -> R.string.flag_set_aside
            Decision.Flag.EXCEPTED -> R.string.flag_excepted
            Decision.Flag.DISAGREEMENT -> null
        }?.let { context.getString(it) }
    }

    @StringRes
    fun categoryText(category: Category): Int = when (category) {
        Category.TEST_MARKER -> R.string.category_test_marker
        Category.KNOWN_GOOD -> R.string.category_known_good
        Category.SURVEILLANCE -> R.string.category_surveillance
        Category.PUA -> R.string.category_pua
        Category.MALWARE -> R.string.category_malware
    }

    @StringRes
    fun strengthText(kind: Kind): Int = when (kind) {
        Kind.EXACT_FILE -> R.string.strength_exact_hash
        Kind.RELEASE -> R.string.strength_release
        Kind.SIGNER -> R.string.strength_signer
        Kind.PACKAGE_NAME -> R.string.strength_package_name
        Kind.PERMISSION -> R.string.strength_permission
        Kind.MANIFEST -> R.string.strength_manifest
    }

    fun reasonText(reason: Reason?): Int = when (reason) {
        Reason.CANCELLED -> R.string.cancelled
        Reason.TIMED_OUT -> R.string.timed_out
        Reason.OVERSIZE -> R.string.oversize
        Reason.ACCESS_DENIED -> R.string.access_failed
        Reason.READ_ERROR -> R.string.unreadable
        Reason.STALLED -> R.string.stalled
        Reason.UNAVAILABLE -> R.string.unavailable
        Reason.DATABASE_UNAVAILABLE -> R.string.seed_failed
        Reason.INTERRUPTED -> R.string.interrupted
        Reason.CHANGED -> R.string.changed
        null -> error("An incomplete report always has a reason")
    }
}
