package com.zfkirke0109.threatscanner.packages

import android.content.Context
import androidx.annotation.StringRes
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveReader
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.text.NumberFormat
import java.util.Locale

/**
 * Issue 11.1: the words for the check of the files inside a picked ZIP or APK. Every finding is named with its evidence,
 * the most serious first; every file that was not checked is counted and grouped by why; and what other apps may read
 * differently is listed. Each name is data from the file: its control, formatting and invisible characters are shown
 * as code points, so that nothing in a name can reorder, hide or break the text around it, or look like the screen's
 * own marks. The engine decides; this object only chooses the words.
 */
object ArchiveText {
    /** The most characters of one name shown. A longer name keeps its start and its end. */
    private const val NAME_LIMIT = 100
    private const val HEAD = 49
    private const val TAIL = 50

    /** The most names one group shows; the rest are counted. */
    private const val GROUP_LIMIT = 5

    /** The most findings shown; the rest are counted. */
    private const val FINDING_LIMIT = 10

    private const val INDENT = "  "
    private val BULLET = Char(0x2022)

    /** Separates a nested archive from a file inside it. */
    private val NEST = Char(0x203A)

    /** Marks where a long name was shortened. */
    private val ELLIPSIS = Char(0x2026)

    /** The reader's limits, as the listing used them. Only its time limit is shortened to fit the scan. */
    private val LIMITS = ArchiveReader.Limits.DEFAULT

    /**
     * What leads a picked file's result, if anything: the most serious finding inside, when it is more serious than
     * what the file's own hash found, and that the files inside were not all checked, when the file's own result is no
     * threat. "No known match" is then never said alone about an archive whose contents matched or were not checked.
     */
    fun lead(context: Context, verdict: Verdict, check: ArchiveCheck): String? {
        val threat = verdict == Verdict.HIGH_CONFIDENCE || verdict == Verdict.REVIEW
        val (inside, coverage) = when (check) {
            ArchiveCheck.NotCopied -> return if (threat) null else context.getString(R.string.archive_lead_not_copied)
            is ArchiveCheck.Listed -> check.report.verdict to check.report.coverage
            is ArchiveCheck.NotKept -> check.verdict to check.coverage
        }
        val sentences = listOfNotNull(
            findingLead(inside)?.takeIf { rank(inside) > rank(verdict) }?.let { context.getString(it) },
            context.getString(R.string.archive_lead_partial).takeIf { coverage != Coverage.COMPLETE && !threat },
        )
        return if (sentences.isEmpty()) null else sentences.joinToString(" ")
    }

    @StringRes
    private fun findingLead(verdict: Verdict): Int? = when (verdict) {
        Verdict.HIGH_CONFIDENCE -> R.string.archive_lead_high
        Verdict.REVIEW -> R.string.archive_lead_review
        Verdict.SELF_TEST -> R.string.archive_lead_marker
        Verdict.NO_KNOWN_MATCH, Verdict.NONE -> null
    }

    /** Threat evidence outranks the project's test marker, which outranks no match; no verdict ranks lowest. */
    internal fun rank(verdict: Verdict): Int = when (verdict) {
        Verdict.HIGH_CONFIDENCE -> 3
        Verdict.REVIEW -> 2
        Verdict.SELF_TEST -> 1
        Verdict.NO_KNOWN_MATCH -> 0
        Verdict.NONE -> -1
    }

    /**
     * The section that follows a picked file's result. The main screen shows the first findings and the first names of
     * each group, and counts the rest; issue 11.3: the details screen shows them [full].
     */
    fun render(context: Context, check: ArchiveCheck, full: Boolean = false): String {
        val body = when (check) {
            ArchiveCheck.NotCopied -> context.getString(R.string.archive_not_copied)
            is ArchiveCheck.NotKept -> context.getString(R.string.archive_not_kept)
            is ArchiveCheck.Listed -> listed(context, check.report, full)
        }
        return context.getString(R.string.archive_heading) + "\n" + body
    }

    private fun listed(context: Context, report: ArchiveReport, full: Boolean): String {
        val summary = listOfNotNull(summary(context, report)) + report.events.map { note(context, it) }
        val paragraphs = mutableListOf(summary.joinToString("\n"))
        findings(context, report, full)?.let { paragraphs += it }
        section(context, R.string.archive_not_checked, gaps(context, report, full))?.let { paragraphs += it }
        section(context, R.string.archive_ambiguous, ambiguities(context, report, full))?.let { paragraphs += it }
        return paragraphs.joinToString("\n\n")
    }

    /**
     * Issue 11.3, for a false-positive report about a file inside: how many files inside were checked and the archive's
     * own notes, then why the others were not, each reason with how many. It names no file.
     */
    internal fun coverageCounts(context: Context, report: ArchiveReport): String {
        val summary = mutableListOf(context.getString(R.string.archive_heading))
        if (report.members.isNotEmpty()) summary += checked(context, report)
        summary += report.events.map { note(context, it) }
        val missed = byGap(report).map { (gap, members) -> context.getString(R.string.report_group, label(context, gap), members.size) }
        return listOfNotNull(summary.joinToString("\n"), section(context, R.string.archive_not_checked, missed)).joinToString("\n\n")
    }

    /**
     * How many of the files inside were decided. An archive whose own list of files could not be read says only why,
     * in its notes.
     */
    private fun summary(context: Context, report: ArchiveReport): String? {
        if (report.members.isEmpty()) return if (report.events.isEmpty()) context.getString(R.string.archive_empty) else null
        val checked = checked(context, report)
        val noMatch = report.coverage == Coverage.COMPLETE && report.verdict == Verdict.NO_KNOWN_MATCH
        return if (noMatch) checked + " " + context.getString(R.string.archive_no_match) else checked
    }

    /** How many of the files inside, of which there is at least one, were decided. */
    private fun checked(context: Context, report: ArchiveReport): String {
        val total = report.members.size
        val decided = report.members.count { it.report?.coverage == Coverage.COMPLETE }
        return if (decided == total) {
            context.resources.getQuantityString(R.plurals.archive_checked_all, total, total)
        } else {
            context.resources.getQuantityString(R.plurals.archive_checked_some, total, decided, total)
        }
    }

    /** What kept the archive's own list of files from being whole, one line each. */
    private fun note(context: Context, event: ArchiveEvent): String = when (event) {
        ArchiveEvent.NOT_READABLE -> context.getString(R.string.archive_note_not_readable)
        ArchiveEvent.MEMBER_LIMIT -> context.getString(R.string.archive_note_member_limit, count(context, LIMITS.members))
        ArchiveEvent.UNREFERENCED_DATA -> context.getString(R.string.archive_note_unreferenced)
        ArchiveEvent.OVERLAPPING_DATA -> context.getString(R.string.archive_note_overlapping)
        ArchiveEvent.ZIP64 -> context.getString(R.string.archive_note_zip64)
        ArchiveEvent.TIMED_OUT -> context.getString(R.string.archive_note_timed_out)
        ArchiveEvent.CANCELLED -> context.getString(R.string.archive_note_cancelled)
        ArchiveEvent.READ_ERROR -> context.getString(R.string.archive_note_read_error)
        // The reader gives these for a file inside, not for the archive itself.
        ArchiveEvent.ENCRYPTED, ArchiveEvent.UNSUPPORTED_METHOD, ArchiveEvent.SYMLINK, ArchiveEvent.SPECIAL_FILE,
        ArchiveEvent.OVERSIZE, ArchiveEvent.RATIO, ArchiveEvent.TOTAL_LIMIT, ArchiveEvent.DAMAGED, ArchiveEvent.DUPLICATE_NAME,
        ArchiveEvent.AMBIGUOUS_NAME, ArchiveEvent.HEADER_MISMATCH, ArchiveEvent.CRC_MISMATCH, ArchiveEvent.TOO_DEEP,
        -> context.getString(R.string.archive_note_other)
    }

    /** Every file inside that matched, the most serious first, with its digest, its evidence and what else its decision says. */
    private fun findings(context: Context, report: ArchiveReport, full: Boolean): String? {
        val found = report.members.filter { member ->
            val scan = member.report
            scan != null && scan.coverage == Coverage.COMPLETE && scan.verdict != Verdict.NO_KNOWN_MATCH
        }.sortedByDescending { rank(it.report.verdict) }
        if (found.isEmpty()) return null
        val lines = mutableListOf(context.getString(R.string.archive_findings))
        val shown = if (full) found else found.take(FINDING_LIMIT)
        for (member in shown) {
            val scan = member.report
            lines += "$BULLET " + path(member.listed.path)
            lines += INDENT + context.getString(headline(scan.verdict))
            lines += INDENT + context.getString(R.string.archive_digest, scan.sha256)
            lines += (ReportText.evidenceLines(context, scan) + ReportText.notes(context, scan)).map { INDENT + it }
        }
        val more = found.size - shown.size
        if (more > 0) lines += context.resources.getQuantityString(R.plurals.archive_more_findings, more, more)
        return lines.joinToString("\n")
    }

    @StringRes
    internal fun headline(verdict: Verdict): Int = when (verdict) {
        Verdict.HIGH_CONFIDENCE -> R.string.high_confidence
        Verdict.REVIEW -> R.string.review
        Verdict.SELF_TEST -> R.string.marker
        Verdict.NO_KNOWN_MATCH, Verdict.NONE -> error("Only a finding is listed")
    }

    /** Why a file inside was not checked, or not all of what is inside it, in the order the screen lists them. */
    private enum class Gap {
        ENCRYPTED, UNSUPPORTED_METHOD, ZIP64, SYMLINK, SPECIAL_FILE, OVERSIZE, RATIO, TOTAL_LIMIT, TIMED_OUT,

        /** The check was cancelled before the file was read, or after it was read but before its lookup. */
        STOPPED,
        DAMAGED, READ_ERROR,

        /** Read whole, but its lookup failed. */
        LOOKUP,

        /** An archive inside, read as a file, whose own files were not listed. */
        TOO_DEEP,

        /** An archive inside whose own list of files is not whole. */
        CONTENTS,
    }

    private fun gaps(member: ArchiveReport.Member): List<Gap> {
        val scan = member.report
        val own = when {
            // A file that was not read has exactly one reason.
            scan == null -> skipped(member.listed.events.first { it.skips() })
            scan.coverage == Coverage.COMPLETE -> null
            scan.reason == Reason.CANCELLED -> Gap.STOPPED
            else -> Gap.LOOKUP
        }
        val contents = member.listed.contents
        val inside = when {
            contents == null || contents.isEmpty() -> null
            ArchiveEvent.TOO_DEEP in contents -> Gap.TOO_DEEP
            else -> Gap.CONTENTS
        }
        return listOfNotNull(own, inside)
    }

    private fun skipped(event: ArchiveEvent): Gap = when (event) {
        ArchiveEvent.ENCRYPTED -> Gap.ENCRYPTED
        ArchiveEvent.UNSUPPORTED_METHOD -> Gap.UNSUPPORTED_METHOD
        ArchiveEvent.ZIP64 -> Gap.ZIP64
        ArchiveEvent.SYMLINK -> Gap.SYMLINK
        ArchiveEvent.SPECIAL_FILE -> Gap.SPECIAL_FILE
        ArchiveEvent.OVERSIZE -> Gap.OVERSIZE
        ArchiveEvent.RATIO -> Gap.RATIO
        ArchiveEvent.TOTAL_LIMIT -> Gap.TOTAL_LIMIT
        ArchiveEvent.TIMED_OUT -> Gap.TIMED_OUT
        ArchiveEvent.CANCELLED -> Gap.STOPPED
        ArchiveEvent.DAMAGED -> Gap.DAMAGED
        ArchiveEvent.READ_ERROR -> Gap.READ_ERROR
        ArchiveEvent.DUPLICATE_NAME, ArchiveEvent.AMBIGUOUS_NAME, ArchiveEvent.HEADER_MISMATCH, ArchiveEvent.CRC_MISMATCH,
        ArchiveEvent.NOT_READABLE, ArchiveEvent.TOO_DEEP, ArchiveEvent.MEMBER_LIMIT, ArchiveEvent.UNREFERENCED_DATA,
        ArchiveEvent.OVERLAPPING_DATA,
        -> throw IllegalArgumentException("Not a reason to leave a file unread: $event")
    }

    private fun label(context: Context, gap: Gap): String = when (gap) {
        Gap.ENCRYPTED -> context.getString(R.string.archive_gap_encrypted)
        Gap.UNSUPPORTED_METHOD -> context.getString(R.string.archive_gap_method)
        Gap.ZIP64 -> context.getString(R.string.archive_gap_zip64)
        Gap.SYMLINK -> context.getString(R.string.archive_gap_symlink)
        Gap.SPECIAL_FILE -> context.getString(R.string.archive_gap_special)
        Gap.OVERSIZE -> context.getString(R.string.archive_gap_oversize, mebibytes(LIMITS.memberBytes))
        Gap.RATIO -> context.getString(R.string.archive_gap_ratio, LIMITS.ratio)
        Gap.TOTAL_LIMIT -> context.getString(R.string.archive_gap_total, mebibytes(LIMITS.totalBytes))
        Gap.TIMED_OUT -> context.getString(R.string.archive_gap_timed_out)
        Gap.STOPPED -> context.getString(R.string.archive_gap_stopped)
        Gap.DAMAGED -> context.getString(R.string.archive_gap_damaged)
        Gap.READ_ERROR -> context.getString(R.string.archive_gap_read_error)
        Gap.LOOKUP -> context.getString(R.string.archive_gap_lookup)
        Gap.TOO_DEEP -> context.getString(R.string.archive_gap_too_deep)
        Gap.CONTENTS -> context.getString(R.string.archive_gap_contents)
    }

    /** Every file inside that was not checked, grouped by why; one inside an archive that was can be listed twice. */
    private fun gaps(context: Context, report: ArchiveReport, full: Boolean): List<String> =
        byGap(report).flatMap { (gap, members) -> group(context, label(context, gap), members, full) }

    /** The files inside that were not checked, by why, in the order the screen lists the reasons. */
    private fun byGap(report: ArchiveReport): List<Pair<Gap, List<ArchiveReport.Member>>> {
        val byGap = report.members.flatMap { member -> gaps(member).map { it to member } }.groupBy({ it.first }, { it.second })
        return Gap.values().filter { it in byGap }.map { it to byGap.getValue(it) }
    }

    /** What another app may read differently about a file inside, whether or not it was checked. */
    @StringRes
    private fun ambiguity(event: ArchiveEvent): Int? = when (event) {
        ArchiveEvent.DUPLICATE_NAME -> R.string.archive_same_name
        ArchiveEvent.AMBIGUOUS_NAME -> R.string.archive_ambiguous_name
        ArchiveEvent.HEADER_MISMATCH -> R.string.archive_header_mismatch
        ArchiveEvent.CRC_MISMATCH -> R.string.archive_crc_mismatch
        // Why a file was not read is said under "Not checked"; the rest are an archive's own, said in its notes.
        ArchiveEvent.ENCRYPTED, ArchiveEvent.UNSUPPORTED_METHOD, ArchiveEvent.ZIP64, ArchiveEvent.SYMLINK,
        ArchiveEvent.SPECIAL_FILE, ArchiveEvent.OVERSIZE, ArchiveEvent.RATIO, ArchiveEvent.TOTAL_LIMIT, ArchiveEvent.TIMED_OUT,
        ArchiveEvent.CANCELLED, ArchiveEvent.DAMAGED, ArchiveEvent.READ_ERROR, ArchiveEvent.NOT_READABLE, ArchiveEvent.TOO_DEEP,
        ArchiveEvent.MEMBER_LIMIT, ArchiveEvent.UNREFERENCED_DATA, ArchiveEvent.OVERLAPPING_DATA,
        -> null
    }

    private fun ambiguities(context: Context, report: ArchiveReport, full: Boolean): List<String> = ArchiveEvent.values().flatMap { event ->
        val label = ambiguity(event)
        val members = if (label == null) emptyList() else report.members.filter { event in it.listed.events }
        if (label == null || members.isEmpty()) emptyList() else group(context, context.getString(label), members, full)
    }

    /** A group's reason and count, then its names: the first ones and how many more there are, or all of them. */
    private fun group(context: Context, label: String, members: List<ArchiveReport.Member>, full: Boolean): List<String> {
        val lines = mutableListOf(context.getString(R.string.archive_group, label, members.size))
        val shown = if (full) members else members.take(GROUP_LIMIT)
        shown.forEach { lines += "$BULLET " + path(it.listed.path) }
        val more = members.size - shown.size
        if (more > 0) lines += context.resources.getQuantityString(R.plurals.archive_more_names, more, more)
        return lines
    }

    private fun section(context: Context, @StringRes heading: Int, lines: List<String>): String? =
        if (lines.isEmpty()) null else (listOf(context.getString(heading)) + lines).joinToString("\n")

    private fun mebibytes(bytes: Long): Long = bytes shr 20

    private fun count(context: Context, n: Int): String = NumberFormat.getIntegerInstance(context.resources.configuration.locales[0]).format(n)

    /** A file's path inside the archive: each name shown visibly, nested names separated by the screen's own mark. */
    internal fun path(path: List<String>): String = path.joinToString(" $NEST ") { visible(it) }

    /**
     * A name as the screen shows it: control, formatting, separator, surrogate, private-use, unassigned and default
     * ignorable characters, and the screen's own marks, as [U+XXXX]; the space and everything else as written. A name
     * longer than [NAME_LIMIT] keeps its start and its end around an ellipsis, never cutting a character or a code.
     */
    internal fun visible(name: String): String {
        val units = mutableListOf<String>()
        var i = 0
        while (i < name.length) {
            val codePoint = name.codePointAt(i)
            units += if (shown(codePoint)) String(Character.toChars(codePoint)) else "[U+" + String.format(Locale.ROOT, "%04X", codePoint) + "]"
            i += Character.charCount(codePoint)
        }
        if (units.sumOf { it.length } <= NAME_LIMIT) return units.joinToString("")
        val head = StringBuilder()
        for (unit in units) {
            if (head.length + unit.length > HEAD) break
            head.append(unit)
        }
        val tail = ArrayDeque<String>()
        var tailLength = 0
        for (unit in units.asReversed()) {
            if (tailLength + unit.length > TAIL) break
            tail.addFirst(unit)
            tailLength += unit.length
        }
        return head.toString() + ELLIPSIS + tail.joinToString("")
    }

    private fun shown(codePoint: Int): Boolean {
        if (codePoint == ' '.code) return true
        if (Character.getType(codePoint) in HIDDEN_TYPES) return false
        if (DEFAULT_IGNORABLE.any { codePoint in it }) return false
        return codePoint != NEST.code && codePoint != ELLIPSIS.code
    }

    private val HIDDEN_TYPES = setOf(
        Character.CONTROL, Character.FORMAT, Character.SURROGATE, Character.PRIVATE_USE, Character.UNASSIGNED,
        Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.SPACE_SEPARATOR,
    ).map { it.toInt() }.toSet()

    /**
     * Unicode's Default_Ignorable_Code_Point property (DerivedCoreProperties.txt), which renderers draw as nothing:
     * fillers, joiners, variation selectors and tags among them. Most are format or unassigned characters already.
     */
    private val DEFAULT_IGNORABLE = listOf(
        0x00AD..0x00AD, 0x034F..0x034F, 0x061C..0x061C, 0x115F..0x1160, 0x17B4..0x17B5, 0x180B..0x180F,
        0x200B..0x200F, 0x202A..0x202E, 0x2060..0x206F, 0x3164..0x3164, 0xFE00..0xFE0F, 0xFEFF..0xFEFF,
        0xFFA0..0xFFA0, 0xFFF0..0xFFF8, 0x1BCA0..0x1BCA3, 0x1D173..0x1D17A, 0xE0000..0xE0FFF,
    )
}
