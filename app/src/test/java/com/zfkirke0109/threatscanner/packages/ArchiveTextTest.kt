package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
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
import java.util.EnumSet
import java.util.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 11.1: what checking the files inside a picked ZIP or APK found. Every finding is named with its evidence, the
 * most serious first; every file that was not checked is counted and grouped by why; and every name is data from the
 * file, so control, formatting and invisible characters in it are shown as code points and nothing in a name can look
 * like the screen's own structure. The engine decides; these are only the words.
 */
@RunWith(RobolectricTestRunner::class)
class ArchiveTextTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = i.toString().repeat(64).take(64)

    private fun read(vararg path: String, digest: String = hex(1), events: Set<ArchiveEvent> = emptySet(), contents: Set<ArchiveEvent>? = null) =
        ArchiveListing.Member(path.toList(), digest, SIZE, events, contents)

    private fun skipped(name: String, why: ArchiveEvent, vararg also: ArchiveEvent) =
        ArchiveListing.Member(listOf(name), null, 0, EnumSet.of(why, *also), null)

    private fun clean(member: ArchiveListing.Member) = member to ScanReport.complete(Verdict.NO_KNOWN_MATCH, member.sha256, SIZE, db, emptyList())

    private fun found(member: ArchiveListing.Member, verdict: Verdict, vararg evidence: Evidence) =
        member to ScanReport.complete(verdict, member.sha256, SIZE, db, evidence.toList())

    private fun listed(vararg members: Pair<ArchiveListing.Member, ScanReport?>, events: Set<ArchiveEvent> = emptySet()) =
        ArchiveCheck.Listed(ArchiveReport.of(ArchiveListing(members.map { it.first }, events, members.size), members.map { it.second }))

    private fun render(check: ArchiveCheck) = ArchiveText.render(context, check)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)
    private val confirmed = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", null,
        Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)

    @Test
    fun findingsAreNamedWithTheirEvidenceTheMostSeriousFirst() {
        val check = listed(
            clean(read("notes.txt", digest = hex(1))),
            clean(read("docs.zip", digest = hex(2), contents = emptySet())),
            found(read("docs.zip", "self-test.txt", digest = DigestScanner.SELF_TEST), Verdict.SELF_TEST, DocumentScan.SELF_TEST_EVIDENCE),
            found(read("flagged.txt", digest = hex(3)), Verdict.REVIEW, rule),
            found(read("payload.bin", digest = hex(4)), Verdict.HIGH_CONFIDENCE, confirmed),
        )
        assertEquals(
            """
            Files inside this archive
            All 5 files inside were checked.

            Findings inside
            $BULLET payload.bin
              High-confidence finding.
              SHA-256 ${hex(4)}
              Malware · exact file hash · from lab · record lab-12:v1
                Confirmed by lab-reviewer (independent-lab) on 2026-11-30, independently of its source.
            $BULLET flagged.txt
              Review this file.
              SHA-256 ${hex(3)}
              Malware · exact file hash · from lab · record lab-11:v1
                The rule says: A synthetic rule.
            $BULLET docs.zip $NEST self-test.txt
              Harmless project self-test marker recognized.
              SHA-256 ${DigestScanner.SELF_TEST}
              Project self-test marker · exact file hash · from project-self-test · record self-test-v1
            """.trimIndent(),
            render(check),
        )
    }

    /** Whatever else a file's decision says is under its finding, as it is under a picked file's own result. */
    @Test
    fun aFindingsNotesAreShownUnderIt() {
        val member = read("flagged.txt", digest = hex(3))
        val excepted = ScanReport.complete(Verdict.REVIEW, member.sha256, SIZE, db, listOf(rule), EnumSet.of(Decision.Flag.EXCEPTED), 7L)
        assertEquals(
            """
            Files inside this archive
            The file inside was checked.

            Findings inside
            $BULLET flagged.txt
              Review this file.
              SHA-256 ${hex(3)}
              Malware · exact file hash · from lab · record lab-11:v1
                The rule says: A synthetic rule.
              An exception you set covers this evidence. It does not change the result.
            """.trimIndent(),
            render(listed(member to excepted)),
        )
    }

    @Test
    fun everyFileNotCheckedIsCountedAndGroupedByWhy() {
        val check = listed(
            clean(read("a.txt")),
            skipped("locked-1.txt", ArchiveEvent.ENCRYPTED) to null,
            skipped("big.bin", ArchiveEvent.OVERSIZE) to null,
            skipped("locked-2.txt", ArchiveEvent.ENCRYPTED) to null,
            read("b.txt") to ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, SIZE, null),
            read("c.txt") to ScanReport.incomplete(Reason.CANCELLED, SIZE, db),
            skipped("d.txt", ArchiveEvent.CANCELLED) to null,
            clean(read("old.zip", contents = EnumSet.of(ArchiveEvent.TOO_DEEP))),
            clean(read("odd.zip", contents = EnumSet.of(ArchiveEvent.UNREFERENCED_DATA))),
        )
        assertEquals(
            """
            Files inside this archive
            3 of 9 files inside were checked.

            Not checked
            Encrypted, which this check never decrypts (2):
            $BULLET locked-1.txt
            $BULLET locked-2.txt
            Larger than one check reads, 32 MiB each (1):
            $BULLET big.bin
            Not checked: the check was stopped (2):
            $BULLET c.txt
            $BULLET d.txt
            Read, but the database could not be checked (1):
            $BULLET b.txt
            Archives nested too deep: the files inside them were not checked (1):
            $BULLET old.zip
            Archives inside whose own list of files is not whole (1):
            $BULLET odd.zip
            """.trimIndent(),
            render(check),
        )
    }

    @Test
    fun everyReasonForNotReadingAFileHasItsOwnWords() {
        val skips = ArchiveEvent.values().filter { it.skips() }
        val text = render(listed(*skips.map { skipped(it.name.lowercase() + ".bin", it) to null }.toTypedArray()))
        val groups = text.lines().filter { it.endsWith(" (1):") }
        assertEquals(text, skips.size, groups.size)
        assertEquals(text, skips.size, groups.toSet().size)
    }

    @Test
    fun aLongGroupNamesFiveAndCountsTheRest() {
        val check = listed(*(1..7).map { skipped("locked-$it.txt", ArchiveEvent.ENCRYPTED) to null }.toTypedArray())
        assertEquals(
            """
            Files inside this archive
            0 of 7 files inside were checked.

            Not checked
            Encrypted, which this check never decrypts (7):
            $BULLET locked-1.txt
            $BULLET locked-2.txt
            $BULLET locked-3.txt
            $BULLET locked-4.txt
            $BULLET locked-5.txt
            and 2 more
            """.trimIndent(),
            render(check),
        )
    }

    @Test
    fun theFindingsShownAreCappedAndTheRestCounted() {
        val check = listed(*(1..12).map { found(read("flagged-$it.txt", digest = hex(it % 10)), Verdict.REVIEW, rule) }.toTypedArray())
        val text = render(check)
        assertEquals(10, text.lines().count { it.startsWith("$BULLET flagged-") })
        assertTrue(text, text.lines().contains("and 2 more findings"))
        assertFalse(text, text.contains("flagged-11.txt"))
    }

    @Test
    fun whatOtherAppsMayReadDifferentlyIsListed() {
        val check = listed(
            clean(read("a.txt", events = EnumSet.of(ArchiveEvent.DUPLICATE_NAME))),
            clean(read("a.txt", events = EnumSet.of(ArchiveEvent.DUPLICATE_NAME))),
            clean(read("../b.txt", events = EnumSet.of(ArchiveEvent.AMBIGUOUS_NAME))),
            clean(read("c.txt", events = EnumSet.of(ArchiveEvent.HEADER_MISMATCH))),
            clean(read("d.txt", events = EnumSet.of(ArchiveEvent.CRC_MISMATCH))),
            skipped("e.txt", ArchiveEvent.ENCRYPTED, ArchiveEvent.AMBIGUOUS_NAME) to null,
        )
        assertEquals(
            """
            Files inside this archive
            5 of 6 files inside were checked.

            Not checked
            Encrypted, which this check never decrypts (1):
            $BULLET e.txt

            Other apps may read these differently
            Another file in the archive has the same name (2):
            $BULLET a.txt
            $BULLET a.txt
            Names that other apps may read differently (2):
            $BULLET ../b.txt
            $BULLET e.txt
            Described differently in two places in the archive (1):
            $BULLET c.txt
            Contents that do not match the archive's checksum (1):
            $BULLET d.txt
            """.trimIndent(),
            render(check),
        )
    }

    @Test
    fun theArchivesOwnProblemsAreExplained() {
        assertEquals(
            """
            Files inside this archive
            The archive's list of files could not be read, so nothing inside was checked. It may be damaged, cut short, split into parts or built so that apps disagree about it.
            """.trimIndent(),
            render(listed(events = EnumSet.of(ArchiveEvent.NOT_READABLE))),
        )
        assertEquals(
            """
            Files inside this archive
            The file inside was checked.
            It lists more files than one check reads (2,000). The rest were not checked.
            It holds data that its list of files does not account for, where other apps could find more files.
            Some of its files share data, which ordinary archives never do.
            """.trimIndent(),
            render(listed(clean(read("a.txt")), events = EnumSet.of(ArchiveEvent.MEMBER_LIMIT, ArchiveEvent.UNREFERENCED_DATA, ArchiveEvent.OVERLAPPING_DATA))),
        )
        mapOf(
            ArchiveEvent.TIMED_OUT to "The check reached its time limit before it read the archive's list of files.",
            ArchiveEvent.CANCELLED to "The check was stopped before it read the archive's list of files.",
            ArchiveEvent.READ_ERROR to "The private copy of the archive could not be read.",
        ).forEach { (event, words) ->
            assertEquals("Files inside this archive\n$words", render(listed(events = EnumSet.of(event))))
        }
        // Every event the archive itself can carry has words.
        ArchiveEvent.values().forEach { event ->
            val text = render(listed(events = EnumSet.of(event)))
            assertEquals(text, 2, text.lines().size)
        }
    }

    @Test
    fun aCompleteCheckAndAnArchiveWithoutFilesSaySo() {
        assertEquals("Files inside this archive\nThis archive has no files inside.", render(listed()))
        assertEquals(
            "Files inside this archive\nAll 2 files inside were checked. No known match in this database.",
            render(listed(clean(read("a.txt")), clean(read("b.txt")))),
        )
        assertEquals(
            "Files inside this archive\nThe file inside was checked. No known match in this database.",
            render(listed(clean(read("a.txt")))),
        )
    }

    @Test
    fun aCheckThatWasNotCopiedOrNotKeptSaysSo() {
        assertEquals(
            "Files inside this archive\nNot checked. There was not enough free storage for the private copy the check reads.",
            render(ArchiveCheck.NotCopied),
        )
        assertEquals(
            "Files inside this archive\nWhat was found inside was not kept. Choose the file again to see it.",
            render(ArchiveCheck.NotKept(Verdict.REVIEW, Coverage.PARTIAL)),
        )
    }

    /** Trojan-source hygiene: a name cannot reorder, hide or break the text around it. */
    @Test
    fun controlFormattingAndInvisibleCharactersInNamesAreShown() {
        assertEquals("invoice[U+202E]fdp.exe", ArchiveText.visible("invoice" + Char(0x202E) + "fdp.exe"))
        assertEquals("a[U+0000]b[U+000A]c[U+0009]d[U+000D]", ArchiveText.visible("a" + Char(0) + "b\nc\td\r"))
        assertEquals("[U+200B][U+FEFF][U+2028][U+2066]x", ArchiveText.visible("" + Char(0x200B) + Char(0xFEFF) + Char(0x2028) + Char(0x2066) + "x"))
        assertEquals("blank[U+3164][U+115F][U+00A0][U+3000]", ArchiveText.visible("blank" + Char(0x3164) + Char(0x115F) + Char(0x00A0) + Char(0x3000)))
        assertEquals("[U+E000][U+0378][U+D800]", ArchiveText.visible("" + Char(0xE000) + Char(0x0378) + Char(0xD800)))
        // Format characters that Unicode does not class as ignorable: an annotation that hides its text, a number sign.
        assertEquals("[U+FFF9]a[U+FFFA]b[U+FFFB][U+0600]1", ArchiveText.visible("" + Char(0xFFF9) + "a" + Char(0xFFFA) + "b" + Char(0xFFFB) + Char(0x0600) + "1"))
        assertEquals("tag[U+E0041]", ArchiveText.visible("tag" + String(Character.toChars(0xE0041))))
        assertEquals("the screen's own marks: [U+203A] [U+2026]", ArchiveText.visible("the screen's own marks: $NEST $ELLIPSIS"))
        val ordinary = "Café notes " + String(Character.toChars(0x1F600)) + " (2).txt"
        assertEquals("ordinary names are unchanged", ordinary, ArchiveText.visible(ordinary))
        assertEquals("", ArchiveText.visible(""))
    }

    @Test
    fun longNamesKeepTheirStartAndEnd() {
        assertEquals("x".repeat(100), ArchiveText.visible("x".repeat(100)))
        assertEquals("a".repeat(49) + ELLIPSIS + "b".repeat(50), ArchiveText.visible("a".repeat(60) + "b".repeat(60)))
        // A code point shown as [U+...] is kept whole or left out, never cut.
        assertEquals("x".repeat(44) + ELLIPSIS + "y".repeat(50), ArchiveText.visible("x".repeat(44) + Char(0x202E) + "y".repeat(100)))
        val shown = ArchiveText.visible(String(Character.toChars(0x1F600)).repeat(60))
        assertTrue(shown, shown.length <= 100)
        assertTrue("no surrogate pair is cut in two", shown.codePoints().noneMatch { it in 0xD800..0xDFFF })
    }

    /** Only the two ends of a long name are read, which gives what showing all of it and then cutting it would. */
    @Test
    fun aLongNameIsShortenedAsIfAllOfItHadBeenShown() {
        val parts = listOf("a", "b.", " ", "$NEST", "" + Char(0x202E), "" + Char(0xE9), String(Character.toChars(0x1F600)), "" + Char(0xD83D), "" + Char(0xDE00))
        val random = Random(1)
        repeat(3_000) {
            val name = (0 until random.nextInt(220)).joinToString("") { parts[random.nextInt(if (random.nextBoolean()) 2 else parts.size)] }
            val units = name.codePoints().toArray().map { ArchiveText.visible(String(Character.toChars(it))) }
            val whole = units.joinToString("")
            val head = units.runningFold("", String::plus).last { it.length <= 49 }
            val tail = units.asReversed().runningFold("") { end, unit -> unit + end }.last { it.length <= 50 }
            assertEquals(name, if (whole.length <= 100) whole else head + ELLIPSIS + tail, ArchiveText.visible(name))
        }
    }

    /** "›" separates a nested archive from a file inside it, so a name that contains one shows it as a code point. */
    @Test
    fun nestingCannotBeFakedByAName() {
        assertEquals("docs.zip $NEST a.txt", ArchiveText.path(listOf("docs.zip", "a.txt")))
        assertEquals("docs.zip [U+203A] a.txt", ArchiveText.path(listOf("docs.zip $NEST a.txt")))
        val check = listed(
            found(read("docs.zip $NEST a.txt", digest = hex(3)), Verdict.REVIEW, rule),
            found(read("x.txt\n$BULLET y.txt", digest = hex(4)), Verdict.REVIEW, rule),
        )
        val lines = render(check).lines()
        assertTrue(lines.toString(), lines.contains("$BULLET docs.zip [U+203A] a.txt"))
        assertTrue(lines.toString(), lines.contains("$BULLET x.txt[U+000A]$BULLET y.txt"))
        assertEquals("one line per name", 2, lines.count { it.startsWith("$BULLET ") })
    }

    private companion object {
        const val SIZE = 10L
        val BULLET = Char(0x2022)
        val NEST = Char(0x203A)
        val ELLIPSIS = Char(0x2026)
    }
}
