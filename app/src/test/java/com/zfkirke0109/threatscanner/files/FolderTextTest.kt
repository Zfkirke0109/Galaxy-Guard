package com.zfkirke0109.threatscanner.files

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
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 11.2: the words for a folder scan. A result names the folder, how many of the files found were checked, each
 * finding with its path, digest and evidence, the files not checked grouped by why, and the folders not listed whole.
 * "No known match" is said only when everything in the folder was checked. Names are data, shown as in 11.1.
 */
@RunWith(RobolectricTestRunner::class)
class FolderTextTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = i.toString().repeat(64).take(64)

    private fun report(verdict: Verdict, digest: String, vararg evidence: Evidence) =
        ScanReport.complete(verdict, digest, SIZE, db, evidence.toList(), emptySet(), 1L)

    private fun read(vararg path: String, digest: String = hex(1)) =
        FolderReport.Document(path.toList(), report(Verdict.NO_KNOWN_MATCH, digest), null, null, false)

    private fun found(verdict: Verdict, digest: String, evidence: Evidence, vararg path: String) =
        FolderReport.Document(path.toList(), report(verdict, digest, evidence), null, null, false)

    private fun skipped(event: FolderEvent, vararg path: String) = FolderReport.Document(path.toList(), null, event, null, false)

    private fun stopped(reason: Reason, vararg path: String) =
        FolderReport.Document(path.toList(), ScanReport.incomplete(reason, 0, null), null, null, false)

    private fun holding(inside: ArchiveReport, vararg path: String) =
        FolderReport.Document(path.toList(), report(Verdict.NO_KNOWN_MATCH, hex(9)), null, inside, false)

    private fun done(name: String?, documents: List<FolderReport.Document>, folders: List<FolderReport.Folder> = emptyList(),
                     stopped: FolderEvent? = null) =
        FolderText.render(context, FolderState.Done(FolderResult(name, FolderReport.of(documents, folders), stopped)))

    private fun render(state: FolderState) = FolderText.render(context, state)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)
    private val confirmed = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", null,
        Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)

    /** The data a result names, one line each so that the raw strings below keep their indentation to trim. */
    private val database = "Checked against generation 1: echap revision 426156175adc84af7fbdd41486c046f9ecb40436, 2026-10-20T19:19:33Z."
    private val rules = "Project rules: revision 1"

    @Test
    fun eachStateBeforeAResultSaysWhatIsHappening() {
        assertEquals(
            "Checks every file in a folder you choose, its subfolders included, and the files inside any ZIP or APK among " +
                "them. The scan runs on this phone only and keeps no access to the folder afterwards. It skips files that the " +
                "app holding them marks as not stored on this phone. That app may download any other file when the scan reads it.",
            render(FolderState.Ready),
        )
        assertEquals("Listing the folder$ELLIPSIS", render(FolderState.Busy(FolderProgress(0, 0, true))))
        assertEquals("Listing the folder: 1 file found so far$ELLIPSIS", render(FolderState.Busy(FolderProgress(1, 0, true))))
        assertEquals("Listing the folder: 12 files found so far$ELLIPSIS", render(FolderState.Busy(FolderProgress(12, 0, true))))
        assertEquals("Checking files: 3 of 12$ELLIPSIS", render(FolderState.Busy(FolderProgress(12, 3, false))))
        assertEquals("Stopping the scan$ELLIPSIS", render(FolderState.Busy(FolderProgress(12, 3, false), stopping = true)))
        assertEquals("The folder scan was interrupted. Choose the folder again.", render(FolderState.Failed(Reason.INTERRUPTED)))
        assertEquals("That folder cannot be scanned. Choose it again.", render(FolderState.Failed(Reason.UNAVAILABLE)))
        assertEquals(
            "The local indicator data could not be opened, or the project's rules could not be read. No file was checked.",
            render(FolderState.Failed(Reason.DATABASE_UNAVAILABLE)),
        )
        assertEquals("The folder scan failed before it could show a result.", render(FolderState.Failed(Reason.READ_ERROR)))
    }

    @Test
    fun aFolderCheckedCompletelyWithNoMatchSaysSoAndNamesItsData() {
        assertEquals(
            """
            Folder: Download
            No known match in this database. Every file in this folder was checked, with the files inside its archives. Other threats may be present.
            All 2 files were checked.

            $database
            $rules
            """.trimIndent(),
            done("Download", listOf(read("a.txt"), read("sub", "b.txt", digest = hex(2)))),
        )
        assertEquals(
            """
            Folder: Download
            No known match in this database. Every file in this folder was checked, with the files inside its archives. Other threats may be present.
            The file was checked.

            $database
            $rules
            """.trimIndent(),
            done("Download", listOf(read("a.txt"))),
        )
    }

    /** Findings inside archives count, and are named by the archive's path and theirs. */
    @Test
    fun findingsAreNamedWithTheirPathsDigestsAndEvidenceTheMostSeriousFirst() {
        val marker = ArchiveListing.Member(listOf("self-test.txt"), DigestScanner.SELF_TEST, SIZE, emptySet(), null)
        val plain = ArchiveListing.Member(listOf("plain.txt"), hex(5), SIZE, emptySet(), null)
        val inside = ArchiveReport.of(
            ArchiveListing(listOf(plain, marker), emptySet(), 2),
            listOf(report(Verdict.NO_KNOWN_MATCH, hex(5)), report(Verdict.SELF_TEST, DigestScanner.SELF_TEST, DocumentScan.SELF_TEST_EVIDENCE)),
        )
        val text = done(
            "Download",
            listOf(
                read("notes.txt"),
                holding(inside, "docs.zip"),
                found(Verdict.REVIEW, hex(2), rule, "flagged.txt"),
                found(Verdict.HIGH_CONFIDENCE, hex(3), confirmed, "sub", "payload.apk"),
            ),
        )
        assertEquals(
            """
            Folder: Download
            A file in this folder has a high-confidence finding.
            All 4 files were checked.

            Findings
            $BULLET sub $NEST payload.apk
              High-confidence finding.
              SHA-256 ${hex(3)}
              Malware · exact file hash · from lab · record lab-12:v1
                Confirmed by lab-reviewer (independent-lab) on 2026-11-30, independently of its source.
            $BULLET flagged.txt
              Review this file.
              SHA-256 ${hex(2)}
              Malware · exact file hash · from lab · record lab-11:v1
                The rule says: A synthetic rule.
            $BULLET docs.zip $NEST self-test.txt
              Harmless project self-test marker recognized.
              SHA-256 ${DigestScanner.SELF_TEST}
              Project self-test marker · exact file hash · from project-self-test · record self-test-v1

            $database
            $rules
            """.trimIndent(),
            text,
        )
    }

    /** A finding's notes, such as an exception the user set, are shown under it, as under a picked file's result. */
    @Test
    fun aFindingsNotesAreShownUnderIt() {
        val excepted = ScanReport.complete(Verdict.REVIEW, hex(2), SIZE, db, listOf(rule), EnumSet.of(Decision.Flag.EXCEPTED), 1L)
        assertEquals(
            """
            Folder: Download
            A file in this folder needs review.
            The file was checked.

            Findings
            $BULLET flagged.txt
              Review this file.
              SHA-256 ${hex(2)}
              Malware · exact file hash · from lab · record lab-11:v1
                The rule says: A synthetic rule.
              An exception you set covers this evidence. It does not change the result.

            $database
            $rules
            """.trimIndent(),
            done("Download", listOf(FolderReport.Document(listOf("flagged.txt"), excepted, null, null, false))),
        )
    }

    /** The rules are named from a document that was decided, never from one whose read ended before they were checked. */
    @Test
    fun theRulesAreNamedFromADecidedDocument() {
        val text = done("Download", listOf(stopped(Reason.READ_ERROR, "a.txt"), read("b.txt")))
        assertEquals(listOf(database, rules), text.lines().takeLast(2))
    }

    @Test
    fun atMostTenFindingsAreListed() {
        val text = done("Download", (1..12).map { found(Verdict.REVIEW, hex(it % 10), rule, "flagged-$it.txt") })
        val lines = text.lines()
        assertEquals(10, lines.count { it.startsWith("$BULLET ") })
        assertTrue(lines.toString(), lines.contains("$BULLET flagged-10.txt"))
        assertTrue(lines.toString(), lines.contains("and 2 more findings"))
    }

    /**
     * Every file that was not checked is counted under why; an archive whose files inside were not all checked was
     * itself checked, so it counts as checked and is listed too. "No known match" is not said.
     */
    @Test
    fun filesNotCheckedAreGroupedByWhy() {
        val locked = ArchiveListing.Member(listOf("locked.txt"), null, 0, EnumSet.of(ArchiveEvent.ENCRYPTED), null)
        val partly = ArchiveReport.of(ArchiveListing(listOf(locked), emptySet(), 1), listOf(null))
        val documents = listOf(read("a.txt")) +
            listOf(skipped(FolderEvent.VIRTUAL, "v1.bin"), skipped(FolderEvent.VIRTUAL, "v2.bin")) +
            skipped(FolderEvent.PARTIAL, "p.bin") +
            (1..7).map { skipped(FolderEvent.NOT_LOCAL, "cloud", "c$it.txt") } +
            skipped(FolderEvent.CHANGED, "changed.txt") +
            stopped(Reason.OVERSIZE, "big.iso") +
            stopped(Reason.ACCESS_DENIED, "denied.txt") +
            stopped(Reason.UNAVAILABLE, "gone.txt") +
            stopped(Reason.STALLED, "slow.txt") +
            stopped(Reason.READ_ERROR, "bad.txt") +
            stopped(Reason.DATABASE_UNAVAILABLE, "lookup.txt") +
            listOf(skipped(FolderEvent.TIMED_OUT, "late-1.txt"), stopped(Reason.TIMED_OUT, "late-2.txt")) +
            listOf(skipped(FolderEvent.CANCELLED, "stop-1.txt"), stopped(Reason.CANCELLED, "stop-2.txt")) +
            listOf(
                FolderReport.Document(listOf("copy.apk"), report(Verdict.NO_KNOWN_MATCH, hex(7)), null, null, true),
                holding(partly, "partly.zip"),
            )
        assertEquals(
            """
            Folder: Download
            Nothing that was checked matched this database, but this folder was not checked completely, so there is no result for all of it.
            3 of 24 files were checked.

            Not checked
            Virtual files, which have no contents of their own to check (2):
            $BULLET v1.bin
            $BULLET v2.bin
            Incomplete files, as while they download (1):
            $BULLET p.bin
            Not stored on this phone, so not downloaded or checked (7):
            $BULLET cloud $NEST c1.txt
            $BULLET cloud $NEST c2.txt
            $BULLET cloud $NEST c3.txt
            $BULLET cloud $NEST c4.txt
            $BULLET cloud $NEST c5.txt
            and 2 more
            Changed while they were being checked. Scan again (1):
            $BULLET changed.txt
            Larger than the 256 MiB one check reads (1):
            $BULLET big.iso
            Access was denied (1):
            $BULLET denied.txt
            No longer available (1):
            $BULLET gone.txt
            The app that holds them stopped sending data before the end (1):
            $BULLET slow.txt
            Could not be read (1):
            $BULLET bad.txt
            Read, but the database could not be checked (1):
            $BULLET lookup.txt
            Not reached before the scan's time limit (2):
            $BULLET late-1.txt
            $BULLET late-2.txt
            Not checked: the scan was stopped (2):
            $BULLET stop-1.txt
            $BULLET stop-2.txt
            Archives whose files inside were not all checked (2):
            $BULLET copy.apk
            $BULLET partly.zip

            $database
            $rules
            """.trimIndent(),
            done("Download", documents),
        )
    }

    @Test
    fun foldersNotListedWholeAreGroupedByWhy() {
        val folders = listOf(
            FolderReport.Folder(emptyList(), EnumSet.of(FolderEvent.LOADING, FolderEvent.LIMIT)),
            FolderReport.Folder(listOf("a", "deep"), EnumSet.of(FolderEvent.TOO_DEEP)),
            FolderReport.Folder(listOf("b"), EnumSet.of(FolderEvent.PROVIDER_ERROR)),
            FolderReport.Folder(listOf("c"), EnumSet.of(FolderEvent.ACCESS_DENIED)),
            FolderReport.Folder(listOf("d"), EnumSet.of(FolderEvent.READ_ERROR)),
            FolderReport.Folder(listOf("e"), EnumSet.of(FolderEvent.TIMED_OUT)),
            FolderReport.Folder(listOf("f"), EnumSet.of(FolderEvent.CANCELLED)),
        )
        assertEquals(
            """
            Folder: Download
            Nothing that was checked matched this database, but this folder was not checked completely, so there is no result for all of it.
            The file was checked.

            Folders not listed whole
            More than 16 levels below the chosen folder, so not listed (1):
            $BULLET a $NEST deep
            Not listed whole: one scan lists at most 2,000 entries (1):
            $BULLET The chosen folder
            Still loading in the app that holds them (1):
            $BULLET The chosen folder
            The app that holds them reported an error (1):
            $BULLET b
            Access was denied (1):
            $BULLET c
            Could not be listed (1):
            $BULLET d
            Not listed before the scan's time limit (1):
            $BULLET e
            Not listed: the scan was stopped (1):
            $BULLET f

            $database
            $rules
            """.trimIndent(),
            done("Download", listOf(read("a.txt")), folders),
        )
    }

    /** A chosen folder that could not even be looked up has no name to show, and nothing was checked in it. */
    @Test
    fun aFolderThatCouldNotBeListedSaysWhy() {
        assertEquals(
            """
            No file in this folder was checked, so there is no result.

            Folders not listed whole
            Access was denied (1):
            $BULLET The chosen folder
            """.trimIndent(),
            done(null, emptyList(), listOf(FolderReport.Folder(emptyList(), EnumSet.of(FolderEvent.ACCESS_DENIED)))),
        )
    }

    /** A finding stands whatever was missed; "no known match" needs everything, and a stopped scan says so. */
    @Test
    fun aScanThatCoveredLessThanTheFolderNeverSaysNoKnownMatch() {
        assertEquals(
            """
            Folder: Download
            You stopped the scan before it finished.
            A file in this folder needs review. This folder was not checked completely.
            1 of 2 files were checked.

            Findings
            $BULLET flagged.txt
              Review this file.
              SHA-256 ${hex(2)}
              Malware · exact file hash · from lab · record lab-11:v1
                The rule says: A synthetic rule.

            Not checked
            Not checked: the scan was stopped (1):
            $BULLET later.txt

            $database
            $rules
            """.trimIndent(),
            done("Download", listOf(found(Verdict.REVIEW, hex(2), rule, "flagged.txt"), skipped(FolderEvent.CANCELLED, "later.txt")),
                stopped = FolderEvent.CANCELLED),
        )
        assertEquals(
            """
            Folder: Download
            The scan stopped at its time limit.
            No file in this folder was checked, so there is no result.
            0 of 1 file was checked.

            Not checked
            Not reached before the scan's time limit (1):
            $BULLET a.txt
            """.trimIndent(),
            done("Download", listOf(skipped(FolderEvent.TIMED_OUT, "a.txt")), stopped = FolderEvent.TIMED_OUT),
        )
    }

    @Test
    fun anEmptyFolderSaysItHasNoFiles() {
        assertEquals("Folder: Empty\nThis folder has no files.", done("Empty", emptyList()))
    }

    /** Names are data: control and formatting characters, and the screen's own marks, are shown as code points. */
    @Test
    fun namesAreShownAsInArchives() {
        val text = done(
            "Down${Char(0x202E)}load",
            listOf(found(Verdict.REVIEW, hex(2), rule, "sub $NEST fake", "x.txt\n$BULLET y.txt"), skipped(FolderEvent.VIRTUAL, "v${Char(0x200B)}.bin")),
        )
        val lines = text.lines()
        assertTrue(lines.toString(), lines.contains("Folder: Down[U+202E]load"))
        assertTrue(lines.toString(), lines.contains("$BULLET sub [U+203A] fake $NEST x.txt[U+000A]$BULLET y.txt"))
        assertTrue(lines.toString(), lines.contains("$BULLET v[U+200B].bin"))
    }

    /** After the process died, the screen keeps the summary, which names nothing. */
    @Test
    fun theRestoredSummaryKeepsNoNames() {
        assertEquals(
            """
            A file in this folder needs review. This folder was not checked completely.
            5 of 7 files were checked.
            2 folders were not listed whole.
            The details of this scan were not kept. Scan the folder again to see them.
            """.trimIndent(),
            render(FolderState.Restored(FolderSummary(Verdict.REVIEW, Coverage.PARTIAL, 7, 5, 2))),
        )
        assertEquals(
            """
            No known match in this database. Every file in this folder was checked, with the files inside its archives. Other threats may be present.
            All 3 files were checked.
            The details of this scan were not kept. Scan the folder again to see them.
            """.trimIndent(),
            render(FolderState.Restored(FolderSummary(Verdict.NO_KNOWN_MATCH, Coverage.COMPLETE, 3, 3, 0))),
        )
        assertEquals(
            """
            No file in this folder was checked, so there is no result.
            1 folder was not listed whole.
            The details of this scan were not kept. Scan the folder again to see them.
            """.trimIndent(),
            render(FolderState.Restored(FolderSummary(Verdict.NONE, Coverage.INCOMPLETE, 0, 0, 1))),
        )
    }

    private companion object {
        const val SIZE = 10L
        val BULLET = Char(0x2022)
        val NEST = Char(0x203A)
        val ELLIPSIS = Char(0x2026)
    }
}
