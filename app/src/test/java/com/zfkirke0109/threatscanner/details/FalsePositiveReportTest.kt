package com.zfkirke0109.threatscanner.details

import com.zfkirke0109.threatscanner.ScreenState
import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderResult
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.InventoryResult
import com.zfkirke0109.threatscanner.packages.InventoryScope
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 11.3: a false-positive report is about one finding. It says what the scanner found and against what data, so
 * that the record that matched can be reviewed. It names the file or app reported only when the user asks, and never
 * any other file, folder or app: what else the scan could not check is counted under its reason.
 */
@RunWith(RobolectricTestRunner::class)
class FalsePositiveReportTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)
    private val confirmed = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", null,
        Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)

    private fun report(verdict: Verdict, digest: String, vararg evidence: Evidence) =
        ScanReport.complete(verdict, digest, SIZE, db, evidence.toList(), emptySet(), 1L)

    private fun clean(n: Int) = report(Verdict.NO_KNOWN_MATCH, hex(n))

    private fun member(vararg path: String, digest: String) = ArchiveListing.Member(path.toList(), digest, SIZE, emptySet(), null)

    private fun encrypted(name: String) = ArchiveListing.Member(listOf(name), null, 0, EnumSet.of(ArchiveEvent.ENCRYPTED), null)

    private fun archive(vararg members: Pair<ArchiveListing.Member, ScanReport?>) =
        ArchiveReport.of(ArchiveListing(members.map { it.first }, emptySet(), members.size), members.map { it.second })

    private fun picked(own: ScanReport, inside: ArchiveReport? = null) =
        Details.File(ScreenState.Done(own, null, inside?.let { ArchiveCheck.Listed(it) }))

    private fun snapshot(name: String, version: Long, vararg splits: String) = PackageSnapshot(
        name, version, 1_000, "/data/app/$name/base.apk", splits.map { PackageSnapshot.Split(it, "/data/app/$name/split_$it.apk") }, null,
    )

    private fun text(details: Details, finding: Finding, names: Boolean) =
        FalsePositiveReport.text(context, details, finding, names, "0.1.0-dev", 1)

    /** The data a report names, one line each so that the raw strings below keep their indentation to trim. */
    private val database = "Checked against generation 1: echap revision 426156175adc84af7fbdd41486c046f9ecb40436, 2026-10-20T19:19:33Z."
    private val rules = "Project rules: revision 1"

    /** The app has no name for a file the user picked, so the report has none to add. */
    @Test
    fun aPickedFileIsReportedByItsDigestEvidenceAndData() {
        val details = picked(report(Verdict.REVIEW, hex(2), rule))
        val finding = details.findings().single()
        assertEquals(
            """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: needs review
            Checked: a file you picked
            SHA-256 ${hex(2)}
            Size: 10 bytes

            Evidence
            Malware · exact file hash · from lab · record lab-11:v1
              The rule says: A synthetic rule.

            $database
            $rules
            """.trimIndent(),
            text(details, finding, names = false),
        )
        assertEquals(text(details, finding, names = false), text(details, finding, names = true))
        assertFalse(FalsePositiveReport.hasNames(finding))
    }

    /** Only the file reported is named, and only when asked; a file inside that was skipped is counted, never named. */
    @Test
    fun aFileInsideAPickedFileIsNamedOnlyWhenAsked() {
        val details = picked(clean(1), archive(
            member("flagged.txt", digest = hex(3)) to report(Verdict.REVIEW, hex(3), rule),
            member("notes.txt", digest = hex(4)) to clean(4),
            encrypted("secret.txt") to null,
        ))
        val finding = details.findings().single()
        val withoutNames = """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: needs review
            Checked: a file inside a file you picked
            SHA-256 ${hex(3)}
            Size: 10 bytes

            Evidence
            Malware · exact file hash · from lab · record lab-11:v1
              The rule says: A synthetic rule.

            Files inside this archive
            2 of 3 files inside were checked.

            Not checked
            Encrypted, which this check never decrypts (1)

            $database
            $rules
            """.trimIndent()
        assertEquals(withoutNames, text(details, finding, names = false))
        assertTrue(FalsePositiveReport.hasNames(finding))
        val named = text(details, finding, names = true)
        assertEquals(withoutNames.replace("you picked\n", "you picked\nName: flagged.txt\n"), named)
        for (other in listOf("notes.txt", "secret.txt")) assertFalse(named, named.contains(other))
    }

    /** A file in a folder is named by its path below the chosen folder; the folder's own name and other files are not. */
    @Test
    fun aFileInAFolderIsNamedByItsPathBelowTheChosenFolder() {
        val details = Details.Folder(FolderResult(
            "Download",
            FolderReport.of(
                listOf(
                    FolderReport.Document(listOf("sub", "flagged.txt"), report(Verdict.REVIEW, hex(3), rule), null, null, false),
                    FolderReport.Document(listOf("cloud.txt"), null, FolderEvent.NOT_LOCAL, null, false),
                    FolderReport.Document(listOf("ok.txt"), clean(5), null, null, false),
                ),
                listOf(FolderReport.Folder(listOf("deep"), EnumSet.of(FolderEvent.TOO_DEEP))),
            ),
            null,
        ))
        val finding = details.findings().single()
        val withoutNames = """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: needs review
            Checked: a file in a folder you chose
            SHA-256 ${hex(3)}
            Size: 10 bytes

            Evidence
            Malware · exact file hash · from lab · record lab-11:v1
              The rule says: A synthetic rule.

            Files in the folder
            2 of 3 files were checked.

            Not checked
            Not stored on this phone, so not downloaded or checked (1)

            Folders not listed whole
            More than 16 levels below the chosen folder, so not listed (1)

            $database
            $rules
            """.trimIndent()
        assertEquals(withoutNames, text(details, finding, names = false))
        val named = text(details, finding, names = true)
        assertEquals(withoutNames.replace("you chose\n", "you chose\nName: sub $NEST flagged.txt\n"), named)
        for (other in listOf("Download", "cloud.txt", "ok.txt", "deep")) assertFalse(named, named.contains(other))
    }

    @Test
    fun aHighConfidenceFileInsideADocumentInAFolder() {
        val inside = archive(member("payload.bin", digest = hex(2)) to report(Verdict.HIGH_CONFIDENCE, hex(2), confirmed))
        val details = Details.Folder(FolderResult(
            "Download",
            FolderReport.of(listOf(FolderReport.Document(listOf("a.zip"), clean(5), null, inside, false)), emptyList()),
            FolderEvent.CANCELLED,
        ))
        val finding = details.findings().single()
        assertEquals(
            """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: high confidence
            Checked: a file inside a file in a folder you chose
            Name: a.zip $NEST payload.bin
            SHA-256 ${hex(2)}
            Size: 10 bytes

            Evidence
            Malware · exact file hash · from lab · record lab-12:v1
              Confirmed by lab-reviewer (independent-lab) on 2026-11-30, independently of its source.

            Files in the folder
            You stopped the scan before it finished.
            The file was checked.

            $database
            $rules
            """.trimIndent(),
            text(details, finding, names = true),
        )
    }

    /** An app's APK is named, with the app, only when asked; its version code and the APKs not checked are not names. */
    @Test
    fun anInstalledAppsApkNamesTheAppOnlyWhenAsked() {
        val found = PackageReport.of(
            snapshot("org.example.found", 7, "feature", "config"),
            listOf(clean(1), report(Verdict.REVIEW, hex(3), rule), ScanReport.incomplete(Reason.READ_ERROR, 0, db)),
        )
        val other = PackageReport.of(snapshot("org.example.other", 2), listOf(report(Verdict.REVIEW, hex(4), rule)))
        val details = Details.Apps(InventoryResult(InventoryScope(visible = 3, allApps = true), listOf(found, other), null, db, 1L))
        val finding = details.findings().first()
        val withoutNames = """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: needs review
            Checked: an APK file of an installed app, version 7
            SHA-256 ${hex(3)}
            Size: 10 bytes

            Evidence
            Malware · exact file hash · from lab · record lab-11:v1
              The rule says: A synthetic rule.

            APK files of this app
            2 of 3 APK files were checked.
            Not checked: read error (1)

            $database
            $rules
            """.trimIndent()
        assertEquals(withoutNames, text(details, finding, names = false))
        assertTrue(FalsePositiveReport.hasNames(finding))
        val named = text(details, finding, names = true)
        assertEquals(withoutNames.replace("version 7\n", "version 7\nApp: org.example.found, split “feature”\n"), named)
        assertFalse(named, named.contains("org.example.other"))
        val base = details.findings().last()
        assertTrue(text(details, base, names = true).contains("\nApp: org.example.other, base APK\nSHA-256 ${hex(4)}\n"))
        assertTrue(text(details, base, names = true).contains("\nAPK files of this app\nThe APK file was checked.\n"))
    }

    /** The decision's notes follow the evidence; a size of one byte and rules not checked are said as such. */
    @Test
    fun notesAndRulesNotCheckedAreReported() {
        val high = ScanReport.complete(Verdict.HIGH_CONFIDENCE, hex(5), 1, db, listOf(confirmed), EnumSet.of(Decision.Flag.EXCEPTED), null)
        val details = picked(high)
        assertEquals(
            """
            False-positive report from Android Threat Scanner 0.1.0-dev (1)
            Result: high confidence
            Checked: a file you picked
            SHA-256 ${hex(5)}
            Size: 1 byte

            Evidence
            Malware · exact file hash · from lab · record lab-12:v1
              Confirmed by lab-reviewer (independent-lab) on 2026-11-30, independently of its source.

            An exception you set covers this evidence. It does not change the result.

            $database
            Project rules: not checked
            """.trimIndent(),
            text(details, details.findings().single(), names = false),
        )
    }

    /** Each reason counts every file or folder it covers, and names none of them. */
    @Test
    fun eachReasonCountsEverythingItCovers() {
        val picked = picked(clean(1), archive(
            member("flagged.txt", digest = hex(3)) to report(Verdict.REVIEW, hex(3), rule),
            encrypted("first.txt") to null,
            encrypted("second.txt") to null,
        ))
        val inside = text(picked, picked.findings().single(), names = true)
        assertTrue(inside, inside.contains("\n1 of 3 files inside were checked.\n\nNot checked\nEncrypted, which this check never decrypts (2)\n"))
        val folder = Details.Folder(FolderResult(
            "Download",
            FolderReport.of(
                listOf(
                    FolderReport.Document(listOf("flagged.txt"), report(Verdict.REVIEW, hex(3), rule), null, null, false),
                    FolderReport.Document(listOf("first.txt"), null, FolderEvent.NOT_LOCAL, null, false),
                    FolderReport.Document(listOf("second.txt"), null, FolderEvent.NOT_LOCAL, null, false),
                ),
                listOf(
                    FolderReport.Folder(listOf("deep"), EnumSet.of(FolderEvent.TOO_DEEP)),
                    FolderReport.Folder(listOf("deeper"), EnumSet.of(FolderEvent.TOO_DEEP)),
                ),
            ),
            null,
        ))
        val listed = text(folder, folder.findings().single(), names = true)
        assertTrue(listed, listed.contains("\nNot checked\nNot stored on this phone, so not downloaded or checked (2)\n"))
        assertTrue(listed, listed.contains("\nFolders not listed whole\nMore than 16 levels below the chosen folder, so not listed (2)\n"))
        for (other in listOf("first.txt", "second.txt", "deep")) {
            assertFalse(inside, inside.contains(other))
            assertFalse(listed, listed.contains(other))
        }
    }

    /** A name is data from the file: what could reorder, hide or imitate the text around it is shown as a code point. */
    @Test
    fun namesAreShownVisibly() {
        val hidden = "evil" + Char(0x202E) + "txt.exe"
        val details = picked(clean(1), archive(member(hidden, digest = hex(3)) to report(Verdict.REVIEW, hex(3), rule)))
        val named = text(details, details.findings().single(), names = true)
        assertTrue(named, named.lines().contains("Name: evil[U+202E]txt.exe"))
        assertFalse(named, named.contains(Char(0x202E)))
    }

    private companion object {
        const val SIZE = 10L
        val NEST = Char(0x203A)
    }
}
