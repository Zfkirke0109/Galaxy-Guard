package com.zfkirke0109.threatscanner.details

import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.ScreenState
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.policy.Review
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Evidence
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FolderResult
import com.zfkirke0109.threatscanner.files.FolderState
import com.zfkirke0109.threatscanner.files.FolderText
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.ApkInspection
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.InventoryResult
import com.zfkirke0109.threatscanner.packages.InventoryScope
import com.zfkirke0109.threatscanner.packages.InventoryState
import com.zfkirke0109.threatscanner.packages.InventoryText
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 11.3: the details screen shows a result as the main screen does, but whole: every finding and every name, where
 * the main screen stops at 10 findings and 5 names a group. Under it, review guidance says that the app only reads and
 * what the user can do. A false-positive report can be made only for a finding that needs review or is high-confidence.
 */
@RunWith(RobolectricTestRunner::class)
class DetailsTextTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest: no real file has it. */
    private fun hex(i: Int) = String.format("%064x", i)

    private val rule = Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic rule.", null, false)
    private val confirmed = Evidence("lab", "lab-12:v1", Evidence.EXACT_HASH, "malware", null,
        Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)

    private fun report(verdict: Verdict, digest: String, vararg evidence: Evidence) =
        ScanReport.complete(verdict, digest, SIZE, db, evidence.toList(), emptySet(), 1L)

    private fun selfTest() = report(Verdict.SELF_TEST, DigestScanner.SELF_TEST, DocumentScan.SELF_TEST_EVIDENCE)

    private fun clean(n: Int) = report(Verdict.NO_KNOWN_MATCH, hex(n))

    private fun document(scan: ScanReport, vararg path: String, inside: ArchiveReport? = null) =
        FolderReport.Document(path.toList(), scan, null, inside, false)

    private fun skipped(event: FolderEvent, vararg path: String) = FolderReport.Document(path.toList(), null, event, null, false)

    private fun folder(vararg documents: FolderReport.Document) =
        Details.Folder(FolderResult("Download", FolderReport.of(documents.toList(), emptyList()), null))

    private fun member(vararg path: String, digest: String, contents: Set<ArchiveEvent>? = null) =
        ArchiveListing.Member(path.toList(), digest, SIZE, emptySet(), contents)

    private fun encrypted(name: String) = ArchiveListing.Member(listOf(name), null, 0, EnumSet.of(ArchiveEvent.ENCRYPTED), null)

    private fun archive(vararg members: Pair<ArchiveListing.Member, ScanReport?>) =
        ArchiveReport.of(ArchiveListing(members.map { it.first }, emptySet(), members.size), members.map { it.second })

    private fun picked(own: ScanReport, inside: ArchiveReport? = null) =
        Details.File(ScreenState.Done(own, null, inside?.let { ArchiveCheck.Listed(it) }))

    private fun snapshot(name: String, version: Long, vararg splits: String) = PackageSnapshot(
        name, version, 1_000, "/data/app/$name/base.apk", splits.map { PackageSnapshot.Split(it, "/data/app/$name/split_$it.apk") }, null,
    )

    private fun apps(vararg reports: PackageReport) =
        Details.Apps(InventoryResult(InventoryScope(visible = reports.size, allApps = true), reports.toList(), null, db, 1L))

    private fun bullets(text: String) = text.lines().filter { it.startsWith("$BULLET ") }

    /** Within the main screen's limits, a result reads the same on both screens. */
    @Test
    fun withinTheMainScreensLimitsTheDetailsReadAsTheMainScreen() {
        val file = picked(clean(1), archive(member("a.txt", digest = hex(2)) to report(Verdict.REVIEW, hex(2), rule), encrypted("b.txt") to null))
        assertEquals(ReportText.render(context, file.state), DetailsText.render(context, file))
        val folder = folder(document(report(Verdict.REVIEW, hex(3), rule), "flagged.txt"), skipped(FolderEvent.NOT_LOCAL, "cloud.txt"))
        assertEquals(FolderText.render(context, FolderState.Done(folder.result)), DetailsText.render(context, folder))
        val apps = apps(PackageReport.of(snapshot("org.example.found", 7), listOf(report(Verdict.REVIEW, hex(4), rule))))
        assertEquals(InventoryText.render(context, InventoryState.Done(apps.result)), DetailsText.render(context, apps))
    }

    @Test
    fun pastTheMainScreensLimitsAFoldersDetailsListEveryFindingAndName() {
        val details = folder(
            *((1..11).map { document(report(Verdict.REVIEW, hex(it), rule), "f%02d.txt".format(it)) } +
                (1..6).map { skipped(FolderEvent.NOT_LOCAL, "c$it.txt") }).toTypedArray(),
        )
        val shown = DetailsText.render(context, details)
        val screen = FolderText.render(context, FolderState.Done(details.result))
        assertEquals((1..11).map { "$BULLET f%02d.txt".format(it) } + (1..6).map { "$BULLET c$it.txt" }, bullets(shown))
        assertEquals((1..10).map { "$BULLET f%02d.txt".format(it) } + (1..5).map { "$BULLET c$it.txt" }, bullets(screen))
        // Every finding keeps its digest and evidence, and nothing is left to count.
        for (i in 1..11) assertTrue(shown.lines().contains("  SHA-256 ${hex(i)}"))
        assertEquals(11, shown.lines().count { it == "  Malware · exact file hash · from lab · record lab-11:v1" })
        assertFalse(shown, shown.lines().any { it.startsWith("and ") })
        assertTrue(screen.lines().containsAll(listOf("and 1 more finding", "and 1 more")))
    }

    @Test
    fun pastTheMainScreensLimitsAnArchivesDetailsListEveryFindingAndName() {
        val inside = archive(
            *((1..11).map { member("m%02d.bin".format(it), digest = hex(it)) to report(Verdict.REVIEW, hex(it), rule) } +
                (1..6).map { encrypted("s$it.txt") to null }).toTypedArray(),
        )
        val details = picked(clean(99), inside)
        val shown = DetailsText.render(context, details)
        val screen = ReportText.render(context, details.state)
        assertEquals((1..11).map { "$BULLET m%02d.bin".format(it) } + (1..6).map { "$BULLET s$it.txt" }, bullets(shown))
        assertEquals((1..10).map { "$BULLET m%02d.bin".format(it) } + (1..5).map { "$BULLET s$it.txt" }, bullets(screen))
        assertFalse(shown, shown.lines().any { it.startsWith("and ") })
        assertTrue(screen.lines().containsAll(listOf("and 1 more finding", "and 1 more")))
    }

    /**
     * A crafted ZIP of 2,000 files could fill the screen with millions of characters. Android draws every line of a text, seen
     * or not, and gives a screen reader only its first 100,000 characters.
     */
    @Test
    fun aCraftedFileCannotFillTheScreenWithText() {
        val odd = EnumSet.of(ArchiveEvent.DUPLICATE_NAME, ArchiveEvent.AMBIGUOUS_NAME, ArchiveEvent.HEADER_MISMATCH, ArchiveEvent.CRC_MISMATCH)
        val inside = archive(*(1..2_000).map {
            ArchiveListing.Member(listOf(longName(it), longName(it)), DigestScanner.SELF_TEST, SIZE, odd, EnumSet.of(ArchiveEvent.TOO_DEEP)) to selfTest()
        }.toTypedArray())
        val keys = SignerIdentity.verified(SignerSet.ofDigests(listOf(hex(0))), (1..20_000).map(::hex))
        val details = Details.File(ScreenState.Done(clean(1), ApkCheck.Inspected(ApkInspection.Checked(keys, null, null)), ArchiveCheck.Listed(inside)))
        for (full in listOf(false, true)) {
            val text = ReportText.render(context, details.state, full)
            assertTrue("${text.length} characters", text.length <= READ_ALOUD)
            assertCounted(text, 2_000, groups = 5)
        }
        // Without the long history of keys, there is room for findings, which come before the groups.
        val shown = DetailsText.render(context, picked(clean(1), inside))
        assertTrue("${shown.length} characters", shown.length <= READ_ALOUD)
        assertTrue(assertCounted(shown, 2_000, groups = 5) > 200)
    }

    /** A crafted provider can also list 2,000 files under 16 folders with long names. */
    @Test
    fun aCraftedFolderCannotFillTheScreenWithText() {
        val path = (1..16).map(::longName)
        val found = folder(*(1..2_000).map { FolderReport.Document(path + longName(it), selfTest(), null, null, true) }.toTypedArray())
        val missed = folder(*(1..2_000).map { FolderReport.Document(path + longName(it), null, FolderEvent.VIRTUAL, null, false) }.toTypedArray())
        for (full in listOf(false, true)) {
            val text = FolderText.render(context, FolderState.Done(found.result), full)
            assertTrue("${text.length} characters", text.length <= READ_ALOUD)
            assertCounted(text, 2_000, groups = 1)
            assertTrue(FolderText.render(context, FolderState.Done(missed.result), full).length <= READ_ALOUD)
        }
    }

    /** Ordinary names fit: here 2,000 of them, the most that one scan lists. */
    @Test
    fun aFullFolderWithOrdinaryNamesIsListedWhole() {
        val names = (1..2_000).map { "scan-%04d.pdf".format(it) }
        val shown = DetailsText.render(context, folder(*names.map { skipped(FolderEvent.NOT_LOCAL, "Reports", "2026", it) }.toTypedArray()))
        assertEquals(names.map { "$BULLET Reports $NEST 2026 $NEST $it" }, bullets(shown))
        assertFalse(shown.lines().any { it.startsWith("and ") })
        assertTrue("${shown.length} characters", shown.length <= READ_ALOUD)
    }

    private fun longName(i: Int) = "%04d".format(i) + "n".repeat(4_092)

    /** Every finding of [text] is shown or counted, out of [found], and so is every name in its [groups]. Returns how many findings are shown. */
    private fun assertCounted(text: String, found: Int, groups: Int): Int {
        val lines = text.lines()
        val shown = lines.count { it == "  Harmless project self-test marker recognized." }
        assertTrue("$shown findings shown", "and ${found - shown} more findings" in lines)
        val more = lines.mapNotNull { MORE_NAMES.matchEntire(it)?.groupValues?.get(1)?.toInt() }.filter { it <= found }
        assertEquals("groups that count what they do not show", groups, more.size)
        assertEquals("names shown or counted", found * groups, bullets(text).size - shown + more.sum())
        return shown
    }

    @Test
    fun theHeadingNamesTheKindOfResult() {
        assertEquals("File details", DetailsText.heading(context, picked(clean(1))))
        assertEquals("Folder details", DetailsText.heading(context, folder()))
        assertEquals("App check details", DetailsText.heading(context, apps()))
    }

    @Test
    fun guidanceForAFindingThatNeedsReview() {
        val details = folder(document(report(Verdict.REVIEW, hex(1), rule), "flagged.txt"))
        assertEquals(listOf(READ_ONLY, FINDING, REVIEW, REPORT).joinToString("\n\n"), DetailsText.guidance(context, details))
    }

    @Test
    fun guidanceForAHighConfidenceFinding() {
        val details = picked(report(Verdict.HIGH_CONFIDENCE, hex(1), confirmed))
        assertEquals(listOf(READ_ONLY, FINDING, REPORT).joinToString("\n\n"), DetailsText.guidance(context, details))
    }

    @Test
    fun guidanceForInstalledAppsAddsAppInfo() {
        val details = apps(PackageReport.of(snapshot("org.example.found", 7), listOf(report(Verdict.REVIEW, hex(1), rule))))
        assertEquals(listOf(READ_ONLY, FINDING, REVIEW, APP_INFO, REPORT).joinToString("\n\n"), DetailsText.guidance(context, details))
    }

    /** An app that was not checked whole can be looked at in App Info, but there is no finding to report. */
    @Test
    fun guidanceForAnAppNotCheckedWholeOffersAppInfoOnly() {
        val details = apps(PackageReport.incomplete("org.example.moving", Reason.CHANGED))
        assertEquals(listOf(READ_ONLY, APP_INFO).joinToString("\n\n"), DetailsText.guidance(context, details))
    }

    /** The self-test marker and "no known match" need no action; a finding inside an archive does. */
    @Test
    fun guidanceWithoutAFindingSaysOnlyThatTheAppReads() {
        assertEquals(READ_ONLY, DetailsText.guidance(context, folder(document(selfTest(), "self-test.txt"))))
        assertEquals(READ_ONLY, DetailsText.guidance(context, picked(clean(1))))
        assertEquals(READ_ONLY, DetailsText.guidance(context, apps(PackageReport.of(snapshot("org.example.clean", 1), listOf(clean(2))))))
        val inside = picked(clean(1), archive(member("a.txt", digest = hex(2)) to report(Verdict.REVIEW, hex(2), rule)))
        assertEquals(listOf(READ_ONLY, FINDING, REVIEW, REPORT).joinToString("\n\n"), DetailsText.guidance(context, inside))
    }

    /** A picked file first, then the files inside it, the most serious first, as the details list them. */
    @Test
    fun aPickedFilesFindingsAreItselfThenTheFilesInsideTheMostSeriousFirst() {
        val own = report(Verdict.REVIEW, hex(1), rule)
        val high = report(Verdict.HIGH_CONFIDENCE, hex(2), confirmed)
        val review = report(Verdict.REVIEW, hex(3), rule)
        val details = picked(own, archive(
            member("clean.txt", digest = hex(4)) to clean(4),
            member("self-test.txt", digest = DigestScanner.SELF_TEST) to selfTest(),
            member("flagged.txt", digest = hex(3)) to review,
            member("inner.zip", digest = hex(5), contents = emptySet()) to clean(5),
            member("inner.zip", "payload.bin", digest = hex(2)) to high,
            encrypted("secret.txt") to null,
        ))
        assertEquals(
            listOf(
                Finding(Subject.Picked, own),
                Finding(Subject.Inside(listOf("inner.zip", "payload.bin")), high),
                Finding(Subject.Inside(listOf("flagged.txt")), review),
            ),
            details.findings(),
        )
        // Without its own finding, a picked file offers only what is inside it.
        assertEquals(listOf(Subject.Inside(listOf("inner.zip", "payload.bin")), Subject.Inside(listOf("flagged.txt"))),
            picked(clean(1), details.state.archive.let { (it as ArchiveCheck.Listed).report }).findings().map { it.subject })
        assertEquals(emptyList<Finding>(), picked(selfTest()).findings())
        assertEquals(emptyList<Finding>(), picked(ScanReport.incomplete(Reason.CANCELLED, 0, null)).findings())
    }

    @Test
    fun aFoldersFindingsIncludeTheFilesInsideItsDocumentsTheMostSeriousFirst() {
        val review = report(Verdict.REVIEW, hex(3), rule)
        val high = report(Verdict.HIGH_CONFIDENCE, hex(2), confirmed)
        val details = folder(
            document(review, "flagged.txt"),
            document(clean(5), "a.zip", inside = archive(member("payload.bin", digest = hex(2)) to high)),
            document(selfTest(), "self-test.txt"),
            skipped(FolderEvent.NOT_LOCAL, "cloud.txt"),
            document(ScanReport.incomplete(Reason.READ_ERROR, 0, null), "unread.txt"),
        )
        assertEquals(
            listOf(Finding(Subject.InFolder(listOf("a.zip"), listOf("payload.bin")), high), Finding(Subject.InFolder(listOf("flagged.txt"), emptyList()), review)),
            details.findings(),
        )
    }

    /** An app's APK files that need review or are high-confidence, in the order the check lists the apps. */
    @Test
    fun anAppChecksFindingsAreTheApkFilesThatMatched() {
        val review = report(Verdict.REVIEW, hex(3), rule)
        val high = report(Verdict.HIGH_CONFIDENCE, hex(2), confirmed)
        val found = PackageReport.of(snapshot("org.example.found", 7, "feature"), listOf(clean(1), review))
        val partial = PackageReport.of(snapshot("org.example.partial", 3, "config"), listOf(high, ScanReport.incomplete(Reason.UNAVAILABLE, 0, db)))
        val marker = PackageReport.of(snapshot("org.example.marker", 1), listOf(selfTest()))
        val moving = PackageReport.incomplete("org.example.moving", Reason.CHANGED)
        val details = apps(PackageReport.of(snapshot("org.example.clean", 1), listOf(clean(4))), found, moving, partial, marker)
        assertEquals(listOf(Finding(Subject.App(found, "feature"), review), Finding(Subject.App(partial, null), high)), details.findings())
        // App Info is offered for each app the result names: those with findings, then those not checked whole.
        assertEquals(listOf("org.example.found", "org.example.partial", "org.example.marker", "org.example.moving"), details.apps())
        assertEquals(emptyList<String>(), folder(document(review, "flagged.txt")).apps())
        assertEquals(emptyList<String>(), picked(review).apps())
    }

    /** Each finding is offered under the name the details show it by. */
    @Test
    fun aFindingIsLabelledAsTheDetailsNameIt() {
        val scan = report(Verdict.REVIEW, hex(1), rule)
        val found = PackageReport.of(snapshot("org.example.found", 7, "feature"), listOf(clean(1), scan))
        assertEquals("The file you picked", DetailsText.label(context, Finding(Subject.Picked, scan)))
        val hidden = "evil" + Char(0x202E) + "txt.exe"
        assertEquals("inner.zip $NEST evil[U+202E]txt.exe", DetailsText.label(context, Finding(Subject.Inside(listOf("inner.zip", hidden)), scan)))
        assertEquals("flagged.txt", DetailsText.label(context, Finding(Subject.InFolder(listOf("flagged.txt"), emptyList()), scan)))
        assertEquals("sub $NEST a.zip $NEST payload.bin",
            DetailsText.label(context, Finding(Subject.InFolder(listOf("sub", "a.zip"), listOf("payload.bin")), scan)))
        assertEquals("org.example.found, split “feature”", DetailsText.label(context, Finding(Subject.App(found, "feature"), scan)))
        assertEquals("org.example.found, base APK", DetailsText.label(context, Finding(Subject.App(found, null), scan)))
    }

    private companion object {
        const val SIZE = 10L
        val BULLET = Char(0x2022)
        val NEST = Char(0x203A)
        const val READ_ALOUD = 100_000
        val MORE_NAMES = Regex("and (\\d+) more")
        const val READ_ONLY = "This app only reads. It never deletes, moves or changes a file or an app, so what to do about a result is your decision."
        const val FINDING = "Review each finding's evidence and where it came from before you act."
        const val REVIEW = "A result that needs review is not a confirmed finding."
        const val APP_INFO = "Open App Info to see an app's permissions, or to uninstall it yourself."
        const val REPORT = "If you think a finding is wrong, you can preview a report and choose whether to share it."
    }
}
