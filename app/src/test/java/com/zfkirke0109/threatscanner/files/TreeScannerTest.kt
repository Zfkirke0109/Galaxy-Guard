package com.zfkirke0109.threatscanner.files

import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.packages.ApkCheck
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.io.IOException
import java.math.BigInteger
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Issue 11.2: listing a chosen folder and checking each document in it as a picked file is checked. A document or
 * folder is reached once, under the first path that reaches it; a folder that is not listed whole and a document that
 * is not read keep their reasons; and a document that changed after its read has no verdict.
 */
class TreeScannerTest {
    private val db = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** A synthetic digest, one for each name: no real file has it. */
    private fun digest(id: String) = "%064x".format(BigInteger(1, id.toByteArray()))

    private fun clean(id: String, bytes: Long) = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest(id), bytes, db, emptyList())

    private fun doc(id: String, name: String, size: Long? = 10, modified: Long? = 1, virtual: Boolean = false,
                    partial: Boolean = false, notLocal: Boolean = false) =
        DocumentRow(id, name, false, size, modified, virtual, partial, notLocal)

    private fun dir(id: String, name: String) = DocumentRow(id, name, true, null, null)

    private fun checked(vararg path: String, id: String, bytes: Long = 10) =
        FolderReport.Document(path.toList(), clean(id, bytes), null, null, false)

    private fun skipped(event: FolderEvent, vararg path: String) = FolderReport.Document(path.toList(), null, event, null, false)

    private fun notWhole(vararg path: String, events: Set<FolderEvent>) = FolderReport.Folder(path.toList(), events)

    /** A provider's tree, held in memory, that can be told to fail, and that records what it was asked. */
    private class Tree : FolderSource {
        var root = DocumentRow("root", "Chosen", true, null, null)
        var rootFailure: Exception? = null
        /** Each folder's entries, in the provider's order. */
        val listings = HashMap<String, List<DocumentRow>>()
        val loading = HashSet<String>()
        val errors = HashSet<String>()
        val failures = HashMap<String, Exception>()
        /** Runs while a folder is listed, as when the scan is stopped or time passes. */
        val listingHooks = HashMap<String, () -> Unit>()
        /** A document as the provider describes it after its read, where that differs from its listing. */
        val now = HashMap<String, DocumentRow?>()
        val rowFailures = HashMap<String, Exception>()
        /** Runs while a document is looked up again after its read. */
        val rowHooks = HashMap<String, () -> Unit>()
        /** Rows given beyond those asked for, as a provider that ignores the limit would. */
        var extra = 0
        val asked = mutableListOf<Pair<String, Int>>()
        val lookedUp = mutableListOf<String>()

        override fun root(): DocumentRow = rootFailure?.let { throw it } ?: root

        override fun children(id: String, max: Int): FolderRows {
            asked += id to max
            listingHooks[id]?.invoke()
            failures[id]?.let { throw it }
            val all = listings[id].orEmpty()
            val given = all.take(max + extra)
            return FolderRows(given, id in loading, id in errors, all.size > given.size)
        }

        override fun row(id: String): DocumentRow? {
            lookedUp += id
            rowHooks[id]?.invoke()
            rowFailures[id]?.let { throw it }
            if (id in now) return now[id]
            return listings.values.flatten().first { it.id == id }
        }
    }

    private var time = 0L
    private val results = HashMap<String, (DocumentRow) -> DocumentResult>()
    private val readOrder = mutableListOf<String>()
    private val deadlines = mutableListOf<Long>()

    private fun scanner(tree: Tree, limits: FolderLimits = FolderLimits.DEFAULT) = TreeScanner(tree, { row, deadline ->
        readOrder += row.id
        deadlines += deadline
        results[row.id]?.invoke(row) ?: DocumentResult(clean(row.id, row.size ?: 0))
    }, limits, { time })

    @Test
    fun everyDocumentIsCheckedInNameOrderFolderByFolder() {
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d2", "b.txt"), dir("f1", "sub"), doc("d1", "a.txt"), doc("d4", "same"), doc("d3", "same"))
            listings["f1"] = listOf(dir("f2", "deeper"), doc("d5", "c.txt"))
            listings["f2"] = listOf(doc("d6", "d.txt"))
        }
        val result = scanner(tree).scan(FolderJob())
        assertEquals("Chosen", result.name)
        assertNull(result.stopped)
        assertEquals(listOf("d1", "d2", "d3", "d4", "d5", "d6"), readOrder)
        assertEquals(
            listOf(
                checked("a.txt", id = "d1"), checked("b.txt", id = "d2"), checked("same", id = "d3"), checked("same", id = "d4"),
                checked("sub", "c.txt", id = "d5"), checked("sub", "deeper", "d.txt", id = "d6"),
            ),
            result.report.documents,
        )
        assertEquals(emptyList<FolderReport.Folder>(), result.report.folders)
        assertEquals(Coverage.COMPLETE, result.report.coverage)
        assertEquals(Verdict.NO_KNOWN_MATCH, result.report.verdict)
        assertEquals(db, result.report.database)
        // Every entry listed counts toward the limit, folders included.
        assertEquals(listOf("root" to 2_000, "f1" to 1_995, "f2" to 1_993), tree.asked)
        assertEquals(listOf("d1", "d2", "d3", "d4", "d5", "d6"), tree.lookedUp)
    }

    /** A provider may list one document in several folders, or a folder inside itself; each is reached once. */
    @Test
    fun aDocumentOrFolderReachedAgainIsNotReadOrListedAgain() {
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d1", "a.txt"), dir("f1", "sub"))
            listings["f1"] = listOf(doc("d1", "again.txt"), dir("f1", "sub"), dir("root", "up"), doc("d2", "b.txt"))
        }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(listOf("d1", "d2"), readOrder)
        assertEquals(listOf(checked("a.txt", id = "d1"), checked("sub", "b.txt", id = "d2")), result.report.documents)
        assertEquals(listOf("root", "f1"), tree.asked.map { it.first })
        assertEquals(Coverage.COMPLETE, result.report.coverage)
    }

    @Test
    fun aDocumentWithoutItsOwnBytesOnThePhoneIsNotRead() {
        val tree = Tree().apply {
            listings["root"] = listOf(
                doc("d1", "a.txt", virtual = true), doc("d2", "b.txt", partial = true), doc("d3", "c.txt", notLocal = true),
                doc("d4", "d.txt"), doc("d5", "e.txt", virtual = true, partial = true, notLocal = true),
            )
        }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(listOf("d4"), readOrder)
        assertEquals(
            listOf(
                skipped(FolderEvent.VIRTUAL, "a.txt"), skipped(FolderEvent.PARTIAL, "b.txt"), skipped(FolderEvent.NOT_LOCAL, "c.txt"),
                checked("d.txt", id = "d4"), skipped(FolderEvent.VIRTUAL, "e.txt"),
            ),
            result.report.documents,
        )
        assertEquals(Coverage.PARTIAL, result.report.coverage)
        assertEquals(Verdict.NONE, result.report.verdict)
    }

    /** A document that would never be read keeps its own reason after a stop: scanning again would not read it either. */
    @Test
    fun aDocumentPassedOverForItsFlagsKeepsThatReasonAfterAStop() {
        val job = FolderJob()
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d1", "a.txt"), doc("d2", "b.txt", notLocal = true), doc("d3", "c.txt", virtual = true), doc("d4", "d.txt"))
        }
        results["d1"] = { row ->
            job.stop(FolderEvent.CANCELLED)
            DocumentResult(clean(row.id, 10))
        }
        val result = scanner(tree).scan(job)
        assertEquals(listOf("d1"), readOrder)
        assertEquals(
            listOf(
                skipped(FolderEvent.CANCELLED, "a.txt"), skipped(FolderEvent.NOT_LOCAL, "b.txt"), skipped(FolderEvent.VIRTUAL, "c.txt"),
                skipped(FolderEvent.CANCELLED, "d.txt"),
            ),
            result.report.documents,
        )
    }

    @Test
    fun aFolderDeeperThanTheLimitIsNotListed() {
        val tree = Tree().apply {
            listings["root"] = listOf(dir("f1", "one"))
            listings["f1"] = listOf(dir("f2", "two"), doc("d1", "a.txt"))
            listings["f2"] = listOf(doc("d2", "b.txt"))
        }
        val result = scanner(tree, FolderLimits(1, 2_000, HOUR)).scan(FolderJob())
        assertEquals(listOf("root", "f1"), tree.asked.map { it.first })
        assertEquals(listOf(checked("one", "a.txt", id = "d1")), result.report.documents)
        assertEquals(listOf(notWhole("one", "two", events = EnumSet.of(FolderEvent.TOO_DEEP))), result.report.folders)
        assertEquals(Coverage.PARTIAL, result.report.coverage)
    }

    /** Past the limit nothing more is listed. The entries a folder gives up to the limit are its first, as it orders them. */
    @Test
    fun theEntryLimitEndsTheListing() {
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d4", "d.txt"), dir("f1", "sub"), doc("d2", "b.txt"), doc("d1", "a.txt"))
            listings["f1"] = listOf(doc("d5", "e.txt"))
        }
        val result = scanner(tree, FolderLimits(16, 3, HOUR)).scan(FolderJob())
        assertEquals(listOf("root" to 3, "f1" to 0), tree.asked)
        assertEquals(listOf(checked("b.txt", id = "d2"), checked("d.txt", id = "d4")), result.report.documents)
        assertEquals(
            listOf(notWhole(events = EnumSet.of(FolderEvent.LIMIT)), notWhole("sub", events = EnumSet.of(FolderEvent.LIMIT))),
            result.report.folders,
        )
        assertEquals(Coverage.PARTIAL, result.report.coverage)
    }

    /** At the limit, a folder is still asked whether it is empty; one that is takes nothing from the listing. */
    @Test
    fun anEmptyFolderReachedAtTheLimitIsWhole() {
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d1", "a.txt"), doc("d2", "b.txt"), dir("f1", "empty"))
            listings["f1"] = emptyList()
        }
        val result = scanner(tree, FolderLimits(16, 3, HOUR)).scan(FolderJob())
        assertEquals(listOf("root" to 3, "f1" to 0), tree.asked)
        assertEquals(emptyList<FolderReport.Folder>(), result.report.folders)
        assertEquals(Coverage.COMPLETE, result.report.coverage)
    }

    @Test
    fun aListingLongerThanAskedForIsCutToTheLimit() {
        val tree = Tree().apply {
            extra = 2
            listings["root"] = listOf(doc("d4", "d.txt"), doc("d3", "c.txt"), doc("d2", "b.txt"), doc("d1", "a.txt"))
        }
        val result = scanner(tree, FolderLimits(16, 2, HOUR)).scan(FolderJob())
        assertEquals(listOf("d3", "d4"), readOrder)
        assertEquals(listOf(notWhole(events = EnumSet.of(FolderEvent.LIMIT))), result.report.folders)
    }

    /** What a provider lists while it loads, or with an error, is checked, but the listing is not whole. */
    @Test
    fun aListingStillLoadingOrWithAnErrorIsNotWhole() {
        val tree = Tree().apply {
            listings["root"] = listOf(dir("f1", "sub"), doc("d1", "a.txt"), dir("f2", "both"))
            listings["f1"] = listOf(doc("d2", "b.txt"))
            listings["f2"] = emptyList()
            loading += "root"
            errors += "f1"
            loading += "f2"
            errors += "f2"
        }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(listOf(checked("a.txt", id = "d1"), checked("sub", "b.txt", id = "d2")), result.report.documents)
        assertEquals(
            listOf(
                notWhole(events = EnumSet.of(FolderEvent.LOADING)),
                notWhole("both", events = EnumSet.of(FolderEvent.LOADING, FolderEvent.PROVIDER_ERROR)),
                notWhole("sub", events = EnumSet.of(FolderEvent.PROVIDER_ERROR)),
            ),
            result.report.folders,
        )
        assertEquals(Coverage.PARTIAL, result.report.coverage)
    }

    @Test
    fun aListingThatFailsSaysWhy() {
        val tree = Tree().apply {
            listings["root"] = listOf(dir("f1", "denied"), dir("f2", "broken"), doc("d1", "a.txt"))
            failures["f1"] = SecurityException("The grant was revoked")
            failures["f2"] = IOException("The provider went away")
        }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(listOf(checked("a.txt", id = "d1")), result.report.documents)
        assertEquals(
            listOf(
                notWhole("broken", events = EnumSet.of(FolderEvent.READ_ERROR)),
                notWhole("denied", events = EnumSet.of(FolderEvent.ACCESS_DENIED)),
            ),
            result.report.folders,
        )
        assertEquals(Coverage.PARTIAL, result.report.coverage)
    }

    @Test
    fun aChosenFolderThatCannotBeLookedUpHasNoResult() {
        val denied = Tree().apply { rootFailure = SecurityException("The grant was revoked") }
        val result = scanner(denied).scan(FolderJob())
        assertNull(result.name)
        assertEquals(emptyList<FolderReport.Document>(), result.report.documents)
        assertEquals(listOf(notWhole(events = EnumSet.of(FolderEvent.ACCESS_DENIED))), result.report.folders)
        assertEquals(Coverage.INCOMPLETE, result.report.coverage)
        assertEquals(Verdict.NONE, result.report.verdict)
        assertEquals(emptyList<Pair<String, Int>>(), denied.asked)

        val broken = Tree().apply { rootFailure = IllegalStateException("No such document") }
        assertEquals(listOf(notWhole(events = EnumSet.of(FolderEvent.READ_ERROR))), scanner(broken).scan(FolderJob()).report.folders)
    }

    /**
     * Each document read whole is looked up again. One whose size or modification time no longer matches its listing,
     * that was not the size listed, that is gone or that cannot be looked up may not be the document whose bytes were
     * read, so it has no verdict.
     */
    @Test
    fun aDocumentThatChangedAfterItsReadHasNoVerdict() {
        val tree = Tree().apply {
            listings["root"] = listOf(
                doc("d1", "a-same.txt"), doc("d2", "b-bigger.txt"), doc("d3", "c-touched.txt"), doc("d4", "d-gone.txt"),
                doc("d5", "e-unknown.txt"), doc("d6", "f-short.txt"), doc("d7", "g-no-details.txt", size = null, modified = null),
            )
            now["d2"] = doc("d2", "b-bigger.txt", size = 11)
            now["d3"] = doc("d3", "c-touched.txt", modified = 2)
            now["d4"] = null
            rowFailures["d5"] = IllegalStateException("The provider went away")
        }
        results["d6"] = { DocumentResult(clean("d6", 9)) }
        results["d7"] = { DocumentResult(clean("d7", 12)) }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(
            listOf(
                checked("a-same.txt", id = "d1"), skipped(FolderEvent.CHANGED, "b-bigger.txt"),
                skipped(FolderEvent.CHANGED, "c-touched.txt"), skipped(FolderEvent.CHANGED, "d-gone.txt"),
                skipped(FolderEvent.CHANGED, "e-unknown.txt"), skipped(FolderEvent.CHANGED, "f-short.txt"),
                checked("g-no-details.txt", id = "d7", bytes = 12),
            ),
            result.report.documents,
        )
        assertEquals(listOf("d1", "d2", "d3", "d4", "d5", "d6", "d7"), tree.lookedUp)
    }

    /** A read that ends without a verdict keeps its reason, and is not looked up again. */
    @Test
    fun aReadThatFailsKeepsItsReason() {
        val tree = Tree().apply { listings["root"] = listOf(doc("d1", "a.txt"), doc("d2", "b.txt")) }
        results["d1"] = { throw IllegalStateException("The read failed") }
        results["d2"] = { DocumentResult(ScanReport.incomplete(Reason.ACCESS_DENIED, 0, null)) }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(
            listOf(
                FolderReport.Document(listOf("a.txt"), ScanReport.incomplete(Reason.READ_ERROR, 0, null), null, null, false),
                FolderReport.Document(listOf("b.txt"), ScanReport.incomplete(Reason.ACCESS_DENIED, 0, null), null, null, false),
            ),
            result.report.documents,
        )
        assertEquals(emptyList<String>(), tree.lookedUp)
        assertEquals(Coverage.INCOMPLETE, result.report.coverage)
        assertEquals(Verdict.NONE, result.report.verdict)
    }

    /** The files inside a document are kept with it, and an APK's signature check adds nothing a folder shows. */
    @Test
    fun theFilesInsideADocumentAreKeptWithIt() {
        val member = ArchiveListing.Member(listOf("inner.txt"), digest("inner"), 5, emptySet(), null)
        val inside = ArchiveReport.of(ArchiveListing(listOf(member), emptySet(), 1), listOf(clean("inner", 5)))
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d1", "a.zip"), doc("d2", "b.apk"), doc("d3", "c.zip"))
        }
        results["d1"] = { DocumentResult(clean("d1", 10), null, ArchiveCheck.Listed(inside)) }
        results["d2"] = { DocumentResult(clean("d2", 10), ApkCheck.NotCopied, ArchiveCheck.NotCopied) }
        results["d3"] = { DocumentResult(clean("d3", 10), null, ArchiveCheck.NotKept(Verdict.NO_KNOWN_MATCH, Coverage.COMPLETE)) }
        val result = scanner(tree).scan(FolderJob())
        assertEquals(
            listOf(
                FolderReport.Document(listOf("a.zip"), clean("d1", 10), null, inside, false),
                FolderReport.Document(listOf("b.apk"), clean("d2", 10), null, null, true),
                FolderReport.Document(listOf("c.zip"), clean("d3", 10), null, null, true),
            ),
            result.report.documents,
        )
        assertEquals(Coverage.PARTIAL, result.report.coverage)
    }

    /** Stopping the scan cancels the read in progress; that document and every one after it keeps the reason. */
    @Test
    fun stoppingTheScanLeavesTheRestUnchecked() {
        val job = FolderJob()
        val tree = Tree().apply { listings["root"] = listOf(doc("d1", "a.txt"), doc("d2", "b.txt"), doc("d3", "c.txt")) }
        results["d2"] = { row ->
            job.stop(FolderEvent.CANCELLED)
            DocumentResult(clean(row.id, 10))
        }
        val result = scanner(tree).scan(job)
        assertEquals(listOf("d1", "d2"), readOrder)
        assertEquals(
            listOf(checked("a.txt", id = "d1"), skipped(FolderEvent.CANCELLED, "b.txt"), skipped(FolderEvent.CANCELLED, "c.txt")),
            result.report.documents,
        )
        assertEquals(FolderEvent.CANCELLED, result.stopped)
        assertEquals(listOf("d1"), tree.lookedUp)
        assertTrue(job.reads.isCancelled)
    }

    @Test
    fun stoppingWhileListingLeavesTheRestUnlisted() {
        val job = FolderJob()
        val tree = Tree().apply {
            listings["root"] = listOf(dir("f1", "one"), dir("f2", "two"), doc("d1", "a.txt"))
            listings["f1"] = listOf(doc("d2", "b.txt"))
            listings["f2"] = listOf(doc("d3", "c.txt"))
            listingHooks["f1"] = { job.stop(FolderEvent.CANCELLED) }
        }
        val result = scanner(tree).scan(job)
        assertEquals(listOf("root", "f1"), tree.asked.map { it.first })
        assertEquals(emptyList<String>(), readOrder)
        assertEquals(
            listOf(skipped(FolderEvent.CANCELLED, "a.txt"), skipped(FolderEvent.CANCELLED, "one", "b.txt")),
            result.report.documents,
        )
        assertEquals(listOf(notWhole("two", events = EnumSet.of(FolderEvent.CANCELLED))), result.report.folders)
        assertEquals(Coverage.INCOMPLETE, result.report.coverage)
        assertEquals(FolderEvent.CANCELLED, result.stopped)
    }

    /**
     * A query that fails once the scan has stopped was cut short by the stop, whatever it threw: the chosen folder's
     * lookup, a listing, or the lookup of a document after its read.
     */
    @Test
    fun aQueryCutShortByAStopSaysSo() {
        val early = FolderJob().apply { stop(FolderEvent.CANCELLED) }
        val gone = Tree().apply { rootFailure = IOException("The lookup was cut short") }
        val unnamed = scanner(gone).scan(early)
        assertNull(unnamed.name)
        assertEquals(listOf(notWhole(events = EnumSet.of(FolderEvent.CANCELLED))), unnamed.report.folders)
        assertEquals(FolderEvent.CANCELLED, unnamed.stopped)

        val listing = FolderJob()
        val cut = Tree().apply {
            listings["root"] = listOf(dir("f1", "one"), doc("d1", "a.txt"))
            listingHooks["f1"] = { listing.stop(FolderEvent.CANCELLED) }
            failures["f1"] = IOException("The listing was cut short")
        }
        val listed = scanner(cut).scan(listing)
        assertEquals(listOf(notWhole("one", events = EnumSet.of(FolderEvent.CANCELLED))), listed.report.folders)
        assertEquals(listOf(skipped(FolderEvent.CANCELLED, "a.txt")), listed.report.documents)

        val lookup = FolderJob()
        val stale = Tree().apply {
            listings["root"] = listOf(doc("d1", "a.txt"), doc("d2", "b.txt"))
            rowHooks["d1"] = { lookup.stop(FolderEvent.TIMED_OUT) }
            rowFailures["d1"] = IOException("The lookup was cut short")
        }
        val checked = scanner(stale).scan(lookup)
        assertEquals(listOf("d1"), readOrder)
        assertEquals(listOf(skipped(FolderEvent.TIMED_OUT, "a.txt"), skipped(FolderEvent.TIMED_OUT, "b.txt")), checked.report.documents)
    }

    /** Each read gets the scan's deadline, and past it nothing more is read or listed. */
    @Test
    fun theTimeLimitStopsTheScan() {
        time = 100
        val job = FolderJob()
        val tree = Tree().apply { listings["root"] = listOf(doc("d1", "a.txt"), doc("d2", "b.txt"), doc("d3", "c.txt")) }
        results["d1"] = { row ->
            time = 149
            DocumentResult(clean(row.id, 10))
        }
        results["d2"] = { row ->
            time = 150
            DocumentResult(clean(row.id, 10))
        }
        val result = scanner(tree, FolderLimits(16, 2_000, 50)).scan(job)
        assertEquals(listOf(150L, 150L), deadlines)
        assertEquals(
            listOf(checked("a.txt", id = "d1"), checked("b.txt", id = "d2"), skipped(FolderEvent.TIMED_OUT, "c.txt")),
            result.report.documents,
        )
        assertEquals(FolderEvent.TIMED_OUT, result.stopped)
        assertEquals(FolderEvent.TIMED_OUT, job.stopReason)
        assertTrue(job.reads.isCancelled)
    }

    @Test
    fun theTimeLimitStopsTheListing() {
        time = 100
        val tree = Tree().apply {
            listings["root"] = listOf(dir("f1", "one"), dir("f2", "two"))
            listings["f1"] = listOf(doc("d1", "a.txt"))
            listings["f2"] = listOf(doc("d2", "b.txt"))
            listingHooks["f1"] = { time = 150 }
        }
        val result = scanner(tree, FolderLimits(16, 2_000, 50)).scan(FolderJob())
        assertEquals(listOf(skipped(FolderEvent.TIMED_OUT, "one", "a.txt")), result.report.documents)
        assertEquals(listOf(notWhole("two", events = EnumSet.of(FolderEvent.TIMED_OUT))), result.report.folders)
        assertEquals(FolderEvent.TIMED_OUT, result.stopped)
    }

    /** The read in progress when the time runs out is cancelled; its document says it was the time limit. */
    @Test
    fun aReadCutByTheTimeLimitSaysSo() {
        val job = FolderJob()
        val tree = Tree().apply { listings["root"] = listOf(doc("d1", "a.txt")) }
        results["d1"] = {
            job.stop(FolderEvent.TIMED_OUT)
            DocumentResult(ScanReport.incomplete(Reason.CANCELLED, 4, db))
        }
        val result = scanner(tree).scan(job)
        assertEquals(listOf(skipped(FolderEvent.TIMED_OUT, "a.txt")), result.report.documents)
        assertEquals(FolderEvent.TIMED_OUT, result.stopped)
    }

    @Test
    fun progressCountsWhatWasFoundAndChecked() {
        val tree = Tree().apply {
            listings["root"] = listOf(doc("d1", "a.txt"), dir("f1", "sub"))
            listings["f1"] = listOf(doc("d2", "b.txt"), doc("d3", "c.txt", virtual = true))
        }
        val progress = mutableListOf<FolderProgress>()
        scanner(tree).scan(FolderJob()) { progress += it }
        assertEquals(
            listOf(
                FolderProgress(1, 0, true), FolderProgress(3, 0, true),
                FolderProgress(3, 0, false), FolderProgress(3, 1, false), FolderProgress(3, 2, false), FolderProgress(3, 3, false),
            ),
            progress,
        )
    }

    private companion object {
        const val HOUR = 3_600_000_000_000L
    }
}
