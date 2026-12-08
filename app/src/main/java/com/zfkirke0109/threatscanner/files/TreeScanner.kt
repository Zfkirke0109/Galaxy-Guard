package com.zfkirke0109.threatscanner.files

import com.zfkirke0109.threatscanner.ScanJob
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.packages.ArchiveCheck
import com.zfkirke0109.threatscanner.packages.DocumentResult
import java.util.EnumSet
import java.util.concurrent.TimeUnit

/** One folder scan. It can be stopped once, which cancels the read in progress; the first reason stands. */
class FolderJob {
    /** The reads of the scan's documents and listings, cancelled when the scan stops. */
    val reads = ScanJob(0)

    @Volatile
    var stopReason: FolderEvent? = null
        private set

    val isStopped: Boolean get() = stopReason != null

    /** Stops the scan for [reason], [FolderEvent.CANCELLED] or [FolderEvent.TIMED_OUT]. False when it had stopped. */
    fun stop(reason: FolderEvent): Boolean {
        require(reason == FolderEvent.CANCELLED || reason == FolderEvent.TIMED_OUT) { "Not a reason to stop a scan: $reason" }
        synchronized(this) {
            if (stopReason != null) return false
            stopReason = reason
        }
        // The reason is set first, so a read that the cancellation cuts short finds it.
        reads.cancel()
        return true
    }
}

/**
 * How far one scan goes: folders at most [depth] levels below the chosen one are listed, at most [entries] entries in
 * all, folders included, and the scan stops [nanos] after it starts.
 */
data class FolderLimits(val depth: Int, val entries: Int, val nanos: Long) {
    companion object {
        val DEFAULT = FolderLimits(16, 2_000, TimeUnit.MINUTES.toNanos(10))
    }
}

/** How far a scan has come: [found] documents so far, [done] of them checked or passed over, still [listing] folders. */
data class FolderProgress(val found: Int, val done: Int, val listing: Boolean)

/**
 * What one folder scan found. It names documents, so it stays in memory and is never saved.
 *
 * @param name the chosen folder's display name, or null when it could not be looked up.
 * @param stopped why the scan ended before it was done, if it did.
 */
data class FolderResult(val name: String?, val report: FolderReport, val stopped: FolderEvent?)

/**
 * Issue 11.2: lists a folder the user chose and checks each document in it with [read], as a picked file is checked.
 * Folders are listed first, level by level, and each folder's entries are taken in name order, so a scan of the same
 * tree reads the same documents in the same order. A document or folder is reached once, under the first path that
 * reaches it. Times are [clock] values, [System.nanoTime] by default.
 */
class TreeScanner(
    private val source: FolderSource,
    private val read: (row: DocumentRow, deadline: Long) -> DocumentResult,
    private val limits: FolderLimits = FolderLimits.DEFAULT,
    private val clock: () -> Long = System::nanoTime,
) {
    /** A folder still to list, [depth] levels below the chosen one. */
    private class Pending(val id: String, val path: List<String>, val depth: Int)

    /** A document found, under the path that first reached it. */
    private class Found(val row: DocumentRow, val path: List<String>)

    fun scan(job: FolderJob, progress: (FolderProgress) -> Unit = {}): FolderResult {
        val deadline = clock() + limits.nanos
        val root = try {
            source.root()
        } catch (e: Exception) {
            val chosen = FolderReport.Folder(emptyList(), EnumSet.of(failure(job, e)))
            return FolderResult(null, FolderReport.of(emptyList(), listOf(chosen)), job.stopReason)
        }
        val notWhole = mutableListOf<FolderReport.Folder>()
        val found = mutableListOf<Found>()
        val seen = hashSetOf(root.id)
        val queue = ArrayDeque<Pending>()
        queue.addLast(Pending(root.id, emptyList(), 0))
        var entries = 0
        while (true) {
            val folder = queue.removeFirstOrNull() ?: break
            val stop = stopped(job, deadline) ?: FolderEvent.TOO_DEEP.takeIf { folder.depth > limits.depth }
            if (stop != null) {
                notWhole += FolderReport.Folder(folder.path, EnumSet.of(stop))
                continue
            }
            // At the limit a folder is still asked for no entries, which says whether it has any.
            val room = limits.entries - entries
            val listing = try {
                source.children(folder.id, room)
            } catch (e: Exception) {
                notWhole += FolderReport.Folder(folder.path, EnumSet.of(failure(job, e)))
                continue
            }
            val events = EnumSet.noneOf(FolderEvent::class.java)
            if (listing.loading) events += FolderEvent.LOADING
            if (listing.error) events += FolderEvent.PROVIDER_ERROR
            // Past the limit nothing more is taken: the entries kept are the folder's first, in its own order.
            val rows = if (listing.more || listing.rows.size > room) {
                events += FolderEvent.LIMIT
                listing.rows.take(room)
            } else {
                listing.rows
            }
            entries += rows.size
            if (events.isNotEmpty()) notWhole += FolderReport.Folder(folder.path, events)
            for (row in rows.sortedWith(ORDER)) {
                if (!seen.add(row.id)) continue
                val path = folder.path + row.name
                if (row.folder) queue.addLast(Pending(row.id, path, folder.depth + 1)) else found += Found(row, path)
            }
            progress(FolderProgress(found.size, 0, true))
        }
        progress(FolderProgress(found.size, 0, false))
        val documents = found.mapIndexed { index, document ->
            check(job, deadline, document).also { progress(FolderProgress(found.size, index + 1, false)) }
        }
        return FolderResult(root.name, FolderReport.of(documents, notWhole), job.stopReason)
    }

    private fun check(job: FolderJob, deadline: Long, document: Found): FolderReport.Document {
        val row = document.row
        val path = document.path
        // A document whose own bytes are not on the phone is never read, so it keeps that reason whatever else happens.
        when {
            row.virtual -> return skipped(path, FolderEvent.VIRTUAL)
            row.partial -> return skipped(path, FolderEvent.PARTIAL)
            row.notLocal -> return skipped(path, FolderEvent.NOT_LOCAL)
        }
        stopped(job, deadline)?.let { return skipped(path, it) }
        val result = try {
            read(row, deadline)
        } catch (_: Exception) {
            null
        }
        // The read in progress at a stop may have been cut short by it, whatever it returned.
        job.stopReason?.let { return skipped(path, it) }
        if (result == null) return FolderReport.Document(path, ScanReport.incomplete(Reason.READ_ERROR, 0, null), null, null, false)
        val report = result.report
        if (report.coverage != Coverage.COMPLETE) return FolderReport.Document(path, report, null, null, false)
        // The bytes read are the document listed only if it is still there, unchanged, and as long as it was listed.
        val now = try {
            source.row(row.id)
        } catch (_: Exception) {
            return skipped(path, job.stopReason ?: FolderEvent.CHANGED)
        }
        if (now == null || now.size != row.size || now.modified != row.modified || (row.size != null && row.size != report.bytesRead)) {
            return skipped(path, FolderEvent.CHANGED)
        }
        return when (val archive = result.archive) {
            null -> FolderReport.Document(path, report, null, null, false)
            is ArchiveCheck.Listed -> FolderReport.Document(path, report, null, archive.report, false)
            ArchiveCheck.NotCopied, is ArchiveCheck.NotKept -> FolderReport.Document(path, report, null, null, true)
        }
    }

    private fun skipped(path: List<String>, event: FolderEvent) = FolderReport.Document(path, null, event, null, false)

    /** Stops the scan once its time is up, and says why the scan stopped, if it has. */
    private fun stopped(job: FolderJob, deadline: Long): FolderEvent? {
        if (clock() - deadline >= 0) job.stop(FolderEvent.TIMED_OUT)
        return job.stopReason
    }

    /** Why a lookup or listing failed: the scan was stopped, the provider refused it, or it failed otherwise. */
    private fun failure(job: FolderJob, e: Exception): FolderEvent =
        job.stopReason ?: if (e is SecurityException) FolderEvent.ACCESS_DENIED else FolderEvent.READ_ERROR

    private companion object {
        /** Names as the provider gives them, compared by UTF-16 code unit; equal names by ID. */
        val ORDER = compareBy<DocumentRow>({ it.name }, { it.id })
    }
}
