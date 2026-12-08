package com.zfkirke0109.threatscanner.files

import android.content.ContentResolver
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import com.zfkirke0109.threatscanner.DocumentOpener
import com.zfkirke0109.threatscanner.DocumentReader
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.ReaderLookup
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import com.zfkirke0109.threatscanner.packages.ApkStaging
import java.util.concurrent.Executor

/**
 * Issue 11.2: one scan of a folder the user chose, on the reader thread. Every document is checked as a picked file is,
 * against one generation pinned for the whole scan and the project's [rules] as they were when it started. Without
 * either there is no scan, rather than a folder of files without verdicts. Stopping the scan ends the provider query
 * in progress and the read in progress: [DocumentReader] cancels the signal its provider was given, and [opener] gives
 * up an open that is not answered within its grace period. [closer] runs both off the thread that stops it.
 */
class FolderScan(
    private val resolver: ContentResolver,
    private val opener: DocumentOpener,
    private val closer: Executor,
    private val store: () -> EvidenceStore,
    private val rules: () -> RuleSet,
    private val staging: () -> ApkStaging,
) {
    fun run(tree: Uri, job: FolderJob, progress: (FolderProgress) -> Unit = {}): FolderState.Ended {
        val ruleSet = try {
            rules()
        } catch (_: Exception) {
            return FolderState.Failed(Reason.DATABASE_UNAVAILABLE)
        }
        val generation = try {
            store().pin()
        } catch (_: Exception) {
            return FolderState.Failed(Reason.DATABASE_UNAVAILABLE)
        }
        return generation.use {
            val lookup = ReaderLookup(generation)
            try {
                lookup.database
            } catch (_: Exception) {
                return FolderState.Failed(Reason.DATABASE_UNAVAILABLE)
            }
            // One signal ends the listing or lookup in progress when the scan stops; each read has its own.
            val signal = CancellationSignal()
            job.reads.onCancel { closer.execute { runCatching { signal.cancel() } } }
            val source = DocumentTree(resolver, tree, Build.VERSION.SDK_INT, signal)
            val documents = DocumentReader(opener, closer, lookup, { ruleSet }, staging)
            val scan = TreeScanner(source, { row, deadline ->
                documents.read(source.uri(row.id), job.reads, DigestScanner.MAX_BYTES, deadline)
            })
            FolderState.Done(scan.scan(job, progress))
        }
    }
}
