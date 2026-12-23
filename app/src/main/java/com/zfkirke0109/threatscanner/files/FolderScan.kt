package com.zfkirke0109.threatscanner.files

import android.content.ContentResolver
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import com.zfkirke0109.threatscanner.DocumentOpener
import com.zfkirke0109.threatscanner.DocumentReader
import com.zfkirke0109.threatscanner.ProviderWork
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
 * either there is no scan, rather than a folder of files without verdicts. Stopping the scan cancels the signal of the
 * read or question in progress, on [closer], off the thread that stops it. A documents provider never sees the signal of a
 * listing or a lookup, so each question to it is [work], as each read is: a stop leaves it behind if it does not end soon.
 */
class FolderScan(
    private val resolver: ContentResolver,
    private val opener: DocumentOpener,
    private val work: ProviderWork,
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
            // One signal for the listings and lookups of the scan; each read has its own.
            val signal = CancellationSignal()
            job.reads.onCancel { closer.execute { runCatching { signal.cancel() } } }
            val documentTree = DocumentTree(resolver, tree, Build.VERSION.SDK_INT, signal)
            val documents = DocumentReader(opener, work, closer, lookup, { ruleSet }, staging)
            val scan = TreeScanner(Stoppable(documentTree, work, job), { row, deadline ->
                documents.read(documentTree.uri(row.id), job.reads, DigestScanner.MAX_BYTES, deadline)
            })
            FolderState.Done(scan.scan(job, progress))
        }
    }

    /** [source] with every question to it asked as [work], so that no answer is waited for long after [job] stopped. */
    private class Stoppable(
        private val source: FolderSource,
        private val work: ProviderWork,
        private val job: FolderJob,
    ) : FolderSource {
        override fun root(): DocumentRow = work.await({ job.isStopped }) { source.root() }

        override fun children(id: String, max: Int): FolderRows = work.await({ job.isStopped }) { source.children(id, max) }

        override fun row(id: String): DocumentRow? = work.await({ job.isStopped }) { source.row(id) }
    }
}
