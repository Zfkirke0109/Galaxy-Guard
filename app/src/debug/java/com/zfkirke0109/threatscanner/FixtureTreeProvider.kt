package com.zfkirke0109.threatscanner

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsProvider
import java.io.File
import java.io.FileNotFoundException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Debug builds only (issue 13.4): a documents provider over a folder tree that a test builds in memory, so that the folder
 * scan's instrumented tests reach their documents through Android's documents contract, as a scan of a folder the user
 * chose does, without the system picker. A test names a folder's tree with [treeUri], as the picker would return it.
 *
 * Android requires a documents provider to be exported and to require MANAGE_DOCUMENTS, which only the system's own
 * documents UI holds; the app reaches its own provider as itself. No picker lists this one: it declares no
 * DOCUMENTS_PROVIDER intent filter and has no roots. Its documents are read-only. Each open serves a copy of a document's
 * bytes in the app's cache, deleted as soon as its descriptor is open, which keeps it readable until the reader closes
 * it. A document can be held at its open, as a slow provider holds one: see [Hold].
 */
class FixtureTreeProvider : DocumentsProvider() {
    /**
     * Holds each open of a document until the test counts down [release], or until the open's signal is cancelled,
     * unless the document [ignoresSignal], as a provider that never looks at its signal does.
     */
    class Hold(val ignoresSignal: Boolean = false) {
        /** Counts down when an open starts to wait. */
        val reached = CountDownLatch(1)

        /** Lets the open go on. */
        val release = CountDownLatch(1)

        /** Counts down when the signal of a waiting open is cancelled, whether or not the open then ends. */
        val cancelled = CountDownLatch(1)

        /** Counts down when an open stops waiting, however it ends. */
        val ended = CountDownLatch(1)
    }

    /** A folder when [bytes] is null, otherwise a document. */
    private class Entry(val id: String, val name: String, val parent: String?, val bytes: ByteArray?, val hold: Hold?)

    override fun onCreate() = true

    override fun queryRoots(projection: Array<out String>?): Cursor =
        MatrixCursor(projection ?: arrayOf(DocumentsContract.Root.COLUMN_ROOT_ID))

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor =
        cursor(projection, listOf(find(documentId) ?: throw FileNotFoundException("No document $documentId")))

    override fun queryChildDocuments(parentDocumentId: String, projection: Array<out String>?, sortOrder: String?): Cursor {
        val parent = find(parentDocumentId)
        if (parent == null || parent.bytes != null) throw FileNotFoundException("No folder $parentDocumentId")
        return cursor(projection, entries.filter { it.parent == parentDocumentId })
    }

    /** True when [documentId] is below [parentDocumentId], at any depth. */
    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        var parent = find(documentId)?.parent
        while (parent != null) {
            if (parent == parentDocumentId) return true
            parent = find(parent)?.parent
        }
        return false
    }

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException("Fixture documents are read-only")
        val entry = find(documentId) ?: throw FileNotFoundException("No document $documentId")
        val bytes = entry.bytes ?: throw FileNotFoundException("A folder has no bytes to read")
        entry.hold?.let { wait(it, signal) }
        val copy = File.createTempFile("fixture-tree", null, context!!.cacheDir)
        try {
            copy.writeBytes(bytes)
            return ParcelFileDescriptor.open(copy, ParcelFileDescriptor.MODE_READ_ONLY)
        } finally {
            copy.delete()
        }
    }

    private fun wait(hold: Hold, signal: CancellationSignal?) {
        signal?.setOnCancelListener { hold.cancelled.countDown() }
        hold.reached.countDown()
        try {
            while (!hold.release.await(POLL_MS, TimeUnit.MILLISECONDS)) {
                if (!hold.ignoresSignal) signal?.throwIfCanceled()
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw OperationCanceledException("The open was interrupted")
        } finally {
            hold.ended.countDown()
        }
    }

    private fun cursor(projection: Array<out String>?, rows: List<Entry>): Cursor {
        // Columns asked for that are not set here, such as the sync state, are null: the provider does not say.
        val cursor = MatrixCursor(projection ?: COLUMNS)
        for (entry in rows) {
            cursor.newRow()
                .add(Document.COLUMN_DOCUMENT_ID, entry.id)
                .add(Document.COLUMN_DISPLAY_NAME, entry.name)
                .add(Document.COLUMN_MIME_TYPE, if (entry.bytes == null) Document.MIME_TYPE_DIR else DOCUMENT_TYPE)
                .add(Document.COLUMN_SIZE, entry.bytes?.size?.toLong())
                .add(Document.COLUMN_FLAGS, 0)
        }
        return cursor
    }

    companion object {
        private const val DOCUMENT_TYPE = "application/octet-stream"
        private const val POLL_MS = 10L
        private val COLUMNS = arrayOf(
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE,
            Document.COLUMN_FLAGS,
        )

        private val entries = CopyOnWriteArrayList<Entry>()

        /** Adds a folder named [name], inside the folder [parent] or, without one, at the top, where a tree can start. */
        fun folder(id: String, name: String, parent: String? = null) = add(Entry(id, name, parent, null, null))

        /** Adds a document named [name] of [bytes] to the folder [parent]. With a [hold], each open of it waits on it. */
        fun document(id: String, name: String, parent: String, bytes: ByteArray, hold: Hold? = null) =
            add(Entry(id, name, parent, bytes.copyOf(), hold))

        /** The tree of the folder [id], as the system folder picker would return it. */
        fun treeUri(context: Context, id: String): Uri =
            DocumentsContract.buildTreeDocumentUri(context.packageName + ".fixturetree", id)

        /** Releases every held open and empties the tree. */
        fun reset() {
            for (entry in entries) entry.hold?.release?.countDown()
            entries.clear()
        }

        private fun add(entry: Entry) {
            require(find(entry.id) == null) { "The ID ${entry.id} is taken" }
            require(entry.parent == null || find(entry.parent)?.let { it.bytes == null } == true) { "No folder ${entry.parent}" }
            entries += entry
        }

        private fun find(id: String): Entry? = entries.firstOrNull { it.id == id }
    }
}
