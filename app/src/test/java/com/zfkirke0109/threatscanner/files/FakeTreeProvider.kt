package com.zfkirke0109.threatscanner.files

import android.Manifest
import android.content.pm.ProviderInfo
import android.database.Cursor
import android.database.MatrixCursor
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsProvider
import java.io.File
import java.io.FileNotFoundException
import org.robolectric.Robolectric

/**
 * A documents provider for host tests: one tree of folders and documents held in memory. It can be told to say a
 * listing is loading or has an error, to refuse a listing or the sync-state column, to cancel every query, to give
 * every column whatever was asked for, and to run code before it answers. It records each folder it was asked to list
 * and the columns each query asked for.
 */
internal class FakeTreeProvider : DocumentsProvider() {
    /** One entry. [listedAs] is the ID the provider gives in its listing; a null one breaks the contract. */
    class Entry(
        val id: String,
        val name: String?,
        val mime: String?,
        val size: Long?,
        val modified: Long?,
        val flags: Int?,
        val sync: Int?,
        val bytes: ByteArray,
        val listedAs: String?,
    )

    val entries = HashMap<String, Entry>()
    val children = HashMap<String, MutableList<String>>()
    val loading = HashSet<String>()
    val errors = HashSet<String>()
    val denied = HashSet<String>()
    var refuseSyncColumn = false
    /** Every query is cancelled while the provider answers it, after its columns are recorded. */
    var cancelQueries = false
    /** Every row has every column, as a provider that ignores the columns asked for gives them. */
    var allColumns = false
    val listed = mutableListOf<String>()
    val projections = mutableListOf<List<String>?>()

    /** Runs before a document is opened, as when a test holds a read. */
    @Volatile
    var beforeOpen: (String) -> Unit = {}

    /** Runs before a folder is listed, as when a test holds the listing. */
    @Volatile
    var beforeList: (String) -> Unit = {}

    /** Runs before a document or folder is described, as when a test holds the lookup. */
    @Volatile
    var beforeLookup: (String) -> Unit = {}

    fun folder(id: String, name: String, parent: String? = null) =
        add(Entry(id, name, Document.MIME_TYPE_DIR, null, null, 0, null, ByteArray(0), id), parent)

    fun document(
        id: String,
        name: String?,
        parent: String,
        bytes: ByteArray = ByteArray(0),
        size: Long? = bytes.size.toLong(),
        modified: Long? = 1,
        flags: Int? = 0,
        sync: Int? = null,
        mime: String? = "text/plain",
        listedAs: String? = id,
    ) = add(Entry(id, name, mime, size, modified, flags, sync, bytes, listedAs), parent)

    private fun add(entry: Entry, parent: String?): Entry {
        entries[entry.id] = entry
        if (parent != null) children.getOrPut(parent) { mutableListOf() } += entry.id
        return entry
    }

    override fun onCreate() = true

    override fun queryRoots(projection: Array<out String>?): Cursor =
        MatrixCursor(projection ?: arrayOf(DocumentsContract.Root.COLUMN_ROOT_ID))

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        beforeLookup(documentId)
        val entry = entries[documentId] ?: throw FileNotFoundException("No document $documentId")
        return cursor(projection, listOf(entry))
    }

    override fun queryChildDocuments(parentDocumentId: String, projection: Array<out String>?, sortOrder: String?): Cursor {
        listed += parentDocumentId
        beforeList(parentDocumentId)
        if (parentDocumentId in denied) throw SecurityException("The grant was revoked")
        if (parentDocumentId !in entries) throw FileNotFoundException("No folder $parentDocumentId")
        val cursor = cursor(projection, children[parentDocumentId].orEmpty().map(entries::getValue))
        cursor.extras = Bundle().apply {
            if (parentDocumentId in loading) putBoolean(DocumentsContract.EXTRA_LOADING, true)
            if (parentDocumentId in errors) putString(DocumentsContract.EXTRA_ERROR, "A synthetic error")
        }
        return cursor
    }

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        beforeOpen(documentId)
        val entry = entries[documentId] ?: throw FileNotFoundException("No document $documentId")
        val file = File.createTempFile("document", null, context!!.cacheDir)
        file.writeBytes(entry.bytes)
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String) = true

    private fun cursor(projection: Array<out String>?, rows: List<Entry>): MatrixCursor {
        projections += projection?.toList()
        if (cancelQueries) throw OperationCanceledException("A synthetic cancellation")
        if (refuseSyncColumn && projection != null && SYNC in projection) throw IllegalArgumentException("No such column: $SYNC")
        val cursor = MatrixCursor(if (allColumns) COLUMNS else projection ?: COLUMNS)
        for (e in rows) {
            cursor.newRow()
                .add(Document.COLUMN_DOCUMENT_ID, e.listedAs)
                .add(Document.COLUMN_DISPLAY_NAME, e.name)
                .add(Document.COLUMN_MIME_TYPE, e.mime)
                .add(Document.COLUMN_SIZE, e.size)
                .add(Document.COLUMN_LAST_MODIFIED, e.modified)
                .add(Document.COLUMN_FLAGS, e.flags)
                .add(SYNC, e.sync)
        }
        return cursor
    }

    companion object {
        const val SYNC = Document.COLUMN_CONTENT_SYNC_STATE_FLAGS
        private val COLUMNS = arrayOf(
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE,
            Document.COLUMN_LAST_MODIFIED, Document.COLUMN_FLAGS, SYNC,
        )

        /** Registers a provider for [authority], declared as Android requires of a documents provider. */
        fun register(authority: String): FakeTreeProvider = Robolectric.buildContentProvider(FakeTreeProvider::class.java)
            .create(ProviderInfo().apply {
                this.authority = authority
                exported = true
                grantUriPermissions = true
                readPermission = Manifest.permission.MANAGE_DOCUMENTS
                writePermission = Manifest.permission.MANAGE_DOCUMENTS
            })
            .get()
    }
}
