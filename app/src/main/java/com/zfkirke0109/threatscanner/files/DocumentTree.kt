package com.zfkirke0109.threatscanner.files

import android.content.ContentResolver
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.io.FileNotFoundException
import java.io.IOException

/**
 * Issue 11.2: a folder tree the user chose in the system folder picker, listed through `DocumentsContract`. [sdk] is the
 * Android release the provider runs on, which decides which of its flags mean anything. Once [signal] is cancelled, no
 * query starts. One in progress goes on until the provider answers, because `DocumentsProvider` does not pass the signal of
 * a listing or a lookup on, so [FolderScan] does not wait for it.
 */
class DocumentTree(
    private val resolver: ContentResolver,
    private val tree: Uri,
    private val sdk: Int,
    private val signal: CancellationSignal?,
) : FolderSource {
    /** The URI that opens the document [id] through the user's grant for the tree. */
    fun uri(id: String): Uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)

    override fun root(): DocumentRow =
        row(DocumentsContract.getTreeDocumentId(tree)) ?: throw FileNotFoundException("The chosen folder is gone")

    override fun children(id: String, max: Int): FolderRows {
        val cursor = query(DocumentsContract.buildChildDocumentsUriUsingTree(tree, id)) ?: throw IOException("No listing")
        return cursor.use {
            val rows = ArrayList<DocumentRow>()
            var more = false
            // Only the entries asked for are read, and one more to say whether there are others.
            while (it.moveToNext()) {
                if (rows.size == max) {
                    more = true
                    break
                }
                rows += read(it)
            }
            val extras = it.extras
            FolderRows(
                rows,
                loading = extras?.getBoolean(DocumentsContract.EXTRA_LOADING, false) == true,
                error = extras?.getString(DocumentsContract.EXTRA_ERROR) != null,
                more = more,
            )
        }
    }

    override fun row(id: String): DocumentRow? = query(uri(id))?.use { if (it.moveToFirst()) read(it) else null }

    /** Asks for the sync state where Android defines it; a provider that refuses the column is asked again without it. */
    private fun query(uri: Uri): Cursor? {
        signal?.throwIfCanceled()
        if (sdk >= SYNC_STATE_SDK) {
            try {
                return resolver.query(uri, WITH_SYNC_STATE, null, signal)
            } catch (e: SecurityException) {
                throw e
            } catch (e: OperationCanceledException) {
                throw e
            } catch (_: RuntimeException) {
                // Asked again below, for the columns every release defines.
            }
        }
        return resolver.query(uri, COLUMNS, null, signal)
    }

    /** One entry. Without the ID, name and type the contract requires, it cannot be named or checked, so none is read. */
    private fun read(cursor: Cursor): DocumentRow {
        val id = required(cursor, Document.COLUMN_DOCUMENT_ID)
        if (id.length > ID_LIMIT) throw IOException("An entry has an ID of ${id.length} characters")
        val name = required(cursor, Document.COLUMN_DISPLAY_NAME)
        val mime = required(cursor, Document.COLUMN_MIME_TYPE)
        val flags = optional(cursor, Document.COLUMN_FLAGS) ?: 0L
        val sync = if (sdk >= SYNC_STATE_SDK) optional(cursor, SYNC_STATE) else null
        return DocumentRow(
            id = id,
            name = bounded(name),
            folder = mime == Document.MIME_TYPE_DIR,
            size = optional(cursor, Document.COLUMN_SIZE),
            modified = optional(cursor, Document.COLUMN_LAST_MODIFIED),
            virtual = (flags and Document.FLAG_VIRTUAL_DOCUMENT.toLong()) != 0L,
            partial = sdk >= PARTIAL_SDK && (flags and FLAG_PARTIAL) != 0L,
            notLocal = sync != null && (sync and AVAILABLE_LOCALLY) == 0L,
        )
    }

    private fun required(cursor: Cursor, column: String): String {
        val index = cursor.getColumnIndex(column)
        if (index < 0 || cursor.isNull(index)) throw IOException("An entry has no $column")
        return cursor.getString(index)
    }

    private fun optional(cursor: Cursor, column: String): Long? {
        val index = cursor.getColumnIndex(column)
        return if (index < 0 || cursor.isNull(index)) null else cursor.getLong(index)
    }

    /** A name longer than [NAME_LIMIT] keeps its first and last [NAME_LIMIT] / 2 characters, never cutting one in two. */
    private fun bounded(name: String): String {
        if (name.length <= NAME_LIMIT) return name
        var head = NAME_LIMIT / 2
        if (Character.isHighSurrogate(name[head - 1])) head--
        var tail = name.length - NAME_LIMIT / 2
        if (Character.isLowSurrogate(name[tail])) tail++
        return name.substring(0, head) + name.substring(tail)
    }

    private companion object {
        /** The most characters of an ID, which cannot be shortened. A path on Android has at most 4,096 bytes. */
        const val ID_LIMIT = 16_384

        /** The most characters of a name kept in memory; the screen shows fewer. */
        const val NAME_LIMIT = 4_096

        /** `Document.FLAG_PARTIAL`, defined in Android 10 (API 29). */
        const val FLAG_PARTIAL = 8_192L
        const val PARTIAL_SDK = 29

        /** `Document.COLUMN_CONTENT_SYNC_STATE_FLAGS` and its `SYNC_STATE_FLAG_AVAILABLE_LOCALLY`, defined in Android 17. */
        const val SYNC_STATE = "content_sync_state_flags"
        const val AVAILABLE_LOCALLY = 1L
        const val SYNC_STATE_SDK = 37

        val COLUMNS = arrayOf(
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE,
            Document.COLUMN_LAST_MODIFIED, Document.COLUMN_FLAGS,
        )
        val WITH_SYNC_STATE = COLUMNS + SYNC_STATE
    }
}
