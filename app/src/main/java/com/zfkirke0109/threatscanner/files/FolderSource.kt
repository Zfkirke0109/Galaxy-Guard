package com.zfkirke0109.threatscanner.files

/**
 * Issue 11.2: one entry of a folder's listing, as the provider described it. The ID, name and details are data from the
 * provider: the ID only names the entry to the same provider again, and the name is shown, never interpreted.
 *
 * @param size the size in bytes the provider gives, or null when it does not know.
 * @param modified the last modification time the provider gives, in milliseconds since the epoch, or null.
 * @param virtual the provider marks it virtual: it has no bytes of its own to hash.
 * @param partial the provider marks it incomplete, as while its contents are downloaded.
 * @param notLocal the provider says its contents are not on the phone.
 */
data class DocumentRow(
    val id: String,
    val name: String,
    val folder: Boolean,
    val size: Long?,
    val modified: Long?,
    val virtual: Boolean = false,
    val partial: Boolean = false,
    val notLocal: Boolean = false,
)

/**
 * One folder's listing: at most the entries asked for, in the provider's order.
 *
 * @param loading the provider said the listing was still loading.
 * @param error the provider sent an error with the listing.
 * @param more the folder has more entries than were asked for.
 */
data class FolderRows(
    val rows: List<DocumentRow>,
    val loading: Boolean = false,
    val error: Boolean = false,
    val more: Boolean = false,
)

/**
 * Issue 11.2: a folder the user chose, as its provider lists it. Each call asks the provider once; a call the provider
 * refuses throws [SecurityException], and one that fails otherwise throws another exception.
 */
interface FolderSource {
    /** The chosen folder itself. */
    fun root(): DocumentRow

    /** At most [max] entries of the folder [id], in the provider's order, and whether it has more. [max] may be 0. */
    fun children(id: String, max: Int): FolderRows

    /** The document [id] as the provider describes it now, or null when it is gone. */
    fun row(id: String): DocumentRow?
}
