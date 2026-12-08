package com.zfkirke0109.threatscanner.engine.report;

/**
 * Issue 11.2: why a document in a scanned folder was not read, or why a folder's own listing is not whole. None of these
 * is a verdict, and each keeps "no known match" from being said about the folder.
 */
public enum FolderEvent {
    /** The provider marks the document virtual: it has no bytes of its own to hash. */
    VIRTUAL(true, false),
    /** The provider marks the document incomplete, as while its contents are downloaded. */
    PARTIAL(true, false),
    /** The provider says the document's contents are not on the phone; a scan never asks for them to be downloaded. */
    NOT_LOCAL(true, false),
    /**
     * After the document was read, its size or modification time no longer matched its listing, or it could not be looked
     * up again to tell: the bytes read may not be the document listed.
     */
    CHANGED(true, false),
    /** The folder is deeper below the chosen one than the scan lists. */
    TOO_DEEP(false, true),
    /** The scan reached its limit on entries before the folder was listed whole. */
    LIMIT(false, true),
    /** The provider said the folder's listing was still loading. */
    LOADING(false, true),
    /** The provider sent an error with the folder's listing. */
    PROVIDER_ERROR(false, true),
    /** The provider refused the listing, as after the grant is revoked. */
    ACCESS_DENIED(false, true),
    /** The listing failed otherwise. */
    READ_ERROR(false, true),
    /** The scan's time ran out before the document was read, or the folder listed whole. */
    TIMED_OUT(true, true),
    /** The scan was stopped before the document was read, or the folder listed whole. */
    CANCELLED(true, true);

    private final boolean skipsDocument;
    private final boolean leavesFolder;

    FolderEvent(boolean skipsDocument, boolean leavesFolder) {
        this.skipsDocument = skipsDocument;
        this.leavesFolder = leavesFolder;
    }

    /** Whether a document with this reason was not read. */
    public boolean skipsDocument() {
        return skipsDocument;
    }

    /** Whether a folder with this reason was not listed whole. */
    public boolean leavesFolder() {
        return leavesFolder;
    }
}
