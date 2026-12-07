package com.zfkirke0109.threatscanner.engine.archive;

/**
 * Why a member of an archive was not read, why another reader could see something else under its name, or why an
 * archive's listing is not whole. Issue 11.1. Each event that marks a member as not read is one that {@link #skips()};
 * such a member has no digest and exactly one of them. A member that was read may have any of the others. The events
 * of a listing as a whole are the selected archive's own, or a nested archive's member's contents.
 */
public enum ArchiveEvent {
    /** Encrypted content, which is never decrypted. */
    ENCRYPTED(true),
    /** A compression method other than stored or deflated. */
    UNSUPPORTED_METHOD(true),
    /** Sizes or offsets kept in ZIP64 records, which this reader does not read. */
    ZIP64(true),
    /** A symbolic link, which is never followed. */
    SYMLINK(true),
    /** A device, pipe or socket entry. */
    SPECIAL_FILE(true),
    /** A member that expands past the limit for one member. */
    OVERSIZE(true),
    /** A member that expands more than the limit's ratio to its stored size, once it is past the ratio's floor. */
    RATIO(true),
    /** The bytes one check may expand in all were used up. */
    TOTAL_LIMIT(true),
    /** The time for one check was used up. */
    TIMED_OUT(true),
    CANCELLED(true),
    /**
     * Data that is not where or what the directory says: no local header where it points, a local record on another
     * disk, data past the entries, a deflate stream that is broken or does not end where the entry does, or a length
     * other than the declared one.
     */
    DAMAGED(true),
    /** The archive's bytes could not be read. */
    READ_ERROR(true),

    /** Another entry has exactly the same name. */
    DUPLICATE_NAME(false),
    /**
     * A name that readers can take differently: an absolute or drive path, a backslash, an empty, "." or ".." part,
     * control or formatting characters, bytes not in the encoding its flags give, a name that is too long, a Unicode
     * path field that gives another name, or a directory's name on an entry with content.
     */
    AMBIGUOUS_NAME(false),
    /** The local header disagrees with the directory about the name, method, flags, sizes or checksum. */
    HEADER_MISMATCH(false),
    /** The bytes read whole do not have the CRC-32 the directory gives. */
    CRC_MISMATCH(false),

    /** No central directory could be read: the archive is cut short, damaged, split across disks, or ambiguous. */
    NOT_READABLE(false),
    /** An archive below the nesting limit, read as a file whose own members are not listed. */
    TOO_DEEP(false),
    /** More entries than one check lists: the rest are not listed. */
    MEMBER_LIMIT(false),
    /** Bytes before, between or after the entries that no entry accounts for, where a reader of local headers could find more. */
    UNREFERENCED_DATA(false),
    /** Entries that share bytes. */
    OVERLAPPING_DATA(false);

    private final boolean skips;

    ArchiveEvent(boolean skips) {
        this.skips = skips;
    }

    /** Whether a member with this event was not read. */
    public boolean skips() {
        return skips;
    }
}
