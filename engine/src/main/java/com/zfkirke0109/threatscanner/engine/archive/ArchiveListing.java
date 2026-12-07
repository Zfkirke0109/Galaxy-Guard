package com.zfkirke0109.threatscanner.engine.archive;

import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * What {@link ArchiveReader} found in one archive: each member it considered, read or not, and what kept the listing
 * from being whole. Issue 11.1. Names are data from the archive: they are compared and shown, never interpreted.
 */
public final class ArchiveListing {
    /**
     * The members considered, in the order read: the selected archive's in central directory order, each nested
     * archive's right after it. A directory entry without content is not a member, unless something keeps it from being
     * placed or read.
     */
    public final List<Member> members;
    /** What kept the selected archive's listing from being whole; empty when nothing did. */
    public final Set<ArchiveEvent> events;
    /** The number of entries the selected archive's end record gives, or 0 when its directory could not be listed. */
    public final int listed;

    /** One member: a file, read whole and hashed, or not read, with the reason. */
    public static final class Member {
        /** The member's name, after the name of each nested archive it is in, from the selected archive inward. */
        public final List<String> path;
        /** The SHA-256 of the member's expanded bytes; null when it was not read. */
        public final String sha256;
        /** The number of expanded bytes hashed; 0 when it was not read. */
        public final long size;
        /** Why it was not read, which is exactly one event that {@link ArchiveEvent#skips()}, or what is ambiguous about it. */
        public final Set<ArchiveEvent> events;
        /**
         * For a member that is an archive itself: what kept its own listing from being whole, empty when nothing did.
         * Null for a member that is not an archive, or was not read.
         */
        public final Set<ArchiveEvent> contents;

        public Member(List<String> path, String sha256, long size, Set<ArchiveEvent> events, Set<ArchiveEvent> contents) {
            this.path = List.copyOf(path);
            if (this.path.isEmpty()) throw new IllegalArgumentException("A member has a name");
            this.events = copy(events);
            this.contents = contents == null ? null : copy(contents);
            long skips = this.events.stream().filter(ArchiveEvent::skips).count();
            if (sha256 == null) {
                if (skips != 1 || size != 0 || contents != null) {
                    throw new IllegalArgumentException("A member not read has one reason, no size and no contents: " + this.events);
                }
            } else {
                if (skips != 0 || size < 0 || !sha256.matches("[0-9a-f]{64}")) {
                    throw new IllegalArgumentException("A member read has a digest and a size, and no reason it was not read");
                }
            }
            this.sha256 = sha256;
            this.size = size;
        }

        /** Whether this member was read whole and nothing about it or its contents is ambiguous. */
        public boolean complete() {
            return sha256 != null && events.isEmpty() && (contents == null || contents.isEmpty());
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Member)) return false;
            Member o = (Member) other;
            return path.equals(o.path) && Objects.equals(sha256, o.sha256) && size == o.size && events.equals(o.events)
                && Objects.equals(contents, o.contents);
        }

        @Override public int hashCode() {
            return Objects.hash(path, sha256, size, events, contents);
        }

        @Override public String toString() {
            return "Member{" + path + ", " + (sha256 == null ? "not read" : sha256 + ", " + size + " bytes") + ", " + events
                + (contents == null ? "" : ", contents " + contents) + "}";
        }
    }

    public ArchiveListing(List<Member> members, Set<ArchiveEvent> events, int listed) {
        if (listed < 0) throw new IllegalArgumentException("listed " + listed);
        this.members = List.copyOf(members);
        this.events = copy(events);
        this.listed = listed;
    }

    /** Whether every member was read whole, and nothing about the archive or any member is ambiguous. */
    public boolean complete() {
        return events.isEmpty() && members.stream().allMatch(Member::complete);
    }

    private static Set<ArchiveEvent> copy(Set<ArchiveEvent> events) {
        return Collections.unmodifiableSet(events.isEmpty() ? EnumSet.noneOf(ArchiveEvent.class) : EnumSet.copyOf(events));
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof ArchiveListing)) return false;
        ArchiveListing o = (ArchiveListing) other;
        return members.equals(o.members) && events.equals(o.events) && listed == o.listed;
    }

    @Override public int hashCode() {
        return Objects.hash(members, events, listed);
    }

    @Override public String toString() {
        return "ArchiveListing{" + listed + " listed, " + events + ", " + members + "}";
    }
}
