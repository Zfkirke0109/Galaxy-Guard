package com.zfkirke0109.threatscanner.engine.archive;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Issue 11.1: a bounded reader of a ZIP or APK file's members, so that each can be hashed. It lists only what the
 * central directory names and reads each member as the directory describes it. It names every reason a member was not
 * read, and every way another reader could see something else: a local header that disagrees, bytes no entry accounts
 * for, entries that share bytes, a name that readers could take differently. Only stored and deflated members are read,
 * each within the {@link Limits}. Nothing read is run or written out; a member's first bytes only say whether it is an
 * archive itself, which is listed one level down.
 */
public final class ArchiveReader {
    /** The limits of one check. */
    public static final class Limits {
        /** The limits the plan gives: docs/Android_and_Release.md and docs/Execution_Plan.md, issue 11. */
        public static final Limits DEFAULT = new Limits(2_000, 1, 32L << 20, 128L << 20, 1L << 20, 100, 30_000_000_000L);
        /** The most one member may expand to: a nested archive is held in memory while it is listed. */
        public static final long LARGEST_MEMBER = 1L << 30;

        /** Entries listed in all, the selected archive's and every nested archive's together, directories included. */
        public final int members;
        /** Levels of archives opened below the selected one. */
        public final int depth;
        /** Bytes one member may expand to, at most {@link #LARGEST_MEMBER}. */
        public final long memberBytes;
        /** Bytes one check may expand in all, counted as they are produced. */
        public final long totalBytes;
        /** Bytes a member expands before its expansion ratio is judged. */
        public final long ratioFloor;
        /** How many times its stored size a member may expand to, once past the floor. */
        public final int ratio;
        /** The time for one check, in nanoseconds of the clock the check is given. */
        public final long nanos;

        public Limits(int members, int depth, long memberBytes, long totalBytes, long ratioFloor, int ratio, long nanos) {
            if (members < 1 || depth < 0 || memberBytes < 1 || totalBytes < 1 || ratioFloor < 0 || ratio < 1 || nanos < 1) {
                throw new IllegalArgumentException("Limits must be positive");
            }
            if (memberBytes > LARGEST_MEMBER) throw new IllegalArgumentException("One member is at most 1 GiB");
            this.members = members;
            this.depth = depth;
            this.memberBytes = memberBytes;
            this.totalBytes = totalBytes;
            this.ratioFloor = ratioFloor;
            this.ratio = ratio;
            this.nanos = nanos;
        }
    }

    private static final int CHUNK = 64 * 1024;
    private static final int END_RECORD = 22;
    private static final int LONGEST_COMMENT = 0xffff;
    private static final int CENTRAL_HEADER = 46;
    private static final int LOCAL_HEADER = 30;
    /** Longer names are ambiguous, since no file system takes them, and are shown by their first bytes only. */
    private static final int LONGEST_NAME = 4096;
    private static final long LOCAL_SIGNATURE = 0x04034b50L;
    private static final long CENTRAL_SIGNATURE = 0x02014b50L;
    private static final long END_SIGNATURE = 0x06054b50L;
    private static final long ZIP64_LOCATOR_SIGNATURE = 0x07064b50L;
    private static final long DESCRIPTOR_SIGNATURE = 0x08074b50L;
    private static final int STORED = 0;
    private static final int DEFLATED = 8;
    /** WinZip AES, whose content is always encrypted. */
    private static final int AES = 99;
    /** Traditional encryption, strong encryption and an encrypted central directory. */
    private static final int ENCRYPTION_FLAGS = 0x1 | 0x40 | 0x2000;
    private static final int DESCRIPTOR_FLAG = 0x8;
    private static final int UTF8_FLAG = 0x800;
    /** Info-ZIP's Unicode Path extra field. */
    private static final int UNICODE_PATH = 0x7075;
    private static final byte[] SIGNING_BLOCK_MAGIC = "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);
    /** The page an APK Signing Block is aligned to, by zero padding before it. */
    private static final int PAGE = 4096;
    private static final byte[] PAD = new byte[1];
    private static final String ELLIPSIS = String.valueOf((char) 0x2026);
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static final int REGULAR = 0;
    private static final int DIRECTORY = 1;
    private static final int LINK = 2;
    private static final int SPECIAL = 3;

    private final Limits limits;
    private final BooleanSupplier cancelled;
    private final LongSupplier clock;
    private final long start;
    private final byte[] chunk = new byte[CHUNK];
    private final byte[] output = new byte[CHUNK];
    private final MessageDigest names = sha256();
    private final MessageDigest contents = sha256();
    private final CRC32 crc = new CRC32();
    /** Entries listed so far, in every archive of this check. */
    private int considered;
    /** Bytes expanded so far, in every archive of this check. */
    private long expanded;
    /** Why this check stopped, once it has: every member not yet read is not read, for this reason. */
    private ArchiveEvent stopped;

    private ArchiveReader(Limits limits, BooleanSupplier cancelled, LongSupplier clock) {
        this.limits = Objects.requireNonNull(limits, "limits");
        this.cancelled = Objects.requireNonNull(cancelled, "cancelled");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.start = clock.getAsLong();
    }

    /**
     * Lists [source]'s members within [limits]. The check stops when [cancelled] says so or the thread is interrupted,
     * when [clock] has advanced past the limit's time, when the total bytes are used up, or when the source cannot be
     * read; what is not read by then is marked with the reason. Damaged input never throws.
     */
    public static ArchiveListing read(ArchiveSource source, Limits limits, BooleanSupplier cancelled, LongSupplier clock) {
        Objects.requireNonNull(source, "source");
        ArchiveReader reader = new ArchiveReader(limits, cancelled, clock);
        List<ArchiveListing.Member> members = new ArrayList<>();
        Listed listed = reader.list(source, List.of(), 0, members);
        return new ArchiveListing(members, listed.events, listed.entries);
    }

    /** One archive's own events, and the number of entries its end record gives when its directory was listed. */
    private static final class Listed {
        final Set<ArchiveEvent> events;
        final int entries;

        Listed(Set<ArchiveEvent> events, int entries) {
            this.events = events;
            this.entries = entries;
        }
    }

    /** A central directory that was walked whole: its place, its declared count and the entries this check lists. */
    private static final class Directory {
        final long offset;
        final int total;
        final List<Entry> entries;

        Directory(long offset, int total, List<Entry> entries) {
            this.offset = offset;
            this.total = total;
            this.entries = entries;
        }
    }

    /** One entry as the central directory gives it, and where its local record is. */
    private static final class Entry {
        String name;
        byte[] digest;
        int nameLength;
        int flags;
        int method;
        long crc;
        long compressed;
        long size;
        long offset;
        /** A directory entry without content, which is not a member. */
        boolean directory;
        /** Its local record is in a ZIP64 record or on another disk, so this reader cannot place it. */
        boolean elsewhere;
        /** Why it is not read, as far as the directory and its local header say. */
        ArchiveEvent skip;
        /** What is ambiguous about it; never an event that skips. */
        final Set<ArchiveEvent> events = EnumSet.noneOf(ArchiveEvent.class);
        long dataStart = -1;
        /** Where its local record, with any data descriptor, ends; -1 until it is placed. */
        long recordEnd = -1;
    }

    /** Thrown when the check stops; the reason is in {@link #stopped}. */
    private static final class Stopped extends Exception {
        private static final long serialVersionUID = 1L;

        Stopped() {
            super(null, null, false, false);
        }
    }

    private Listed list(ArchiveSource source, List<String> parent, int depth, List<ArchiveListing.Member> out) {
        Set<ArchiveEvent> events = EnumSet.noneOf(ArchiveEvent.class);
        Directory directory;
        try {
            directory = directory(source, events);
        } catch (Stopped stop) {
            events.add(stopped);
            return new Listed(events, 0);
        }
        if (directory == null) return new Listed(events, 0);
        try {
            layout(source, directory, events);
        } catch (Stopped stop) {
            // The stop is kept: each member is marked with it below, and the layout is not judged.
        }
        for (Entry entry : directory.entries) {
            // A directory entry is shown only when something is wrong with it: one that cannot be placed would
            // otherwise keep the layout from being judged without a trace.
            if (!entry.directory || entry.skip != null) member(source, entry, parent, depth, out);
        }
        return new Listed(events, directory.total);
    }

    /**
     * Finds the one end record that ends the file, checks it, and walks the whole central directory, keeping the
     * entries this check still lists. Null, with the reason in [events], when the directory cannot be listed.
     */
    private Directory directory(ArchiveSource source, Set<ArchiveEvent> events) throws Stopped {
        check();
        long size;
        try {
            size = source.size();
        } catch (IOException e) {
            throw failed();
        }
        if (size < END_RECORD) return unreadable(events);
        int tailLength = (int) Math.min(size, END_RECORD + LONGEST_COMMENT);
        long tailStart = size - tailLength;
        byte[] tail = new byte[tailLength];
        readFully(source, tailStart, tail, 0, tailLength);
        int end = -1;
        for (int i = tailLength - END_RECORD; i >= 0; i--) {
            if (u32(tail, i) == END_SIGNATURE && i + END_RECORD + u16(tail, i + 20) == tailLength) {
                // Two records that each end the file: which one a reader takes is a guess.
                if (end >= 0) return unreadable(events);
                end = i;
            }
        }
        if (end < 0) return unreadable(events);
        long endPosition = tailStart + end;
        int disk = u16(tail, end + 4);
        int directoryDisk = u16(tail, end + 6);
        int onDisk = u16(tail, end + 8);
        int total = u16(tail, end + 10);
        long directorySize = u32(tail, end + 12);
        long directoryOffset = u32(tail, end + 16);
        boolean locator = endPosition >= 20 && u32At(source, endPosition - 20) == ZIP64_LOCATOR_SIGNATURE;
        if (locator || disk == 0xffff || directoryDisk == 0xffff || onDisk == 0xffff || total == 0xffff
            || directorySize == 0xffffffffL || directoryOffset == 0xffffffffL) {
            events.add(ArchiveEvent.ZIP64);
            return null;
        }
        if (disk != 0 || directoryDisk != 0 || onDisk != total || directoryOffset + directorySize != endPosition) {
            return unreadable(events);
        }
        int slots = Math.max(0, limits.members - considered);
        List<Entry> entries = new ArrayList<>(Math.min(total, slots));
        Cursor cursor = new Cursor(source, directoryOffset, endPosition);
        for (int i = 0; i < total; i++) {
            if (cursor.left() < CENTRAL_HEADER) return unreadable(events);
            int at = cursor.at(CENTRAL_HEADER);
            byte[] bytes = cursor.buffer;
            if (u32(bytes, at) != CENTRAL_SIGNATURE) return unreadable(events);
            int nameLength = u16(bytes, at + 28);
            int extraLength = u16(bytes, at + 30);
            int commentLength = u16(bytes, at + 32);
            long recordLength = (long) CENTRAL_HEADER + nameLength + extraLength + commentLength;
            if (recordLength > cursor.left()) return unreadable(events);
            if (entries.size() < slots) {
                byte[] header = Arrays.copyOfRange(bytes, at, at + CENTRAL_HEADER);
                cursor.position += CENTRAL_HEADER;
                at = cursor.at(nameLength);
                byte[] name = Arrays.copyOfRange(cursor.buffer, at, at + nameLength);
                cursor.position += nameLength;
                at = cursor.at(extraLength);
                entries.add(entry(header, name, cursor.buffer, at, extraLength));
                cursor.position += extraLength + commentLength;
            } else {
                cursor.position += recordLength;
            }
        }
        if (cursor.left() != 0) return unreadable(events);
        considered += entries.size();
        if (entries.size() < total) events.add(ArchiveEvent.MEMBER_LIMIT);
        Map<ByteBuffer, Integer> counts = new HashMap<>();
        for (Entry entry : entries) counts.merge(ByteBuffer.wrap(entry.digest), 1, Integer::sum);
        for (Entry entry : entries) {
            if (counts.get(ByteBuffer.wrap(entry.digest)) > 1) entry.events.add(ArchiveEvent.DUPLICATE_NAME);
        }
        return new Directory(directoryOffset, total, entries);
    }

    private static Directory unreadable(Set<ArchiveEvent> events) {
        events.add(ArchiveEvent.NOT_READABLE);
        return null;
    }

    /** An entry from its central header, [name] and its extra field, with what the directory alone says about it. */
    private Entry entry(byte[] header, byte[] name, byte[] extra, int extraOffset, int extraLength) {
        Entry entry = new Entry();
        int madeBy = u16(header, 4);
        entry.flags = u16(header, 8);
        entry.method = u16(header, 10);
        entry.crc = u32(header, 16);
        entry.compressed = u32(header, 20);
        entry.size = u32(header, 24);
        int diskStart = u16(header, 34);
        long external = u32(header, 38);
        entry.offset = u32(header, 42);
        entry.nameLength = name.length;
        entry.digest = names.digest(name);
        entry.name = display(name, (entry.flags & UTF8_FLAG) != 0, entry.events);
        if (otherUnicodePath(extra, extraOffset, extraLength, name, 0, name.length)) {
            entry.events.add(ArchiveEvent.AMBIGUOUS_NAME);
        }
        int type = fileType(madeBy, external);
        boolean slash = name.length > 0 && name[name.length - 1] == '/';
        // Deflating nothing takes two bytes, which is how Java's own writer stores a directory.
        boolean empty = entry.size == 0 && (entry.compressed == 0 || (entry.method == DEFLATED && entry.compressed == 2));
        entry.directory = slash && empty && (type == REGULAR || type == DIRECTORY);
        if (slash && !entry.directory) entry.events.add(ArchiveEvent.AMBIGUOUS_NAME);
        if (entry.compressed == 0xffffffffL || entry.size == 0xffffffffL || entry.offset == 0xffffffffL || diskStart == 0xffff) {
            entry.skip = ArchiveEvent.ZIP64;
            entry.elsewhere = true;
        } else if (diskStart != 0) {
            entry.skip = ArchiveEvent.DAMAGED;
            entry.elsewhere = true;
        } else if (type == LINK) {
            entry.skip = ArchiveEvent.SYMLINK;
        } else if (type == SPECIAL) {
            entry.skip = ArchiveEvent.SPECIAL_FILE;
        } else if ((entry.flags & ENCRYPTION_FLAGS) != 0 || entry.method == AES) {
            entry.skip = ArchiveEvent.ENCRYPTED;
        } else if (entry.method != STORED && entry.method != DEFLATED) {
            entry.skip = ArchiveEvent.UNSUPPORTED_METHOD;
        } else if (entry.method == STORED && entry.compressed != entry.size) {
            entry.skip = ArchiveEvent.DAMAGED;
        } else if (entry.size > limits.memberBytes) {
            entry.skip = ArchiveEvent.OVERSIZE;
        }
        return entry;
    }

    /** The Unix file type in attributes written by Unix or macOS; any other system's attributes say nothing of it. */
    private static int fileType(int madeBy, long external) {
        int system = madeBy >>> 8;
        if (system != 3 && system != 19) return REGULAR;
        switch ((int) (external >>> 16) & 0170000) {
            case 0:
            case 0100000:
                return REGULAR;
            case 0040000:
                return DIRECTORY;
            case 0120000:
                return LINK;
            default:
                return SPECIAL;
        }
    }

    /** The name to show for [name]'s bytes; adds AMBIGUOUS_NAME to [events] when readers could take it differently. */
    private static String display(byte[] name, boolean utf8, Set<ArchiveEvent> events) {
        if (name.length > LONGEST_NAME) {
            events.add(ArchiveEvent.AMBIGUOUS_NAME);
            return new String(name, 0, LONGEST_NAME, StandardCharsets.UTF_8) + ELLIPSIS;
        }
        boolean ascii = true;
        for (byte b : name) {
            if (b < 0) {
                ascii = false;
                break;
            }
        }
        String text;
        if (ascii) {
            text = new String(name, StandardCharsets.US_ASCII);
        } else {
            // Without the flag, bytes past ASCII are in whatever encoding each reader guesses.
            if (!utf8) events.add(ArchiveEvent.AMBIGUOUS_NAME);
            try {
                text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(name)).toString();
            } catch (CharacterCodingException e) {
                events.add(ArchiveEvent.AMBIGUOUS_NAME);
                text = new String(name, StandardCharsets.UTF_8);
            }
        }
        if (ambiguousPath(text)) events.add(ArchiveEvent.AMBIGUOUS_NAME);
        return text;
    }

    /**
     * Whether a path could name a file outside the archive's own tree, or another file than it seems to: an absolute or
     * drive path, a backslash, an empty, "." or ".." part, or a control or formatting character.
     */
    private static boolean ambiguousPath(String name) {
        if (name.isEmpty() || name.charAt(0) == '/' || name.indexOf('\\') >= 0) return true;
        char first = name.charAt(0);
        if (name.length() >= 2 && name.charAt(1) == ':' && ((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z'))) {
            return true;
        }
        for (int i = 0; i < name.length(); ) {
            int c = name.codePointAt(i);
            switch (Character.getType(c)) {
                case Character.CONTROL:
                case Character.FORMAT:
                case Character.LINE_SEPARATOR:
                case Character.PARAGRAPH_SEPARATOR:
                case Character.SURROGATE:
                    return true;
                default:
                    break;
            }
            i += Character.charCount(c);
        }
        String body = name.endsWith("/") ? name.substring(0, name.length() - 1) : name;
        for (String part : body.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return true;
        }
        return false;
    }

    /** Whether an extra field holds a Unicode Path field that gives another name than [name]'s bytes. */
    private static boolean otherUnicodePath(byte[] extra, int offset, int length, byte[] name, int nameOffset, int nameLength) {
        int at = offset;
        int end = offset + length;
        while (end - at >= 4) {
            int id = u16(extra, at);
            int size = u16(extra, at + 2);
            if (size > end - at - 4) break;
            // Version 1: a version byte, the CRC-32 of the header's name, then the name. A reader may skip the CRC.
            if (id == UNICODE_PATH && size >= 5 && extra[at + 4] == 1
                && !same(extra, at + 9, size - 5, name, nameOffset, nameLength)) {
                return true;
            }
            at += 4 + size;
        }
        return false;
    }

    private static boolean same(byte[] a, int aOffset, int aLength, byte[] b, int bOffset, int bLength) {
        if (aLength != bLength) return false;
        for (int i = 0; i < aLength; i++) {
            if (a[aOffset + i] != b[bOffset + i]) return false;
        }
        return true;
    }

    /**
     * Places each entry's local record, checks its local header against the directory, and judges whether the entries,
     * with any APK Signing Block and the zero padding that puts it on a page, account for every byte before the
     * directory exactly once.
     */
    private void layout(ArchiveSource source, Directory directory, Set<ArchiveEvent> events) throws Stopped {
        long bound = directory.offset;
        List<long[]> extents = new ArrayList<>();
        long block = signingBlock(source, bound);
        if (block >= 0) extents.add(new long[] {block, bound});
        // Gaps are judged only when every entry is listed and placed: an entry not placed could fill one.
        boolean placed = directory.entries.size() == directory.total;
        for (Entry entry : directory.entries) {
            if (!entry.elsewhere) local(source, entry, bound);
            if (entry.recordEnd < 0) {
                placed = false;
            } else {
                extents.add(new long[] {entry.offset, entry.recordEnd});
            }
        }
        extents.sort(Comparator.comparingLong(extent -> extent[0]));
        long covered = 0;
        for (long[] extent : extents) {
            if (extent[0] < covered) {
                events.add(ArchiveEvent.OVERLAPPING_DATA);
            } else if (extent[0] > covered && placed && !(extent[0] == block && pagePadding(source, covered, block))) {
                events.add(ArchiveEvent.UNREFERENCED_DATA);
            }
            covered = Math.max(covered, extent[1]);
        }
        if (placed && covered < bound) events.add(ArchiveEvent.UNREFERENCED_DATA);
    }

    /**
     * Reads [entry]'s local header: where its data starts and its local record ends, and whether the header agrees with
     * the directory. An entry with no local header where the directory points, or whose data runs past [bound], is
     * damaged and not placed.
     */
    private void local(ArchiveSource source, Entry entry, long bound) throws Stopped {
        if (entry.offset > bound - LOCAL_HEADER) {
            damaged(entry);
            return;
        }
        byte[] header = new byte[LOCAL_HEADER];
        readFully(source, entry.offset, header, 0, LOCAL_HEADER);
        if (u32(header, 0) != LOCAL_SIGNATURE) {
            damaged(entry);
            return;
        }
        int flags = u16(header, 6);
        int method = u16(header, 8);
        long localCrc = u32(header, 14);
        long localCompressed = u32(header, 18);
        long localSize = u32(header, 22);
        int nameLength = u16(header, 26);
        int extraLength = u16(header, 28);
        long dataStart = entry.offset + LOCAL_HEADER + nameLength + extraLength;
        long dataEnd = dataStart + entry.compressed;
        if (dataEnd > bound) {
            damaged(entry);
            return;
        }
        byte[] fields = new byte[nameLength + extraLength];
        readFully(source, entry.offset + LOCAL_HEADER, fields, 0, fields.length);
        names.update(fields, 0, nameLength);
        boolean sameName = nameLength == entry.nameLength && MessageDigest.isEqual(names.digest(), entry.digest);
        // With a data descriptor, the local header may leave the checksum and sizes zero.
        boolean deferred = (flags & DESCRIPTOR_FLAG) != 0;
        if (!sameName || flags != entry.flags || method != entry.method || !agrees(localCrc, entry.crc, deferred)
            || !agrees(localCompressed, entry.compressed, deferred) || !agrees(localSize, entry.size, deferred)) {
            entry.events.add(ArchiveEvent.HEADER_MISMATCH);
        }
        if (otherUnicodePath(fields, nameLength, extraLength, fields, 0, nameLength)) {
            entry.events.add(ArchiveEvent.AMBIGUOUS_NAME);
        }
        long recordEnd = dataEnd;
        if (((entry.flags | flags) & DESCRIPTOR_FLAG) != 0) {
            int length = descriptor(source, entry, dataEnd, bound);
            if (length == 0 && (entry.flags & DESCRIPTOR_FLAG) != 0) entry.events.add(ArchiveEvent.HEADER_MISMATCH);
            recordEnd += length;
        }
        entry.dataStart = dataStart;
        entry.recordEnd = recordEnd;
    }

    /**
     * Whether the bytes from [from] to [to], where an APK Signing Block starts, are the padding Android's signing tools
     * put before it so that it starts on a page: fewer than a page of them, all zero. Zeros hold nothing that a reader
     * of local headers could take for an entry.
     */
    private boolean pagePadding(ArchiveSource source, long from, long to) throws Stopped {
        if (to % PAGE != 0 || to - from >= PAGE) return false;
        byte[] padding = new byte[(int) (to - from)];
        readFully(source, from, padding, 0, padding.length);
        for (byte b : padding) {
            if (b != 0) return false;
        }
        return true;
    }

    private static boolean agrees(long local, long central, boolean deferred) {
        return local == central || (deferred && local == 0);
    }

    private static void damaged(Entry entry) {
        if (entry.skip == null) entry.skip = ArchiveEvent.DAMAGED;
    }

    /**
     * The length of the data descriptor at [at] that gives exactly the directory's checksum and sizes, with or without its
     * optional signature; 0 when there is none.
     */
    private int descriptor(ArchiveSource source, Entry entry, long at, long bound) throws Stopped {
        int available = (int) Math.min(16, bound - at);
        if (available < 12) return 0;
        byte[] bytes = new byte[16];
        readFully(source, at, bytes, 0, available);
        if (available == 16 && u32(bytes, 0) == DESCRIPTOR_SIGNATURE && u32(bytes, 4) == entry.crc
            && u32(bytes, 8) == entry.compressed && u32(bytes, 12) == entry.size) {
            return 16;
        }
        if (u32(bytes, 0) == entry.crc && u32(bytes, 4) == entry.compressed && u32(bytes, 8) == entry.size) return 12;
        return 0;
    }

    /**
     * The start of the APK Signing Block that ends where the directory starts, or -1 when there is none. A block holds its
     * size before its ID-value pairs and again before its magic; the two must agree.
     */
    private long signingBlock(ArchiveSource source, long directory) throws Stopped {
        if (directory < 32) return -1;
        byte[] footer = new byte[24];
        readFully(source, directory - 24, footer, 0, 24);
        if (!same(footer, 8, 16, SIGNING_BLOCK_MAGIC, 0, SIGNING_BLOCK_MAGIC.length)) return -1;
        long size = u64(footer, 0);
        if (size < 24 || size > directory - 8) return -1;
        long blockStart = directory - size - 8;
        byte[] head = new byte[8];
        readFully(source, blockStart, head, 0, 8);
        return u64(head, 0) == size ? blockStart : -1;
    }

    /** Reads one member, or marks why it is not read, and lists it if it is an archive itself. */
    private void member(ArchiveSource source, Entry entry, List<String> parent, int depth, List<ArchiveListing.Member> out) {
        List<String> path = new ArrayList<>(parent);
        path.add(entry.name);
        Set<ArchiveEvent> events = EnumSet.noneOf(ArchiveEvent.class);
        events.addAll(entry.events);
        ArchiveEvent skip = entry.skip;
        if (skip == null) skip = poll();
        if (skip == null && entry.size > limits.totalBytes - expanded) {
            stopped = ArchiveEvent.TOTAL_LIMIT;
            skip = stopped;
        }
        Expansion expansion = null;
        if (skip == null) {
            expansion = expand(source, entry, depth < limits.depth);
            skip = expansion.skip;
        }
        if (skip != null) {
            events.add(skip);
            out.add(new ArchiveListing.Member(path, null, 0, events, null));
            return;
        }
        if (expansion.checksum != entry.crc) events.add(ArchiveEvent.CRC_MISMATCH);
        Set<ArchiveEvent> nestedEvents = null;
        List<ArchiveListing.Member> nested = new ArrayList<>();
        if (expansion.archive()) {
            if (expansion.kept == null) {
                nestedEvents = EnumSet.of(ArchiveEvent.TOO_DEEP);
            } else {
                nestedEvents = list(ArchiveSource.of(expansion.kept), path, depth + 1, nested).events;
            }
        }
        out.add(new ArchiveListing.Member(path, expansion.sha256, expansion.produced, events, nestedEvents));
        out.addAll(nested);
    }

    /** One member's expansion: its digest, checksum and size, its first bytes, and its bytes when it may be listed. */
    private final class Expansion {
        final Entry entry;
        final boolean keep;
        final long ratioCap;
        final byte[] head = new byte[4];
        long produced;
        byte[] kept;
        ArchiveEvent skip;
        String sha256;
        long checksum;

        Expansion(Entry entry, boolean keep) {
            this.entry = entry;
            this.keep = keep;
            this.ratioCap = entry.compressed > Long.MAX_VALUE / limits.ratio ? Long.MAX_VALUE : entry.compressed * limits.ratio;
        }

        /** Takes [n] expanded bytes; false, with the reason in [skip], when the member must not be read further. */
        boolean take(byte[] bytes, int offset, int n) {
            expanded += n;
            if (n > entry.size - produced) {
                skip = ArchiveEvent.DAMAGED;
                return false;
            }
            long before = produced;
            produced += n;
            if (produced >= limits.ratioFloor && produced > ratioCap) {
                skip = ArchiveEvent.RATIO;
                return false;
            }
            contents.update(bytes, offset, n);
            crc.update(bytes, offset, n);
            if (before < head.length) {
                System.arraycopy(bytes, offset, head, (int) before, (int) Math.min(head.length - before, n));
                if (keep && produced >= head.length && archive()) {
                    kept = new byte[(int) entry.size];
                    System.arraycopy(head, 0, kept, 0, (int) before);
                }
            }
            if (kept != null) System.arraycopy(bytes, offset, kept, (int) before, n);
            return true;
        }

        /** Whether the bytes start as an archive does: a local file header, or the end record of an empty archive. */
        boolean archive() {
            return produced >= head.length && head[0] == 'P' && head[1] == 'K'
                && ((head[2] == 3 && head[3] == 4) || (head[2] == 5 && head[3] == 6));
        }
    }

    private Expansion expand(ArchiveSource source, Entry entry, boolean keep) {
        contents.reset();
        crc.reset();
        Expansion expansion = new Expansion(entry, keep);
        try {
            if (entry.method == STORED) {
                copy(source, entry, expansion);
            } else {
                inflate(source, entry, expansion);
            }
            if (expansion.skip == null && expansion.produced != entry.size) expansion.skip = ArchiveEvent.DAMAGED;
            // A check that stopped while the member was read leaves it unread.
            if (expansion.skip == null) check();
        } catch (Stopped stop) {
            expansion.skip = stopped;
        }
        if (expansion.skip != null) {
            expansion.kept = null;
            return expansion;
        }
        expansion.sha256 = hex(contents.digest());
        expansion.checksum = crc.getValue();
        return expansion;
    }

    private void copy(ArchiveSource source, Entry entry, Expansion expansion) throws Stopped {
        long position = entry.dataStart;
        long remaining = entry.compressed;
        while (remaining > 0) {
            int n = (int) Math.min(CHUNK, remaining);
            readFully(source, position, chunk, 0, n);
            position += n;
            remaining -= n;
            if (!expansion.take(chunk, 0, n)) return;
        }
    }

    /** Inflates exactly the entry's stored bytes: the stream must end where they do, and not before. */
    private void inflate(ArchiveSource source, Entry entry, Expansion expansion) throws Stopped {
        Inflater inflater = new Inflater(true);
        try {
            long position = entry.dataStart;
            long remaining = entry.compressed;
            boolean padded = false;
            while (!inflater.finished()) {
                if (inflater.needsInput()) {
                    if (remaining > 0) {
                        int n = (int) Math.min(CHUNK, remaining);
                        readFully(source, position, chunk, 0, n);
                        position += n;
                        remaining -= n;
                        inflater.setInput(chunk, 0, n);
                    } else if (!padded) {
                        // zlib may ask for one byte past a raw stream; a stream that uses it does not end in the entry.
                        padded = true;
                        inflater.setInput(PAD, 0, 1);
                    } else {
                        expansion.skip = ArchiveEvent.DAMAGED;
                        return;
                    }
                }
                int n;
                try {
                    n = inflater.inflate(output);
                } catch (DataFormatException broken) {
                    expansion.skip = ArchiveEvent.DAMAGED;
                    return;
                }
                if (n > 0) {
                    if (!expansion.take(output, 0, n)) return;
                } else if (!inflater.needsInput() && !inflater.finished()) {
                    // No progress with input left: never loop on it.
                    expansion.skip = ArchiveEvent.DAMAGED;
                    return;
                }
                check();
            }
            if (inflater.getBytesRead() != entry.compressed) expansion.skip = ArchiveEvent.DAMAGED;
        } finally {
            inflater.end();
        }
    }

    /** Reads the bytes from a position up to an end in order, a chunk at a time. */
    private final class Cursor {
        final ArchiveSource source;
        final long end;
        final byte[] buffer = new byte[CHUNK];
        long base;
        int length;
        long position;

        Cursor(ArchiveSource source, long position, long end) {
            this.source = source;
            this.position = position;
            this.end = end;
            this.base = position;
        }

        long left() {
            return end - position;
        }

        /** Makes the next [count] bytes, which the caller has checked are left, readable in [buffer]: their offset there. */
        int at(int count) throws Stopped {
            if (position < base || position + count > base + length) {
                base = position;
                length = (int) Math.min(CHUNK, end - position);
                readFully(source, base, buffer, 0, length);
            }
            return (int) (position - base);
        }
    }

    private long u32At(ArchiveSource source, long position) throws Stopped {
        byte[] bytes = new byte[4];
        readFully(source, position, bytes, 0, 4);
        return u32(bytes, 0);
    }

    /** Reads exactly [length] bytes, checking before each read whether the check has stopped. */
    private void readFully(ArchiveSource source, long position, byte[] buffer, int offset, int length) throws Stopped {
        while (length > 0) {
            check();
            int n;
            try {
                n = source.read(position, buffer, offset, length);
            } catch (IOException e) {
                throw failed();
            }
            // The source ends before the size it gave.
            if (n <= 0) throw failed();
            position += n;
            offset += n;
            length -= n;
        }
    }

    /** Why the check has stopped, or null while it goes on. Once stopped, it stays stopped for the same reason. */
    private ArchiveEvent poll() {
        if (stopped == null) {
            if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                stopped = ArchiveEvent.CANCELLED;
            } else if (clock.getAsLong() - start > limits.nanos) {
                stopped = ArchiveEvent.TIMED_OUT;
            }
        }
        return stopped;
    }

    private void check() throws Stopped {
        if (poll() != null) throw new Stopped();
    }

    /** A read that failed: the check stops, for a reason it already had or else for the read error. */
    private Stopped failed() {
        if (poll() == null) stopped = ArchiveEvent.READ_ERROR;
        return new Stopped();
    }

    private static int u16(byte[] bytes, int at) {
        return (bytes[at] & 0xff) | (bytes[at + 1] & 0xff) << 8;
    }

    private static long u32(byte[] bytes, int at) {
        return u16(bytes, at) | (long) u16(bytes, at + 2) << 16;
    }

    private static long u64(byte[] bytes, int at) {
        return u32(bytes, at) | u32(bytes, at + 4) << 32;
    }

    private static String hex(byte[] digest) {
        char[] text = new char[digest.length * 2];
        for (int i = 0; i < digest.length; i++) {
            text[2 * i] = HEX[(digest[i] >> 4) & 0xf];
            text[2 * i + 1] = HEX[digest[i] & 0xf];
        }
        return new String(text);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required on every Java platform", e);
        }
    }
}
