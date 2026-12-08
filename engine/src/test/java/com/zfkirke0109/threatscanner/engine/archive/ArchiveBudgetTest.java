package com.zfkirke0109.threatscanner.engine.archive;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.DEFLATED;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.DESCRIPTOR;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.ENCRYPTED;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.STRONG_ENCRYPTION;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.UTF8;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.archive;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.concat;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.deflate;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.endRecord;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.file;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.named;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.signingBlock;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.unicodePath;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.utf8;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.zip;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Issue 11.1: the bounded reader of a ZIP or APK file's members. It reads only what the central directory names,
 * within fixed limits, and names every reason a member was not read or could be read differently by another reader.
 * Every archive here is built by {@link Zips} from project-made text. The reader only hashes: nothing is run.
 */
public final class ArchiveBudgetTest {
    private static final ArchiveReader.Limits DEFAULT = ArchiveReader.Limits.DEFAULT;

    private ArchiveBudgetTest() {}

    public static void testTheDefaultLimitsAreThePlannedOnes() throws Exception {
        equal(2_000, DEFAULT.members, "members one check lists");
        equal(1, DEFAULT.depth, "levels of nested archives opened");
        equal(32L << 20, DEFAULT.memberBytes, "bytes one member may expand to");
        equal(128L << 20, DEFAULT.totalBytes, "bytes one check may expand in all");
        equal(1L << 20, DEFAULT.ratioFloor, "bytes a member expands before its ratio is judged");
        equal(100, DEFAULT.ratio, "the expansion ratio");
        equal(30_000_000_000L, DEFAULT.nanos, "the time for one check");
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(0, 1, 1, 1, 1, 1, 1));
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, -1, 1, 1, 1, 1, 1));
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, 1, 0, 1, 1, 1, 1));
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, 1, 1, 0, 1, 1, 1));
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, 1, 1, 1, -1, 1, 1));
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, 1, 1, 1, 1, 0, 1));
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, 1, 1, 1, 1, 1, 0));
        // A nested archive is held in memory while it is listed, so one member is at most 1 GiB.
        new ArchiveReader.Limits(1, 1, 1L << 30, 1, 1, 1, 1);
        fails(IllegalArgumentException.class, () -> new ArchiveReader.Limits(1, 1, (1L << 30) + 1, 1, 1, 1, 1));
    }

    public static void testAMemberIsReadWholeOrSaysWhyNot() throws Exception {
        String digest = sha256(utf8("harmless\n"));
        List<String> a = List.of("a.txt");
        // Not read: exactly one reason it was not, no size and no contents; other events may come with it.
        new ArchiveListing.Member(a, null, 0, Set.of(ArchiveEvent.DAMAGED, ArchiveEvent.AMBIGUOUS_NAME), null);
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, null, 0, Set.of(), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, null, 0,
            Set.of(ArchiveEvent.DAMAGED, ArchiveEvent.RATIO), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, null, 9, Set.of(ArchiveEvent.DAMAGED), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, null, 0, Set.of(ArchiveEvent.DAMAGED), Set.of()));
        // Read: a digest and a size, and no reason it was not read.
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, digest, 9, Set.of(ArchiveEvent.DAMAGED), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, digest.toUpperCase(), 9, Set.of(), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(a, digest, -1, Set.of(), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing.Member(List.of(), digest, 9, Set.of(), null));
        fails(IllegalArgumentException.class, () -> new ArchiveListing(List.of(), Set.of(), -1));
        // Complete only when read whole, with nothing ambiguous about it or its contents.
        that(new ArchiveListing.Member(a, digest, 9, Set.of(), null).complete(), "read whole");
        that(!new ArchiveListing.Member(a, digest, 9, Set.of(ArchiveEvent.DUPLICATE_NAME), null).complete(), "a duplicate");
        that(!new ArchiveListing.Member(a, digest, 9, Set.of(), Set.of(ArchiveEvent.TOO_DEEP)).complete(), "contents not listed");
        that(new ArchiveListing.Member(a, digest, 9, Set.of(), Set.of()).complete(), "contents listed whole");
        that(!new ArchiveListing(List.of(), Set.of(ArchiveEvent.NOT_READABLE), 0).complete(), "an archive not listed");
    }

    public static void testAPlainArchiveIsReadWhole() throws Exception {
        ArchiveListing listing = read(zip(file("notes.txt", "harmless notes\n"),
            file("docs/readme.txt", "harmless readme\n").deflated()));
        equal(2, listing.members.size(), "both members");
        wasRead(listing.members.get(0), List.of("notes.txt"), utf8("harmless notes\n"));
        wasRead(listing.members.get(1), List.of("docs/readme.txt"), utf8("harmless readme\n"));
        equal(Set.of(), listing.events, "no event about the archive");
        equal(2, listing.listed, "the end record lists two entries");
        that(listing.complete(), "every member was read whole");
    }

    public static void testAnArchiveFromJavasOwnWriterIsComplete() throws Exception {
        byte[] stored = utf8("harmless three\n");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream out = new ZipOutputStream(bytes)) {
            out.putNextEntry(new ZipEntry("one.txt"));
            out.write(utf8("harmless one\n"));
            out.closeEntry();
            out.putNextEntry(new ZipEntry("dir/"));
            out.closeEntry();
            out.putNextEntry(new ZipEntry("dir/two.txt"));
            out.write(utf8("harmless two\n".repeat(200)));
            out.closeEntry();
            ZipEntry entry = new ZipEntry("three.txt");
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(stored.length);
            CRC32 crc = new CRC32();
            crc.update(stored);
            entry.setCrc(crc.getValue());
            out.putNextEntry(entry);
            out.write(stored);
            out.closeEntry();
            out.setComment("harmless comment");
        }
        // Deflated entries from ZipOutputStream end with data descriptors.
        ArchiveListing listing = read(bytes.toByteArray());
        equal(List.of(List.of("one.txt"), List.of("dir/two.txt"), List.of("three.txt")), paths(listing),
            "the files, without the directory");
        wasRead(listing.members.get(1), List.of("dir/two.txt"), utf8("harmless two\n".repeat(200)));
        equal(4, listing.listed, "the end record counts the directory too");
        that(listing.complete(), "complete: " + listing);
    }

    public static void testDataDescriptorsWithAndWithoutTheirSignatureAreAccountedFor() throws Exception {
        byte[] text = utf8("harmless described text\n".repeat(20));
        ArchiveListing listing = read(zip(file("signed.txt", text).deflated().descriptor(true),
            file("bare.txt", text).deflated().descriptor(false), file("last.txt", "harmless last\n")));
        wasRead(listing.members.get(0), List.of("signed.txt"), text);
        wasRead(listing.members.get(1), List.of("bare.txt"), text);
        that(listing.complete(), "complete: " + listing);
    }

    public static void testDirectoriesAreNotMembers() throws Exception {
        ArchiveListing listing = read(zip(file("dir/", ""), file("dir/a.txt", "harmless a\n")));
        equal(List.of(List.of("dir/a.txt")), paths(listing), "only the file is a member");
        that(listing.complete(), "complete");
        // An entry named like a directory that holds bytes is read, and its name is ambiguous.
        ArchiveListing odd = read(zip(file("dir/", "harmless bytes under a directory's name\n")));
        equal(sha256(utf8("harmless bytes under a directory's name\n")), odd.members.get(0).sha256, "its bytes are read");
        equal(Set.of(ArchiveEvent.AMBIGUOUS_NAME), odd.members.get(0).events, "a directory with content");
        // A directory entry that points where no local record is would keep the layout from being judged, so it is shown.
        ArchiveListing lost = read(zip(file("dir/", "").at(5), file("a.txt", "harmless a\n")));
        equal(List.of(List.of("dir/"), List.of("a.txt")), paths(lost), "the lost directory is shown");
        notRead(lost.members.get(0), ArchiveEvent.DAMAGED);
        that(!lost.complete(), "partial");
    }

    public static void testAnEmptyArchiveHasNoMembers() throws Exception {
        ArchiveListing listing = read(archive().comment(utf8("harmless comment")).build());
        equal(List.of(), listing.members, "no members");
        equal(0, listing.listed, "none listed");
        that(listing.complete(), "an empty archive is read whole");
    }

    public static void testABenignNestedArchiveIsReadOneLevelDown() throws Exception {
        byte[] inner = zip(file("a.txt", "harmless inner a\n"), file("b.txt", "harmless inner b\n").deflated());
        ArchiveListing listing = read(zip(file("outer.txt", "harmless outer\n"), file("inner.zip", inner).deflated(),
            file("last.txt", "harmless last\n")));
        equal(List.of(List.of("outer.txt"), List.of("inner.zip"), List.of("inner.zip", "a.txt"),
            List.of("inner.zip", "b.txt"), List.of("last.txt")), paths(listing), "a nested archive's members follow it");
        ArchiveListing.Member nested = listing.members.get(1);
        equal(sha256(inner), nested.sha256, "the nested archive is a member itself");
        equal(Set.of(), nested.contents, "and its own members were all read");
        wasRead(listing.members.get(2), List.of("inner.zip", "a.txt"), utf8("harmless inner a\n"));
        wasRead(listing.members.get(3), List.of("inner.zip", "b.txt"), utf8("harmless inner b\n"));
        equal(null, listing.members.get(0).contents, "a member that is not an archive has no contents");
        that(listing.complete(), "complete: " + listing);
    }

    public static void testAnArchiveIsKnownByItsBytesNotItsName() throws Exception {
        byte[] inner = zip(file("a.txt", "harmless inner a\n"));
        ArchiveListing listing = read(zip(file("looks.zip", "harmless text named like an archive\n"),
            file("data.bin", inner)));
        equal(List.of(List.of("looks.zip"), List.of("data.bin"), List.of("data.bin", "a.txt")), paths(listing),
            "only the member that is an archive is opened");
        equal(null, listing.members.get(0).contents, "text named .zip is a file");
        that(listing.complete(), "complete");
        // An empty archive starts with its end record.
        ArchiveListing empty = read(zip(file("empty.bin", archive().build())));
        equal(Set.of(), empty.members.get(0).contents, "an empty archive is opened, and holds nothing");
    }

    public static void testAnArchiveTwoLevelsDownIsReadAsAFileOnly() throws Exception {
        byte[] deep = zip(file("x.txt", "harmless deep\n"));
        byte[] middle = zip(file("deep.zip", deep));
        ArchiveListing listing = read(zip(file("middle.zip", middle)));
        equal(List.of(List.of("middle.zip"), List.of("middle.zip", "deep.zip")), paths(listing),
            "the members two levels down are not listed");
        ArchiveListing.Member deepZip = listing.members.get(1);
        equal(sha256(deep), deepZip.sha256, "the archive two levels down is read as a file");
        equal(Set.of(), deepZip.events, "and nothing is wrong with it as a file");
        equal(Set.of(ArchiveEvent.TOO_DEEP), deepZip.contents, "but its own members are below the limit");
        that(!listing.complete(), "partial");
        // With no nested level allowed, the first nested archive is read as a file only.
        ArchiveListing flat = read(zip(file("middle.zip", middle)), new ArchiveReader.Limits(DEFAULT.members, 0,
            DEFAULT.memberBytes, DEFAULT.totalBytes, DEFAULT.ratioFloor, DEFAULT.ratio, DEFAULT.nanos));
        equal(Set.of(ArchiveEvent.TOO_DEEP), flat.members.get(0).contents, "depth 0 opens no nested archive");
    }

    public static void testANestedArchivesOwnProblemsStayWithIt() throws Exception {
        byte[] inner = archive().add(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n"))
            .after(0, utf8("harmless bytes no entry names")).build();
        ArchiveListing listing = read(zip(file("inner.zip", inner)));
        equal(Set.of(), listing.events, "the selected archive is sound");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), listing.members.get(0).contents, "the nested one is not");
        equal(3, listing.members.size(), "its members are still read");
        that(!listing.complete(), "partial");
    }

    public static void testAnApkSigningBlockBeforeTheDirectoryIsNotUnreferencedData() throws Exception {
        byte[] block = signingBlock(utf8("harmless signature bytes"));
        ArchiveListing apk = read(archive().add(file("AndroidManifest.xml", "harmless manifest\n"),
            file("classes.dex", "harmless text\n").deflated()).beforeDirectory(block).build());
        equal(2, apk.members.size(), "both members");
        that(apk.complete(), "a signing block is part of an APK: " + apk);
        // A block whose two size fields disagree is not a signing block.
        byte[] broken = block.clone();
        broken[0] ^= 1;
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA),
            read(archive().add(file("a.txt", "harmless a\n")).beforeDirectory(broken).build()).events, "a broken block");
        // Nor is one without its magic.
        byte[] unmagic = block.clone();
        unmagic[unmagic.length - 1] ^= 1;
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA),
            read(archive().add(file("a.txt", "harmless a\n")).beforeDirectory(unmagic).build()).events, "a block without its magic");
    }

    /**
     * Android's own signing tools pad the bytes before an APK Signing Block with zeros so that the block starts on a
     * 4096-byte page, so almost every signed APK has such padding. It is accounted for only as exactly that: fewer than a
     * page of zero bytes, ending on a page where a well-formed signing block starts.
     */
    public static void testZerosThatPutASigningBlockOnAPageAreNotUnreferencedData() throws Exception {
        byte[] block = signingBlock(utf8("harmless signature bytes"));
        int end = directoryOffset(apkEntries().build());
        int padding = PAGE - end % PAGE;
        that(padding > 1 && padding < PAGE, "the entries end inside the first page: " + end);
        ArchiveListing apk = read(apkEntries().beforeDirectory(concat(new byte[padding], block)).build());
        equal(2, apk.members.size(), "both members");
        that(apk.complete(), "padding that puts the block on a page is part of an APK: " + apk);

        byte[] marked = new byte[padding];
        marked[padding / 2] = 1;
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), read(apkEntries().beforeDirectory(concat(marked, block)).build()).events,
            "padding that is not all zeros");
        byte[] header = new byte[padding];
        System.arraycopy(new byte[] {'P', 'K', 3, 4}, 0, header, 0, 4);
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), read(apkEntries().beforeDirectory(concat(header, block)).build()).events,
            "padding that starts like a local header");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA),
            read(apkEntries().beforeDirectory(concat(new byte[padding - 1], block)).build()).events, "zeros that leave the block off its page");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA),
            read(apkEntries().beforeDirectory(concat(new byte[padding + PAGE], block)).build()).events, "more than a page of zeros");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), read(apkEntries().beforeDirectory(new byte[padding]).build()).events,
            "zeros with no signing block after them");
        byte[] broken = block.clone();
        broken[0] ^= 1;
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA),
            read(apkEntries().beforeDirectory(concat(new byte[padding], broken)).build()).events, "zeros before a broken block");
        // Zeros that put the next entry, not a signing block, on a page.
        int first = directoryOffset(archive().add(file("AndroidManifest.xml", "harmless manifest\n")).build());
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA),
            read(archive().add(file("AndroidManifest.xml", "harmless manifest\n")).after(0, new byte[PAGE - first % PAGE])
                .add(file("classes.dex", "harmless text\n").deflated()).beforeDirectory(block).build()).events,
            "zeros between entries");
        // Entries that end on a page need no padding, so a page of zeros after them is not padding either.
        equal(PAGE, directoryOffset(pageOfEntries().build()), "the entries end on a page");
        that(read(pageOfEntries().beforeDirectory(block).build()).complete(), "a block right after them");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), read(pageOfEntries().beforeDirectory(concat(new byte[PAGE], block)).build()).events,
            "a whole page of zeros");
    }

    private static final int PAGE = 4096;

    /** One stored entry whose local record fills the first page exactly: a 30-byte header, its name and its text. */
    private static Zips.Archive pageOfEntries() {
        return archive().add(file("filler.txt", "x".repeat(PAGE - 30 - "filler.txt".length())));
    }

    private static Zips.Archive apkEntries() {
        return archive().add(file("AndroidManifest.xml", "harmless manifest\n"), file("classes.dex", "harmless text\n").deflated());
    }

    /** Where the central directory of an archive without a comment starts, as its end record gives it. */
    private static int directoryOffset(byte[] zip) {
        int at = zip.length - 22 + 16;
        return (zip[at] & 0xff) | (zip[at + 1] & 0xff) << 8 | (zip[at + 2] & 0xff) << 16 | (zip[at + 3] & 0xff) << 24;
    }

    public static void testDuplicateNamesAreEachReadAndFlagged() throws Exception {
        ArchiveListing listing = read(zip(file("a.txt", "harmless first a\n"), file("b.txt", "harmless b\n"),
            file("a.txt", "harmless second a\n").deflated()));
        equal(3, listing.members.size(), "every entry is a member");
        equal(sha256(utf8("harmless first a\n")), listing.members.get(0).sha256, "the first copy is read");
        equal(sha256(utf8("harmless second a\n")), listing.members.get(2).sha256, "and so is the second");
        equal(Set.of(ArchiveEvent.DUPLICATE_NAME), listing.members.get(0).events, "the first copy is flagged");
        equal(Set.of(), listing.members.get(1).events, "another name is not");
        equal(Set.of(ArchiveEvent.DUPLICATE_NAME), listing.members.get(2).events, "the second copy is flagged");
        that(!listing.complete(), "a duplicate name leaves the listing partial");
    }

    public static void testNamesThatCouldNameAnotherFileAreAmbiguous() throws Exception {
        String rlo = new String(Character.toChars(0x202e));
        String bell = String.valueOf((char) 7);
        List<byte[]> ambiguous = new ArrayList<>(List.of(utf8("../escape.txt"), utf8("/absolute.txt"),
            utf8("C:/drive.txt"), utf8("back\\slash.txt"), utf8("double//slash.txt"), utf8("./dot.txt"),
            utf8("a/../b.txt"), utf8(""), utf8("bell" + bell + ".txt"), utf8("invoice" + rlo + "txt.apk")));
        byte[] tooLong = new byte[4097];
        Arrays.fill(tooLong, (byte) 'a');
        ambiguous.add(tooLong);
        for (byte[] name : ambiguous) {
            ArchiveListing listing = read(zip(named(name, utf8("harmless\n")).flags(UTF8)));
            ArchiveListing.Member member = listing.members.get(0);
            equal(Set.of(ArchiveEvent.AMBIGUOUS_NAME), member.events, "the name " + Arrays.toString(name));
            equal(sha256(utf8("harmless\n")), member.sha256, "is still read");
        }
        // A name too long to be a path is shown by its first 4,096 bytes, so names cannot fill the phone's memory.
        String shown = read(zip(named(tooLong, utf8("harmless\n")).flags(UTF8))).members.get(0).path.get(0);
        equal("a".repeat(4096) + (char) 0x2026, shown, "a long name is shown shortened");
        // Bytes that are not ASCII, without the flag that says they are UTF-8, mean what each reader guesses.
        byte[] cafe = utf8("caf" + new String(Character.toChars(0xe9)) + ".txt");
        equal(Set.of(ArchiveEvent.AMBIGUOUS_NAME), read(zip(named(cafe, utf8("harmless\n")))).members.get(0).events,
            "a name in an unstated encoding");
        // Bytes that claim to be UTF-8 but are not.
        byte[] invalid = {'b', 'a', 'd', (byte) 0xc3, '.', 't', 'x', 't'};
        equal(Set.of(ArchiveEvent.AMBIGUOUS_NAME), read(zip(named(invalid, utf8("harmless\n")).flags(UTF8)))
            .members.get(0).events, "a name that is not the UTF-8 it claims to be");
        // Names that are only spelled alike are distinct members on every reader that follows the format.
        byte[] longest = new byte[4096];
        Arrays.fill(longest, (byte) 'a');
        ArchiveListing benign = read(zip(file("res/raw/a.png", "harmless a\n"), named(cafe, utf8("harmless\n")).flags(UTF8),
            file("A.txt", "harmless upper\n"), file("a.txt", "harmless lower\n"), file("dir/sub/file.txt", "harmless\n"),
            named(longest, utf8("harmless\n"))));
        that(benign.complete(), "ordinary names: " + benign);
    }

    public static void testAUnicodePathFieldThatNamesAnotherFileIsAmbiguous() throws Exception {
        byte[] name = utf8("invoice.pdf");
        ArchiveListing listing = read(zip(named(name, utf8("harmless\n")).extra(unicodePath(name, "invoice.apk")),
            file("same.txt", "harmless\n").extra(unicodePath(utf8("same.txt"), "same.txt"))));
        equal(Set.of(ArchiveEvent.AMBIGUOUS_NAME), listing.members.get(0).events, "another name in the extra field");
        equal(Set.of(), listing.members.get(1).events, "a field that agrees is no ambiguity");
        // A streaming reader takes the name from the local header, so a local field that names another file counts too.
        ArchiveListing local = read(zip(file("local.pdf", "harmless\n").localExtra(unicodePath(utf8("local.pdf"), "local.apk"))));
        equal(Set.of(ArchiveEvent.AMBIGUOUS_NAME), local.members.get(0).events, "another name in the local extra field");
    }

    public static void testALocalHeaderThatDisagreesWithTheDirectoryIsFlagged() throws Exception {
        List<Zips.Entry> disagreeing = List.of(file("name.txt", "harmless\n").localName("other.txt"),
            file("case.txt", "harmless\n").localName("CASE.txt"),
            file("method.txt", "harmless\n").localMethod(DEFLATED), file("sizes.txt", "harmless\n").localSizes(1, 9, 9),
            file("flags.txt", "harmless\n").localFlags(DESCRIPTOR), file("crypt.txt", "harmless\n").localFlags(ENCRYPTED));
        for (Zips.Entry entry : disagreeing) {
            ArchiveListing listing = read(zip(entry));
            ArchiveListing.Member member = listing.members.get(0);
            equal(Set.of(ArchiveEvent.HEADER_MISMATCH), member.events, member.path + "'s local header disagrees");
            equal(sha256(utf8("harmless\n")), member.sha256, member.path + " is read as the directory describes it");
            equal(Set.of(), listing.events, member.path + "'s local record is still accounted for");
        }
        // A data descriptor that disagrees with the directory is not counted as this entry's descriptor.
        byte[] text = utf8("harmless described text\n");
        ArchiveListing described = read(zip(file("d.txt", text).deflated().descriptor(true).descriptorCrc(1)));
        equal(Set.of(ArchiveEvent.HEADER_MISMATCH), described.members.get(0).events, "a descriptor that disagrees");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), described.events, "its bytes are accounted for by nothing");
    }

    public static void testEncryptedMembersAreNotRead() throws Exception {
        ArchiveListing listing = read(zip(file("plain.txt", "harmless plain\n"),
            file("locked.txt", "harmless stand-in for encrypted bytes\n").flags(ENCRYPTED),
            file("strong.txt", "harmless stand-in for encrypted bytes\n").flags(STRONG_ENCRYPTION),
            file("aes.txt", "harmless stand-in for encrypted bytes\n").method(99)));
        wasRead(listing.members.get(0), List.of("plain.txt"), utf8("harmless plain\n"));
        for (int i = 1; i < 4; i++) notRead(listing.members.get(i), ArchiveEvent.ENCRYPTED);
        that(!listing.complete(), "encrypted content leaves the listing partial");
    }

    public static void testUnsupportedMethodsAreNotRead() throws Exception {
        for (int method : new int[] {1, 6, 9, 12, 14, 93, 95, 98}) {
            ArchiveListing listing = read(zip(file("packed.bin", "harmless stand-in for packed bytes\n").method(method)));
            notRead(listing.members.get(0), ArchiveEvent.UNSUPPORTED_METHOD);
        }
    }

    public static void testLinksAndSpecialFilesAreNotRead() throws Exception {
        ArchiveListing listing = read(zip(file("link", "../harmless/target").unix(0120777),
            file("darwin-link", "harmless/target").madeBy((19 << 8) | 20).external(0120777L << 16),
            file("device", "").unix(0020644), file("fifo", "").unix(0010644), file("block", "").unix(0060644),
            file("socket", "").unix(0140644), file("regular.txt", "harmless regular\n").unix(0100644),
            file("dir/", "").unix(040755), file("dos.txt", "harmless dos\n").external(0120777L << 16)));
        equal(8, listing.members.size(), "the directory is not a member");
        notRead(listing.members.get(0), ArchiveEvent.SYMLINK);
        notRead(listing.members.get(1), ArchiveEvent.SYMLINK);
        for (int i = 2; i < 6; i++) notRead(listing.members.get(i), ArchiveEvent.SPECIAL_FILE);
        wasRead(listing.members.get(6), List.of("regular.txt"), utf8("harmless regular\n"));
        // Unix modes mean nothing in attributes written by MS-DOS.
        wasRead(listing.members.get(7), List.of("dos.txt"), utf8("harmless dos\n"));
    }

    public static void testAMemberLargerThanTheLimitIsNotRead() throws Exception {
        byte[] limit = new byte[(int) DEFAULT.memberBytes];
        ArchiveListing atLimit = read(zip(file("limit.bin", limit)));
        equal(sha256(limit), atLimit.members.get(0).sha256, "a member of exactly 32 MiB is read");
        that(atLimit.complete(), "complete");
        byte[] over = new byte[(int) DEFAULT.memberBytes + 1];
        notRead(read(zip(file("over.bin", over))).members.get(0), ArchiveEvent.OVERSIZE);
        ArchiveListing small = read(zip(file("a.txt", new byte[1000]), file("b.txt", new byte[1001])), limits(10, 1000, 10_000));
        equal(sha256(new byte[1000]), small.members.get(0).sha256, "at the member limit");
        notRead(small.members.get(1), ArchiveEvent.OVERSIZE);
    }

    public static void testExpansionBeyondTheRatioStopsAMember() throws Exception {
        notRead(read(zip(file("zeros.bin", new byte[2 << 20]).deflated())).members.get(0), ArchiveEvent.RATIO);
        notRead(read(zip(file("floor.bin", new byte[1 << 20]).deflated())).members.get(0), ArchiveEvent.RATIO);
        // Below 1 MiB the ratio is not judged.
        byte[] small = new byte[(1 << 20) - 1];
        ArchiveListing under = read(zip(file("small.bin", small).deflated()));
        equal(sha256(small), under.members.get(0).sha256, "read below the floor");
        that(under.complete(), "complete");
        // Text that compresses less than 100:1 is read past the floor.
        byte[] text = new byte[3 << 20];
        long seed = 1;
        for (int i = 0; i < text.length; i++) {
            seed = seed * 6364136223846793005L + 1442695040888963407L;
            text[i] = (byte) ('a' + (int) ((seed >>> 33) % 16));
        }
        equal(sha256(text), read(zip(file("text.txt", text).deflated())).members.get(0).sha256, "ordinary text");
    }

    public static void testTheTotalBudgetStopsTheRest() throws Exception {
        byte[] piece = new byte[4000];
        Arrays.fill(piece, (byte) 'x');
        ArchiveListing listing = read(zip(file("1.txt", piece), file("2.txt", piece), file("3.txt", piece).deflated(),
            file("4.txt", piece), file("5.txt", new byte[1000])), limits(10, 5000, 10_000));
        equal(sha256(piece), listing.members.get(0).sha256, "the first member fits");
        equal(sha256(piece), listing.members.get(1).sha256, "so does the second");
        notRead(listing.members.get(2), ArchiveEvent.TOTAL_LIMIT);
        notRead(listing.members.get(3), ArchiveEvent.TOTAL_LIMIT);
        // Once the budget stops the check, a member that would still fit is not read either.
        notRead(listing.members.get(4), ArchiveEvent.TOTAL_LIMIT);
        that(!listing.complete(), "partial");
    }

    public static void testTheMemberLimitStopsTheListing() throws Exception {
        ArchiveListing listing = read(zip(file("1.txt", "a"), file("2.txt", "b"), file("3.txt", "c"), file("4.txt", "d"),
            file("5.txt", "e")), limits(3, DEFAULT.memberBytes, DEFAULT.totalBytes));
        equal(List.of(List.of("1.txt"), List.of("2.txt"), List.of("3.txt")), paths(listing), "the first three");
        equal(5, listing.listed, "the end record lists five");
        equal(Set.of(ArchiveEvent.MEMBER_LIMIT), listing.events, "the rest are not listed");
        // Members of nested archives count too, and are listed when their archive is read.
        byte[] inner = zip(file("i1.txt", "x"), file("i2.txt", "y"));
        ArchiveListing nested = read(zip(file("a.txt", "a"), file("inner.zip", inner), file("z.txt", "z")),
            limits(4, DEFAULT.memberBytes, DEFAULT.totalBytes));
        equal(List.of(List.of("a.txt"), List.of("inner.zip"), List.of("inner.zip", "i1.txt"), List.of("z.txt")),
            paths(nested), "the outer archive is listed first");
        equal(Set.of(ArchiveEvent.MEMBER_LIMIT), nested.members.get(1).contents, "the nested archive was listed in part");
        equal(Set.of(), nested.events, "the selected archive was listed whole");
    }

    public static void testTheTimeBudgetStopsTheRest() throws Exception {
        for (boolean deflated : new boolean[] {false, true}) {
            long[] now = {0};
            Zips.Entry slow = file("2.txt", "SLOW-second harmless member\n".repeat(20));
            if (deflated) slow.deflated();
            byte[] zip = zip(file("1.txt", "harmless first\n"), slow, file("3.txt", "harmless third\n"), padding());
            ArchiveListing listing = ArchiveReader.read(watched(zip, marker(slow), () -> now[0] += DEFAULT.nanos + 1),
                DEFAULT, () -> false, () -> now[0]);
            wasRead(listing.members.get(0), List.of("1.txt"), utf8("harmless first\n"));
            for (int i = 1; i < 4; i++) notRead(listing.members.get(i), ArchiveEvent.TIMED_OUT);
        }
        // Out of time before it starts, nothing is listed.
        long[] late = {0};
        equal(Set.of(ArchiveEvent.TIMED_OUT), ArchiveReader.read(new ArchiveSource() {
            @Override public long size() {
                late[0] += DEFAULT.nanos + 1;
                return 22;
            }

            @Override public int read(long position, byte[] buffer, int offset, int length) { return -1; }
        }, DEFAULT, () -> false, () -> late[0]).events, "out of time at once");
    }

    public static void testCancellingStopsTheRest() throws Exception {
        for (boolean deflated : new boolean[] {false, true}) {
            boolean[] cancelled = {false};
            Zips.Entry stop = file("2.txt", "STOP-second harmless member\n".repeat(20));
            if (deflated) stop.deflated();
            byte[] zip = zip(file("1.txt", "harmless first\n"), stop, file("3.txt", "harmless third\n"), padding());
            ArchiveListing listing = ArchiveReader.read(watched(zip, marker(stop), () -> cancelled[0] = true), DEFAULT,
                () -> cancelled[0], System::nanoTime);
            wasRead(listing.members.get(0), List.of("1.txt"), utf8("harmless first\n"));
            for (int i = 1; i < 4; i++) notRead(listing.members.get(i), ArchiveEvent.CANCELLED);
        }
        // Cancelled before it starts, nothing is listed.
        ArchiveListing none = ArchiveReader.read(ArchiveSource.of(zip(file("a.txt", "harmless a\n"))), DEFAULT, () -> true,
            System::nanoTime);
        equal(Set.of(ArchiveEvent.CANCELLED), none.events, "cancelled at once");
        equal(List.of(), none.members, "lists nothing");
        // A read that fails because the check was cancelled, as a file channel's does when its thread is interrupted,
        // is a cancellation, not a read error.
        boolean[] gone = {false};
        Zips.Entry second = file("2.txt", "GONE-second harmless member\n".repeat(20));
        byte[] failing = zip(file("1.txt", "harmless first\n"), second, file("3.txt", "harmless third\n"), padding());
        ArchiveListing cut = ArchiveReader.read(watched(failing, marker(second), () -> {
            gone[0] = true;
            throw new IOException("harmless test failure");
        }), DEFAULT, () -> gone[0], System::nanoTime);
        for (int i = 1; i < 4; i++) notRead(cut.members.get(i), ArchiveEvent.CANCELLED);
        // An interrupted thread is a cancelled check.
        Thread.currentThread().interrupt();
        try {
            equal(Set.of(ArchiveEvent.CANCELLED), read(zip(file("a.txt", "harmless a\n"))).events, "an interrupted thread");
        } finally {
            Thread.interrupted();
        }
    }

    public static void testAReadErrorStopsTheRest() throws Exception {
        for (boolean deflated : new boolean[] {false, true}) {
            Zips.Entry fail = file("2.txt", "FAIL-second harmless member\n".repeat(20));
            if (deflated) fail.deflated();
            byte[] zip = zip(file("1.txt", "harmless first\n"), fail, file("3.txt", "harmless third\n"), padding());
            ArchiveListing listing = ArchiveReader.read(watched(zip, marker(fail), () -> {
                throw new IOException("harmless test failure");
            }), DEFAULT, () -> false, System::nanoTime);
            wasRead(listing.members.get(0), List.of("1.txt"), utf8("harmless first\n"));
            for (int i = 1; i < 4; i++) notRead(listing.members.get(i), ArchiveEvent.READ_ERROR);
        }
        ArchiveSource unsized = new ArchiveSource() {
            @Override public long size() throws IOException { throw new IOException("harmless test failure"); }

            @Override public int read(long position, byte[] buffer, int offset, int length) { return -1; }
        };
        ArchiveListing none = ArchiveReader.read(unsized, DEFAULT, () -> false, System::nanoTime);
        equal(Set.of(ArchiveEvent.READ_ERROR), none.events, "a source that cannot be sized");
        equal(List.of(), none.members, "lists nothing");
    }

    public static void testATruncatedArchiveListsNothing() throws Exception {
        byte[] zip = zip(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n"));
        for (int cut : new int[] {1, 10, 22, 40, zip.length - 30}) {
            ArchiveListing listing = read(Arrays.copyOf(zip, zip.length - cut));
            equal(List.of(), listing.members, "cut by " + cut + " bytes, nothing is listed");
            equal(Set.of(ArchiveEvent.NOT_READABLE), listing.events, "cut by " + cut + " bytes");
            that(!listing.complete(), "cut by " + cut + " bytes, not complete");
        }
        // A nested archive that was cut short is read as a file whose members cannot be listed.
        byte[] cut = Arrays.copyOf(zip, zip.length - 5);
        ArchiveListing nested = read(zip(file("cut.zip", cut)));
        equal(sha256(cut), nested.members.get(0).sha256, "the cut archive is read as a file");
        equal(Set.of(ArchiveEvent.NOT_READABLE), nested.members.get(0).contents, "its members cannot be listed");
    }

    public static void testDamagedMembersAreNotHashed() throws Exception {
        byte[] text = utf8("harmless line\n".repeat(1000));
        byte[] deflated = deflate(text);
        List<Zips.Entry> damaged = List.of(
            file("missing.txt", "harmless\n").at(5),
            file("past.txt", "harmless\n").compressedSize(1000).size(1000),
            file("stored.txt", "harmless\n").size(5),
            file("lying.txt", text).deflated().size(100),
            file("garbage.txt", text).deflated().data(new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}),
            file("trailing.txt", text).deflated().data(concat(deflated, utf8("harmless extra"))),
            file("short.txt", text).deflated().data(Arrays.copyOf(deflated, deflated.length - 3)),
            file("longer.txt", text).deflated().size(text.length + 10),
            file("bomb.bin", new byte[2 << 20]).deflated().size(100));
        for (Zips.Entry entry : damaged) {
            notRead(read(zip(entry)).members.get(0), ArchiveEvent.DAMAGED);
        }
        // No local header where the directory points: the first byte of its signature is changed.
        byte[] unsigned = zip(file("a.txt", "harmless a\n"));
        unsigned[0] ^= 1;
        notRead(read(unsigned).members.get(0), ArchiveEvent.DAMAGED);
        // A wrong checksum: the bytes were read whole as declared, so their digest is kept, and the member is flagged.
        ArchiveListing crc = read(zip(file("crc.txt", text).crc(12345)));
        equal(sha256(text), crc.members.get(0).sha256, "the digest of the bytes read");
        equal(Set.of(ArchiveEvent.CRC_MISMATCH), crc.members.get(0).events, "the checksum disagrees");
        that(!crc.complete(), "partial");
    }

    public static void testDataNoEntryAccountsForIsFlagged() throws Exception {
        ArchiveListing between = read(archive().add(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n"))
            .after(0, utf8("harmless bytes no entry names")).build());
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), between.events, "bytes between two entries");
        equal(2, between.members.size(), "both members are still read");
        that(between.members.get(1).sha256 != null, "the second one too");
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), read(archive().add(file("a.txt", "harmless a\n"))
            .prefix(utf8("harmless prefix")).build()).events, "bytes before the first entry");
        // A local entry the directory does not list: a reader that walks local headers would find it.
        byte[] hidden = file("hidden.txt", "harmless hidden\n").local();
        ArchiveListing listing = read(archive().add(file("a.txt", "harmless a\n")).after(0, hidden).build());
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), listing.events, "a hidden local entry");
        equal(List.of(List.of("a.txt")), paths(listing), "only the listed member");
        // An empty directory after entries that it does not list.
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), read(archive().prefix(hidden).build()).events, "an empty listing");
    }

    public static void testEntriesThatShareBytesAreFlagged() throws Exception {
        Zips.Entry b = file("b.txt", "harmless b\n");
        byte[] aContent = concat(utf8("harmless a\n"), b.local());
        long bOffset = 30 + "a.txt".length() + utf8("harmless a\n").length;
        ArchiveListing listing = read(zip(file("a.txt", aContent), b.unwritten().at(bOffset)));
        equal(Set.of(ArchiveEvent.OVERLAPPING_DATA), listing.events, "b.txt lies inside a.txt");
        wasRead(listing.members.get(0), List.of("a.txt"), aContent);
        wasRead(listing.members.get(1), List.of("b.txt"), utf8("harmless b\n"));
    }

    public static void testZip64AndSpannedArchivesAreNotListed() throws Exception {
        equal(Set.of(ArchiveEvent.ZIP64), read(archive().add(file("a.txt", "harmless\n")).declared(0xffff).build()).events,
            "an end record that defers to ZIP64");
        equal(Set.of(ArchiveEvent.ZIP64), read(archive().add(file("a.txt", "harmless\n")).zip64Locator().build()).events,
            "a ZIP64 locator");
        long offset = file("a.txt", "harmless\n").local().length;
        equal(Set.of(ArchiveEvent.ZIP64), read(archive().add(file("a.txt", "harmless\n")).directoryShift(0xffffffffL - offset)
            .build()).events, "a directory offset that defers to ZIP64");
        ArchiveListing member = read(zip(file("big.txt", "harmless\n").compressedSize(0xffffffffL),
            file("after.txt", "harmless after\n")));
        notRead(member.members.get(0), ArchiveEvent.ZIP64);
        wasRead(member.members.get(1), List.of("after.txt"), utf8("harmless after\n"));
        equal(Set.of(), member.events, "an entry whose place is unknown leaves the rest unjudged");
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(archive().add(file("a.txt", "harmless\n")).disks(1, 1).build()).events,
            "an archive split across disks");
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(archive().add(file("a.txt", "harmless\n"), file("b.txt", "harmless\n"))
            .onDisk(1).build()).events, "counts that disagree");
        notRead(read(zip(file("a.txt", "harmless\n").diskStart(1))).members.get(0), ArchiveEvent.DAMAGED);
    }

    public static void testTwoPlausibleEndRecordsAreNotGuessedBetween() throws Exception {
        // The comment holds a second end record that is just as consistent: an empty archive whose directory starts
        // and ends where that record does.
        int length = archive().add(file("a.txt", "harmless a\n")).build().length;
        ArchiveListing listing = read(archive().add(file("a.txt", "harmless a\n")).comment(endRecord(length)).build());
        equal(Set.of(ArchiveEvent.NOT_READABLE), listing.events, "two end records");
        equal(List.of(), listing.members, "nothing is listed");
        // Android refuses bytes after the end record's comment, and so does this reader: another reader could look there.
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(concat(zip(file("a.txt", "harmless a\n")), utf8("harmless trailing bytes")))
            .events, "bytes after the end record");
    }

    public static void testTheDirectoryMustEndWhereTheEndRecordStarts() throws Exception {
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(archive().add(file("a.txt", "harmless a\n")).directoryShift(1)
            .build()).events, "a directory offset one byte off");
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(archive().add(file("a.txt", "harmless a\n")).declared(2)
            .onDisk(2).build()).events, "an end record that counts more entries than the directory holds");
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(archive().add(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n"))
            .declared(1).onDisk(1).build()).events, "and fewer");
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(archive().add(file("a.txt", "harmless a\n")).directorySizeShift(1)
            .build()).events, "a directory size one byte off");
        byte[] unsigned = zip(file("a.txt", "harmless a\n"));
        unsigned[file("a.txt", "harmless a\n").local().length] ^= 1;
        equal(Set.of(ArchiveEvent.NOT_READABLE), read(unsigned).events, "a directory record without its signature");
    }

    public static void testDamagedArchivesNeverThrow() throws Exception {
        byte[] inner = zip(file("a.txt", "harmless inner a\n"), file("b.txt", "harmless inner b\n".repeat(30)).deflated());
        List<byte[]> seeds = List.of(
            zip(file("notes.txt", "harmless notes\n"), file("inner.zip", inner).deflated(), file("dir/", "")),
            archive().add(file("AndroidManifest.xml", "harmless manifest\n"),
                file("classes.dex", "harmless text\n".repeat(40)).deflated().descriptor(true))
                .beforeDirectory(signingBlock(utf8("harmless signature bytes"))).comment(utf8("harmless comment")).build());
        // Undamaged, the first lists notes.txt, inner.zip and inner.zip's two members; the second, its two members.
        int[] whole = {4, 2};
        for (int i = 0; i < seeds.size(); i++) {
            ArchiveListing listing = read(seeds.get(i), limits(50, 64 * 1024, 256 * 1024));
            equal(whole[i], listing.members.size(), "the undamaged archive's members");
            that(listing.complete(), "the undamaged archive is read whole: " + listing);
        }
        long seed = 11;
        int reads = 0;
        for (byte[] original : seeds) {
            for (int round = 0; round < 3000; round++) {
                byte[] bytes = original.clone();
                seed = next(seed);
                int changes = 1 + (int) ((seed >>> 33) % 4);
                for (int c = 0; c < changes; c++) {
                    seed = next(seed);
                    int at = (int) ((seed >>> 33) % bytes.length);
                    seed = next(seed);
                    bytes[at] = (byte) (seed >>> 33);
                }
                seed = next(seed);
                if ((seed >>> 33) % 8 == 0) bytes = Arrays.copyOf(bytes, (int) ((seed >>> 40) % bytes.length));
                // Reading must not throw; each member checks its own invariants as it is made.
                ArchiveListing listing = read(bytes, limits(50, 64 * 1024, 256 * 1024));
                for (ArchiveListing.Member member : listing.members) that(member.path.size() <= 2, "one nested level at most");
                reads++;
            }
        }
        equal(6000, reads, "every damaged archive was read");
    }

    private static long next(long seed) {
        return seed * 6364136223846793005L + 1442695040888963407L;
    }

    public static void testAFileChannelIsReadLikeBytes() throws Exception {
        byte[] zip = zip(file("a.txt", "harmless a\n"), file("inner.zip", zip(file("b.txt", "harmless b\n"))).deflated());
        Path path = Files.createTempFile("archive-test", ".zip");
        try {
            Files.write(path, zip);
            try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
                ArchiveListing listing = ArchiveReader.read(ArchiveSource.of(channel), DEFAULT, () -> false, System::nanoTime);
                equal(read(zip), listing, "the same listing from a file");
                equal(3, listing.members.size(), "three members");
            }
        } finally {
            Files.delete(path);
        }
    }

    private static ArchiveListing read(byte[] zip) {
        return read(zip, DEFAULT);
    }

    private static ArchiveListing read(byte[] zip, ArchiveReader.Limits limits) {
        return ArchiveReader.read(ArchiveSource.of(zip), limits, () -> false, System::nanoTime);
    }

    private static ArchiveReader.Limits limits(int members, long memberBytes, long totalBytes) {
        return new ArchiveReader.Limits(members, DEFAULT.depth, memberBytes, totalBytes, DEFAULT.ratioFloor,
            DEFAULT.ratio, DEFAULT.nanos);
    }

    private static List<List<String>> paths(ArchiveListing listing) {
        List<List<String>> paths = new ArrayList<>();
        for (ArchiveListing.Member member : listing.members) paths.add(member.path);
        return paths;
    }

    private static void wasRead(ArchiveListing.Member member, List<String> path, byte[] content) throws Exception {
        equal(path, member.path, "the member's path");
        equal(sha256(content), member.sha256, path + "'s digest");
        equal((long) content.length, member.size, path + "'s size");
        equal(Set.of(), member.events, path + "'s events");
    }

    private static void notRead(ArchiveListing.Member member, ArchiveEvent why) {
        equal(Set.of(why), member.events, member.path + " is not read");
        equal(null, member.sha256, member.path + " has no digest");
        equal(0L, member.size, member.path + " has no size");
        equal(null, member.contents, member.path + " has no contents");
    }

    static String sha256(byte[] bytes) throws Exception {
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(bytes)) hex.append(String.format("%02x", b));
        return hex.toString();
    }

    private interface Hook { void run() throws IOException; }

    /**
     * A last member of 70,000 bytes. Finding the end record reads up to the last 65,557 bytes of an archive, so the
     * members before this one are read only when the reader reads them as members.
     */
    private static Zips.Entry padding() {
        byte[] bytes = new byte[70_000];
        Arrays.fill(bytes, (byte) 'p');
        return file("padding.txt", bytes);
    }

    /** The first bytes [entry] stores, which no other part of its test archive holds. */
    private static byte[] marker(Zips.Entry entry) {
        return Arrays.copyOf(entry.stored(), 8);
    }

    /** The archive's bytes, running [hook] on each read that returns [needle], which only one member stores. */
    private static ArchiveSource watched(byte[] bytes, byte[] needle, Hook hook) {
        ArchiveSource inner = ArchiveSource.of(bytes);
        return new ArchiveSource() {
            @Override public long size() throws IOException { return inner.size(); }

            @Override public int read(long position, byte[] buffer, int offset, int length) throws IOException {
                int n = inner.read(position, buffer, offset, length);
                if (n > 0 && contains(Arrays.copyOfRange(buffer, offset, offset + n), needle)) hook.run();
                return n;
            }
        };
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            if (Arrays.equals(Arrays.copyOfRange(haystack, i, i + needle.length), needle)) return true;
        }
        return false;
    }
}
