package com.zfkirke0109.threatscanner.engine.archive;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.Deflater;

/**
 * Builds the archive tests' archives byte by byte from project-made text, so that each test can bend exactly one
 * field of the ZIP format. None of them is a real sample, and nothing in them is ever run.
 */
final class Zips {
    static final int STORED = 0;
    static final int DEFLATED = 8;
    static final int ENCRYPTED = 0x1;
    static final int DESCRIPTOR = 0x8;
    static final int STRONG_ENCRYPTION = 0x40;
    static final int UTF8 = 0x800;

    private Zips() {}

    static byte[] utf8(String text) { return text.getBytes(StandardCharsets.UTF_8); }

    static Entry file(String name, String text) { return new Entry(utf8(name), utf8(text)); }

    static Entry file(String name, byte[] content) { return new Entry(utf8(name), content); }

    /** An entry whose name is exactly these bytes. */
    static Entry named(byte[] name, byte[] content) { return new Entry(name, content); }

    static Archive archive() { return new Archive(); }

    static byte[] zip(Entry... entries) { return archive().add(entries).build(); }

    static byte[] deflate(byte[] content) {
        Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        try {
            deflater.setInput(content);
            deflater.finish();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[64 * 1024];
            while (!deflater.finished()) {
                int n = deflater.deflate(buffer);
                out.write(buffer, 0, n);
            }
            return out.toByteArray();
        } finally {
            deflater.end();
        }
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.write(part, 0, part.length);
        return out.toByteArray();
    }

    static long crc(byte[] content) {
        CRC32 crc = new CRC32();
        crc.update(content);
        return crc.getValue();
    }

    /** Info-ZIP's Unicode Path extra field: another name for the entry, which some readers prefer. */
    static byte[] unicodePath(byte[] name, String unicodeName) {
        byte[] unicode = utf8(unicodeName);
        return new Out().u16(0x7075).u16(5 + unicode.length).u8(1).u32(crc(name)).bytes(unicode).toByteArray();
    }

    /**
     * An APK Signing Block, as APK Signature Scheme v2 and later put it right before the central directory: its size,
     * one ID-value pair holding [value], its size again and its magic.
     */
    static byte[] signingBlock(byte[] value) {
        byte[] pairs = new Out().u64(4 + value.length).u32(0x7109871a).bytes(value).toByteArray();
        long size = pairs.length + 8 + 16;
        return new Out().u64(size).bytes(pairs).u64(size).bytes(utf8("APK Sig Block 42")).toByteArray();
    }

    /** The end of central directory record of an empty archive whose directory starts at [directoryOffset]. */
    static byte[] endRecord(long directoryOffset) {
        return new Out().u32(0x06054b50).u16(0).u16(0).u16(0).u16(0).u32(0).u32(directoryOffset).u16(0).toByteArray();
    }

    /** One entry: its local record (local file header, data and any data descriptor) and its directory record. */
    static final class Entry {
        final byte[] name;
        final byte[] content;
        byte[] localName;
        int method = STORED;
        int localMethod = -1;
        int flags;
        int localFlags = -1;
        byte[] data;
        Long crc;
        Long size;
        Long compressedSize;
        Long localCrc;
        Long localSize;
        Long localCompressedSize;
        boolean descriptor;
        boolean descriptorSignature = true;
        Long descriptorCrc;
        int madeBy = 20;
        long external;
        byte[] extra = new byte[0];
        byte[] localExtra = new byte[0];
        Long offset;
        boolean unwritten;
        int diskStart;

        Entry(byte[] name, byte[] content) {
            this.name = name;
            this.content = content;
        }

        Entry deflated() { method = DEFLATED; return this; }

        Entry method(int value) { method = value; return this; }

        Entry localMethod(int value) { localMethod = value; return this; }

        Entry flags(int value) { flags |= value; return this; }

        Entry localFlags(int value) { localFlags = value; return this; }

        Entry localName(String value) { localName = utf8(value); return this; }

        /** The bytes stored for the entry, in place of its content as the method would store it. */
        Entry data(byte[] value) { data = value; return this; }

        Entry crc(long value) { crc = value; return this; }

        Entry size(long value) { size = value; return this; }

        Entry compressedSize(long value) { compressedSize = value; return this; }

        Entry localSizes(long crcValue, long compressed, long uncompressed) {
            localCrc = crcValue;
            localCompressedSize = compressed;
            localSize = uncompressed;
            return this;
        }

        /** Sets general-purpose bit 3 and writes a data descriptor, with or without its optional signature. */
        Entry descriptor(boolean withSignature) {
            descriptor = true;
            descriptorSignature = withSignature;
            flags |= DESCRIPTOR;
            return this;
        }

        Entry descriptorCrc(long value) { descriptorCrc = value; return this; }

        /** Made by Unix, with these mode bits in the high half of the external attributes. */
        Entry unix(int mode) {
            madeBy = (3 << 8) | 20;
            external = ((long) mode) << 16;
            return this;
        }

        Entry madeBy(int value) { madeBy = value; return this; }

        Entry external(long value) { external = value; return this; }

        Entry extra(byte[] value) { extra = value; return this; }

        Entry localExtra(byte[] value) { localExtra = value; return this; }

        /** The local header offset the directory records, in place of where the entry was written. */
        Entry at(long value) { offset = value; return this; }

        /** Listed in the directory only: its local record is not written where the entries are. */
        Entry unwritten() { unwritten = true; return this; }

        Entry diskStart(int value) { diskStart = value; return this; }

        byte[] stored() {
            if (data != null) return data;
            return method == DEFLATED ? deflate(content) : content;
        }

        long crcValue() { return crc != null ? crc : Zips.crc(content); }

        long sizeValue() { return size != null ? size : content.length; }

        long compressedValue() { return compressedSize != null ? compressedSize : stored().length; }

        /** The local file header, the stored data and any data descriptor. */
        byte[] local() {
            int lf = localFlags >= 0 ? localFlags : flags;
            boolean deferred = (lf & DESCRIPTOR) != 0;
            byte[] ln = localName != null ? localName : name;
            Out out = new Out().u32(0x04034b50).u16(20).u16(lf).u16(localMethod >= 0 ? localMethod : method).u16(0).u16(0x21)
                .u32(localCrc != null ? localCrc : deferred ? 0 : crcValue())
                .u32(localCompressedSize != null ? localCompressedSize : deferred ? 0 : compressedValue())
                .u32(localSize != null ? localSize : deferred ? 0 : sizeValue())
                .u16(ln.length).u16(localExtra.length).bytes(ln).bytes(localExtra).bytes(stored());
            if (descriptor) {
                if (descriptorSignature) out.u32(0x08074b50);
                out.u32(descriptorCrc != null ? descriptorCrc : crcValue()).u32(compressedValue()).u32(sizeValue());
            }
            return out.toByteArray();
        }

        byte[] central(long localOffset) {
            return new Out().u32(0x02014b50).u16(madeBy).u16(20).u16(flags).u16(method).u16(0).u16(0x21)
                .u32(crcValue()).u32(compressedValue()).u32(sizeValue())
                .u16(name.length).u16(extra.length).u16(0).u16(diskStart).u16(0).u32(external)
                .u32(offset != null ? offset : localOffset).bytes(name).bytes(extra).toByteArray();
        }
    }

    /** A whole archive: entries, anything written around them, the central directory and its end record. */
    static final class Archive {
        final List<Entry> entries = new ArrayList<>();
        final Map<Integer, byte[]> after = new HashMap<>();
        byte[] prefix = new byte[0];
        byte[] beforeDirectory = new byte[0];
        byte[] comment = new byte[0];
        Integer declared;
        Integer onDisk;
        int disk;
        int directoryDisk;
        long directoryShift;
        long sizeShift;
        boolean zip64Locator;

        Archive add(Entry... more) {
            entries.addAll(List.of(more));
            return this;
        }

        Archive prefix(byte[] value) { prefix = value; return this; }

        /** Bytes written right after entry [index]'s local record. */
        Archive after(int index, byte[] value) { after.put(index, value); return this; }

        Archive beforeDirectory(byte[] value) { beforeDirectory = value; return this; }

        Archive comment(byte[] value) { comment = value; return this; }

        /** The entry count the end record gives, in both of its count fields. */
        Archive declared(int value) { declared = value; return this; }

        Archive onDisk(int value) { onDisk = value; return this; }

        Archive disks(int diskValue, int directoryDiskValue) {
            disk = diskValue;
            directoryDisk = directoryDiskValue;
            return this;
        }

        /** Added to the directory offset that the end record gives. */
        Archive directoryShift(long value) { directoryShift = value; return this; }

        /** Added to the directory size that the end record gives. */
        Archive directorySizeShift(long value) { sizeShift = value; return this; }

        Archive zip64Locator() { zip64Locator = true; return this; }

        byte[] build() {
            Out out = new Out().bytes(prefix);
            long[] offsets = new long[entries.size()];
            for (int i = 0; i < entries.size(); i++) {
                Entry entry = entries.get(i);
                offsets[i] = out.size();
                if (!entry.unwritten) out.bytes(entry.local());
                byte[] gap = after.get(i);
                if (gap != null) out.bytes(gap);
            }
            out.bytes(beforeDirectory);
            long directoryOffset = out.size();
            for (int i = 0; i < entries.size(); i++) out.bytes(entries.get(i).central(offsets[i]));
            long directorySize = out.size() - directoryOffset;
            if (zip64Locator) out.u32(0x07064b50).u32(0).u64(0).u32(1);
            int total = declared != null ? declared : entries.size();
            return out.u32(0x06054b50).u16(disk).u16(directoryDisk).u16(onDisk != null ? onDisk : total).u16(total)
                .u32(directorySize + sizeShift).u32(directoryOffset + directoryShift).u16(comment.length).bytes(comment).toByteArray();
        }
    }

    /** Little-endian output. */
    static final class Out {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        Out u8(int value) {
            bytes.write(value & 0xff);
            return this;
        }

        Out u16(int value) {
            bytes.write(value & 0xff);
            bytes.write((value >>> 8) & 0xff);
            return this;
        }

        Out u32(long value) {
            for (int i = 0; i < 4; i++) bytes.write((int) (value >>> (8 * i)) & 0xff);
            return this;
        }

        Out u64(long value) {
            for (int i = 0; i < 8; i++) bytes.write((int) (value >>> (8 * i)) & 0xff);
            return this;
        }

        Out bytes(byte[] value) {
            bytes.write(value, 0, value.length);
            return this;
        }

        long size() { return bytes.size(); }

        byte[] toByteArray() { return bytes.toByteArray(); }
    }
}
