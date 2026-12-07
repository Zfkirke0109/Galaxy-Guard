package com.zfkirke0109.threatscanner.engine.archive;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;

/**
 * Random access to the bytes of one archive: on the phone, the app's private copy of exactly the bytes that were
 * hashed; for a nested archive, its expanded bytes. Issue 11.1.
 */
public interface ArchiveSource {
    /** The archive's length in bytes. */
    long size() throws IOException;

    /**
     * Reads up to [length] bytes from [position] into [buffer] at [offset]: the number read, or -1 at the end. Not
     * required to fill the buffer.
     */
    int read(long position, byte[] buffer, int offset, int length) throws IOException;

    /** The first [length] bytes of [bytes], which the caller no longer changes. */
    static ArchiveSource of(byte[] bytes, int length) {
        if (length < 0 || length > bytes.length) throw new IllegalArgumentException("length " + length + " of " + bytes.length);
        return new ArchiveSource() {
            @Override public long size() { return length; }

            @Override public int read(long position, byte[] buffer, int offset, int count) {
                if (position < 0 || offset < 0 || count < 0 || offset > buffer.length - count) {
                    throw new IndexOutOfBoundsException("position " + position + ", offset " + offset + ", count " + count);
                }
                if (position >= length) return -1;
                int n = (int) Math.min(count, length - position);
                System.arraycopy(bytes, (int) position, buffer, offset, n);
                return n;
            }
        };
    }

    static ArchiveSource of(byte[] bytes) {
        return of(bytes, bytes.length);
    }

    /** A file opened for reading. Reads never move the channel's own position; closing it is the caller's job. */
    static ArchiveSource of(FileChannel channel) {
        return new ArchiveSource() {
            @Override public long size() throws IOException { return channel.size(); }

            @Override public int read(long position, byte[] buffer, int offset, int count) throws IOException {
                return channel.read(ByteBuffer.wrap(buffer, offset, count), position);
            }
        };
    }
}
