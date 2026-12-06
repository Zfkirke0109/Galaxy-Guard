package com.zfkirke0109.threatscanner.packages

import android.annotation.SuppressLint
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Issue 09.5: copies a picked file that starts like an APK into [dir], app-private storage, while the file is hashed.
 * Its signature check then reads that copy: exactly the bytes the digest describes, which no other app can change.
 *
 * A file whose first bytes are not a ZIP local file header is never written. The copy is the reader's helper, never
 * its obstacle: when free space falls below [RESERVE] or a write fails, the copy stops and is deleted, and the read
 * goes on. Only a copy of the whole file, read to its end, is offered, and closing a copy deletes it. Names are random;
 * nothing about the picked file, such as its name, is used.
 *
 * Free space is what is free now (`File.getUsableSpace`), not what Android could free by clearing other apps' caches
 * (`StorageManager.getAllocatableBytes`): a copy needed for seconds should not cost other apps their caches.
 */
class ApkStaging(
    private val dir: File,
    private val usableSpace: (File) -> Long = { freeNow(it) },
    private val output: (File) -> OutputStream = { FileOutputStream(it) },
    private val spaceCheck: Long = SPACE_CHECK,
) {
    /** Deletes copies that an earlier process left when it died during a check. */
    fun purge() {
        dir.listFiles()?.forEach { it.deleteRecursively() }
    }

    /** Starts a copy. Nothing is written until the first bytes show a ZIP file. */
    fun begin(): Copy = Copy()

    /** One copy, used on one thread. */
    inner class Copy internal constructor() : Closeable {
        private val head = ByteArray(ZIP_HEADER.size)
        private var headSize = 0
        private var file: File? = null
        private var out: OutputStream? = null
        private var sinceCheck = 0L
        private var ended = false
        private var stopped = false
        private var finished = false

        /** Whether the file read so far starts with a ZIP local file header, as every APK does. */
        val isZip: Boolean get() = headSize == head.size && head.contentEquals(ZIP_HEADER)

        /**
         * Reads [source] and copies every byte read. A read error reaches the reader unchanged; a copy error only
         * stops the copy. Skipped bytes are read and copied too, and mark and reset are not supported.
         */
        fun tee(source: InputStream): InputStream = object : FilterInputStream(source) {
            override fun read(): Int {
                val b = `in`.read()
                if (b < 0) ended = true else copy(byteArrayOf(b.toByte()), 0, 1)
                return b
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val n = `in`.read(b, off, len)
                if (n < 0) ended = true else copy(b, off, n)
                return n
            }

            override fun skip(n: Long): Long {
                val scratch = ByteArray(minOf(n, SKIP_PIECE.toLong()).coerceAtLeast(0).toInt())
                var skipped = 0L
                while (skipped < n) {
                    val read = read(scratch, 0, minOf(n - skipped, scratch.size.toLong()).toInt())
                    if (read <= 0) break
                    skipped += read
                }
                return skipped
            }

            override fun markSupported() = false

            override fun mark(readlimit: Int) = Unit

            override fun reset() {
                throw IOException("mark and reset are not supported")
            }
        }

        /**
         * The copy, once the file was read to its end and copied whole; null otherwise. A copy that is not whole is
         * deleted here.
         */
        fun file(): File? {
            if (!finished && !stopped) {
                if (!ended || out == null) {
                    stop()
                } else {
                    try {
                        out?.close()
                        out = null
                        finished = true
                    } catch (_: IOException) {
                        stop()
                    }
                }
            }
            return if (finished) file else null
        }

        /** Deletes the copy. */
        override fun close() = stop()

        private fun copy(bytes: ByteArray, offset: Int, length: Int) {
            if (stopped || finished || length <= 0) return
            var from = offset
            if (headSize < head.size) {
                val n = minOf(head.size - headSize, length)
                bytes.copyInto(head, headSize, offset, offset + n)
                headSize += n
                from += n
                if (headSize < head.size) return
                if (!isZip || !open()) return stop()
                write(head, 0, head.size)
            }
            write(bytes, from, offset + length - from)
        }

        /** Creates the copy if there is room. */
        private fun open(): Boolean {
            dir.mkdirs()
            if (usableSpace(dir) < RESERVE) return false
            return try {
                val created = File.createTempFile("picked-", ".apk", dir)
                file = created
                out = output(created)
                true
            } catch (_: IOException) {
                false
            }
        }

        private fun write(bytes: ByteArray, offset: Int, length: Int) {
            if (stopped || length <= 0) return
            try {
                out?.write(bytes, offset, length)
            } catch (_: IOException) {
                return stop()
            }
            sinceCheck += length
            if (sinceCheck >= spaceCheck) {
                sinceCheck = 0
                if (usableSpace(dir) < RESERVE) stop()
            }
        }

        private fun stop() {
            stopped = true
            finished = false
            try {
                out?.close()
            } catch (_: IOException) {
            }
            out = null
            file?.delete()
            file = null
        }
    }

    companion object {
        /**
         * The free space a copy never goes below, give or take one [SPACE_CHECK]. Android starts clearing apps' cached
         * files when free space nears its low-storage threshold, which is at most 500 MiB by default: from 150% of it,
         * 750 MiB (AOSP `DeviceStorageMonitorService`, `StorageManager.getStorageLowBytes`).
         */
        const val RESERVE = 768L shl 20

        /** How often, in bytes copied, free space is measured again. */
        const val SPACE_CHECK = 4L shl 20

        private const val SKIP_PIECE = 64 * 1024

        /** "PK\u0003\u0004": the local file header that starts every APK. */
        private val ZIP_HEADER = byteArrayOf(0x50, 0x4b, 0x03, 0x04)

        /**
         * What is free in [dir] now. Lint suggests `StorageManager.getAllocatableBytes`, which also counts what Android
         * could free by clearing other apps' caches: deliberately not used, as the class comment explains.
         */
        @SuppressLint("UsableSpace")
        private fun freeNow(dir: File): Long = dir.usableSpace
    }
}
