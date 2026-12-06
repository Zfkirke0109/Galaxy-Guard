package com.zfkirke0109.threatscanner.packages

import java.io.File
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.IOException
import java.io.OutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Issue 09.5: a picked file that starts like an APK is copied into app-private storage while it is hashed, so that its
 * signature check reads exactly the bytes the digest describes. The copy never fills the phone, a failed copy never
 * stops the hash, other files are never copied, and no copy outlives its check.
 */
class ApkStagingTest {
    @get:Rule val folder = TemporaryFolder()

    private val dir: File get() = File(folder.root, "staging")

    /** A ZIP local file header, then data. */
    private val data = ByteArray(300_000) { (it * 31 + 7).toByte() }.also { ZIP.copyInto(it) }

    /** Free space for the tests that do not test it, whatever the host has: 64 GiB. */
    private val roomy: (File) -> Long = { 64L shl 30 }

    private fun leftovers(): List<String> = dir.list().orEmpty().toList()

    /** Writes through to the file and counts what was written. */
    private class Counting(file: File) : FilterOutputStream(FileOutputStream(file)) {
        var written = 0L
        override fun write(b: ByteArray, off: Int, len: Int) {
            written += len
            out.write(b, off, len)
        }
    }

    @Test fun theCopyHoldsExactlyTheBytesRead() {
        ApkStaging(dir, roomy).begin().use { copy ->
            val stream = copy.tee(data.inputStream())
            val read = ByteArray(data.size)
            read[0] = stream.read().toByte()
            var done = 1
            while (done < data.size) done += stream.read(read, done, minOf(65_536, data.size - done))
            assertEquals(-1, stream.read())
            assertArrayEquals(data, read)
            assertTrue(copy.isZip)
            val staged = copy.file()!!
            assertEquals(dir.canonicalFile, staged.canonicalFile.parentFile)
            assertArrayEquals(data, staged.readBytes())
        }
        assertEquals("closing deletes the copy", emptyList<String>(), leftovers())
    }

    @Test fun skippedBytesAreCopiedToo() {
        ApkStaging(dir, roomy).begin().use { copy ->
            val stream = copy.tee(data.inputStream())
            assertFalse("a reset would copy bytes twice", stream.markSupported())
            stream.read(ByteArray(10))
            assertEquals(1_000L, stream.skip(1_000))
            stream.readBytes()
            assertArrayEquals(data, copy.file()!!.readBytes())
        }
    }

    @Test fun aFileThatIsNotAZipIsNeverWritten() {
        val pdf = data.copyOf().also { "%PDF".toByteArray().copyInto(it) }
        var output: Counting? = null
        ApkStaging(dir, roomy, output = { file -> Counting(file).also { output = it } }).begin().use { copy ->
            val stream = copy.tee(pdf.inputStream())
            stream.read()
            assertArrayEquals(pdf.copyOfRange(1, pdf.size), stream.readBytes())
            assertFalse(copy.isZip)
            assertNull(copy.file())
            assertNull("no copy was started", output)
            assertEquals(emptyList<String>(), leftovers())
        }
    }

    @Test fun aShortFileIsNotAZip() {
        ApkStaging(dir, roomy).begin().use { copy ->
            copy.tee(ZIP.copyOf(2).inputStream()).readBytes()
            assertFalse(copy.isZip)
            assertNull(copy.file())
        }
        ApkStaging(dir, roomy).begin().use { copy ->
            copy.tee(ByteArray(0).inputStream()).readBytes()
            assertFalse(copy.isZip)
            assertNull(copy.file())
        }
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun withoutRoomThereIsNoCopyButTheReadGoesOn() {
        var asked: File? = null
        ApkStaging(dir, usableSpace = { asked = it; ApkStaging.RESERVE - 1 }).begin().use { copy ->
            assertArrayEquals(data, copy.tee(data.inputStream()).readBytes())
            assertTrue("the file still starts like an APK", copy.isZip)
            assertNull(copy.file())
            assertEquals("free space is measured where the copy would go", dir.canonicalFile, asked?.canonicalFile)
            assertEquals(emptyList<String>(), leftovers())
        }
    }

    @Test fun aCopyStopsBeforeItFillsThePhone() {
        // Free space is exactly the reserve until the copy has grown past 100 kB, then one byte less.
        var largest = 0L
        val staging = ApkStaging(dir, spaceCheck = 50_000, usableSpace = {
            val used = it.listFiles()?.sumOf(File::length) ?: 0L
            largest = maxOf(largest, used)
            if (used > 100_000) ApkStaging.RESERVE - 1 else ApkStaging.RESERVE
        })
        staging.begin().use { copy ->
            assertArrayEquals(data, copy.tee(data.inputStream()).readBytes())
            assertTrue("the copy started", largest > 100_000)
            assertTrue("and stopped soon after", largest < 200_000)
            assertNull(copy.file())
            assertEquals("the partial copy is deleted at once", emptyList<String>(), leftovers())
        }
    }

    @Test fun aFailedWriteStopsTheCopyNotTheRead() {
        val failing = { _: File ->
            object : OutputStream() {
                var written = 0
                override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
                override fun write(b: ByteArray, off: Int, len: Int) {
                    written += len
                    if (written > 70_000) throw IOException("synthetic: no space left on device")
                }
            }
        }
        ApkStaging(dir, roomy, output = failing).begin().use { copy ->
            assertArrayEquals(data, copy.tee(data.inputStream()).readBytes())
            assertNull(copy.file())
            assertEquals("the partial copy is deleted at once", emptyList<String>(), leftovers())
        }
    }

    @Test fun aPartlyReadFileHasNoCopy() {
        ApkStaging(dir, roomy).begin().use { copy ->
            copy.tee(data.inputStream()).use { it.read(ByteArray(100_000)) }
            assertTrue(copy.isZip)
            assertNull("the copy holds only part of the file", copy.file())
            assertEquals(emptyList<String>(), leftovers())
        }
    }

    @Test fun aReadErrorReachesTheReader() {
        val failing = object : java.io.InputStream() {
            var served = 0
            override fun read(): Int = throw UnsupportedOperationException()
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (served >= 8_192) throw IOException("synthetic provider failure")
                val n = minOf(len, 4_096)
                data.copyInto(b, off, served, served + n)
                served += n
                return n
            }
        }
        ApkStaging(dir, roomy).begin().use { copy ->
            val stream = copy.tee(failing)
            stream.read(ByteArray(4_096))
            stream.read(ByteArray(4_096))
            try {
                stream.read(ByteArray(4_096))
                throw AssertionError("the provider's failure was hidden")
            } catch (_: IOException) {
            }
            assertNull(copy.file())
        }
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun copiesLeftByAnEarlierRunArePurged() {
        dir.mkdirs()
        File(dir, "picked-1.apk").writeText("left when the process died")
        File(dir, "picked-2.apk").writeText("another")
        ApkStaging(dir).purge()
        assertEquals(emptyList<String>(), leftovers())
        ApkStaging(File(folder.root, "never-created")).purge()
    }

    private companion object {
        val ZIP = byteArrayOf(0x50, 0x4b, 0x03, 0x04)
    }
}
