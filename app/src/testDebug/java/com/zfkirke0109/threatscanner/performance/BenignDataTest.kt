package com.zfkirke0109.threatscanner.performance

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Issue 13.3: the harmless data the performance harness scans. It opens with a line that names it, and every byte
 * after that depends only on its offset, so each size is repeatable and the start of every larger one. The digests
 * below come from a separate Python implementation of the same definition.
 */
class BenignDataTest {
    private val mib = 1L shl 20

    private fun bytes(stream: InputStream, chunk: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(chunk)
        while (true) {
            val n = stream.read(buffer, 0, chunk)
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    private fun sha256(stream: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(1 shl 20)
        while (true) {
            val n = stream.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun theSizesAreThoseOfTheReleaseDocument() {
        assertEquals(listOf(1 * mib, 32 * mib, 256 * mib), BenignData.SIZES)
        assertEquals(BenignData.SIZES.toSet(), BenignData.DIGESTS.keys)
    }

    @Test
    fun theDataOpensWithALineThatNamesIt() {
        val line = "Android Threat Scanner harmless performance data, ats-benign-v1\n".toByteArray(Charsets.US_ASCII)
        assertEquals(64, line.size)
        assertArrayEquals(line, bytes(BenignData.stream(line.size.toLong()), 4096))
        assertEquals("ats-benign-v1", BenignData.GENERATION)
    }

    /** SplitMix64's first two outputs from state 0, 0xe220a8397b1dcdaf and 0x6e789e6aa1b965f4, little-endian. */
    @Test
    fun afterTheLineComeSplitMix64Words() {
        assertEquals("afcd1d7b39a820e2f465b9a16a9e786e", hex(ByteArray(16).also { BenignData.fill(64, it) }))
    }

    @Test
    fun itIsNeitherAZipNorTheSelfTestMarker() {
        val start = bytes(BenignData.stream(4), 4)
        assertEquals(4, start.size)
        assertFalse(start.contentEquals(byteArrayOf(0x50, 0x4b, 0x03, 0x04)))
        val marker = "Android Threat Scanner benign self-test v1\n".toByteArray(Charsets.US_ASCII)
        val same = bytes(BenignData.stream(marker.size.toLong()), 64)
        assertEquals(marker.size, same.size)
        assertFalse(marker.contentEquals(same))
    }

    @Test
    fun aSmallerSizeIsTheStartOfALargerOne() {
        val small = bytes(BenignData.stream(mib), 65536)
        val large = bytes(BenignData.stream(2 * mib), 65536)
        assertEquals(mib, small.size.toLong())
        assertEquals(2 * mib, large.size.toLong())
        assertArrayEquals(small, large.copyOf(mib.toInt()))
    }

    @Test
    fun fillGivesTheSameBytesAsTheStreamAtAnyOffset() {
        val whole = bytes(BenignData.stream(4096), 4096)
        assertEquals(4096, whole.size)
        val random = java.util.Random(13)
        repeat(500) {
            val offset = random.nextInt(4000)
            val length = random.nextInt(4096 - offset + 1)
            val start = random.nextInt(8)
            val buffer = ByteArray(start + length + 3) { 0x55 }
            BenignData.fill(offset.toLong(), buffer, start, length)
            assertArrayEquals(whole.copyOfRange(offset, offset + length), buffer.copyOfRange(start, start + length))
            for (i in 0 until start) assertEquals(0x55.toByte(), buffer[i])
            for (i in start + length until buffer.size) assertEquals(0x55.toByte(), buffer[i])
        }
        assertThrows(IllegalArgumentException::class.java) { BenignData.fill(-1, ByteArray(1)) }
        assertThrows(IllegalArgumentException::class.java) { BenignData.fill(0, ByteArray(4), 2, 3) }
        assertThrows(IllegalArgumentException::class.java) { BenignData.fill(0, ByteArray(4), -1, 1) }
    }

    @Test
    fun theStreamEndsAtItsSizeWhateverTheReads() {
        val expected = bytes(BenignData.stream(100_003), 65536)
        assertEquals(100_003, expected.size)
        for (chunk in listOf(1, 7, 8, 9, 4096, 65539)) assertArrayEquals(expected, bytes(BenignData.stream(100_003), chunk))
        val stream = BenignData.stream(2)
        assertEquals(0, stream.read(ByteArray(4), 0, 0))
        assertEquals('A'.code, stream.read())
        assertEquals('n'.code, stream.read())
        assertEquals(-1, stream.read())
        assertEquals(-1, stream.read(ByteArray(4)))
        assertEquals(0, bytes(BenignData.stream(0), 16).size)
        assertThrows(IllegalArgumentException::class.java) { BenignData.stream(-1) }
    }

    @Test
    fun theDigestsAreThoseOfTheReferenceImplementation() {
        val reference = mapOf(
            0L to "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            1L to "559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd",
            64L to "4fd9e46442aba163b61251e625775c82f8bd967eda9ef3776454834d467aba29",
            65L to "24caed8e4171394b0ea2728e28ffdf41f03df70e4ce56044d135ba3778ff56ed",
            72L to "811dd4d66fe97aba292d6bb761fc6b0998b0ac2c1c0e7849adabdfec2b70d36c",
            100_003L to "26a9d91fbc07a8df49aff543dd8a6d0c31a2f3af782e7653927d200619e815aa",
            mib to "542bf23f525d4b07b2aab8f3f72bbc031c03b3fac9ff6c7c6b82fb519eb3a148",
            32 * mib to "9f92b397c6c7d65fb68857aed43881bfbd1f8ba69d505e701a13d9bd28c7be34",
            256 * mib to "a39a411c902ecaf7ffdefb5b1b3c4437b93dc63e3aa18a09874beabe7ff140b6",
        )
        for ((size, digest) in reference) assertEquals("$size bytes", digest, sha256(BenignData.stream(size)))
        assertEquals(reference.filterKeys { it in BenignData.SIZES }, BenignData.DIGESTS)
    }

    @Test
    fun writeMakesAFileOfExactlyThatData() {
        val file = File.createTempFile("benign", ".bin")
        try {
            file.writeBytes(ByteArray(3 * mib.toInt()))
            BenignData.write(file, mib)
            assertEquals(mib, file.length())
            assertEquals(BenignData.DIGESTS[mib], file.inputStream().use(::sha256))
        } finally {
            file.delete()
        }
    }
}
