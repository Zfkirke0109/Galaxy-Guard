package com.zfkirke0109.threatscanner.performance

import java.io.File
import java.io.FileOutputStream
import java.io.InputStream

/**
 * Issue 13.3: harmless data for the performance harness, generation [GENERATION]. It opens with a 64-byte line that
 * names it, so it is neither a ZIP nor the project's self-test marker. Byte o after that line is byte (o - 64) mod 8,
 * little-endian, of SplitMix64's output for the state (k + 1) * 0x9E3779B97F4A7C15, where k = (o - 64) / 8. Each byte
 * depends only on its offset, so any part can be made on its own, and each size is the start of every larger one.
 * [DIGESTS] holds the SHA-256 of each size the harness scans; the JVM tests check them against a separate
 * implementation.
 */
object BenignData {
    const val GENERATION = "ats-benign-v1"
    private val LINE = "Android Threat Scanner harmless performance data, $GENERATION\n".toByteArray(Charsets.US_ASCII)
    private const val MIB = 1L shl 20

    /** The sizes that the release document asks for: 1, 32 and 256 MiB. */
    val SIZES: List<Long> = listOf(1 * MIB, 32 * MIB, 256 * MIB)

    val DIGESTS: Map<Long, String> = mapOf(
        1 * MIB to "542bf23f525d4b07b2aab8f3f72bbc031c03b3fac9ff6c7c6b82fb519eb3a148",
        32 * MIB to "9f92b397c6c7d65fb68857aed43881bfbd1f8ba69d505e701a13d9bd28c7be34",
        256 * MIB to "a39a411c902ecaf7ffdefb5b1b3c4437b93dc63e3aa18a09874beabe7ff140b6",
    )

    private val GOLDEN = 0x9E3779B97F4A7C15uL.toLong()
    private val MIX1 = 0xBF58476D1CE4E5B9uL.toLong()
    private val MIX2 = 0x94D049BB133111EBuL.toLong()

    /** Puts the [length] bytes of the data that start at [offset] into [buffer], from [start]. */
    fun fill(offset: Long, buffer: ByteArray, start: Int = 0, length: Int = buffer.size) {
        require(offset >= 0) { "Negative offset $offset" }
        require(start >= 0 && length >= 0 && start <= buffer.size - length) {
            "$length bytes from $start do not fit in ${buffer.size}"
        }
        val end = start + length
        var at = start
        var position = offset
        while (at < end && position < LINE.size) buffer[at++] = LINE[(position++).toInt()]
        while (at < end) {
            val relative = position - LINE.size
            val word = word(relative ushr 3)
            var shift = ((relative and 7) * 8).toInt()
            while (shift < 64 && at < end) {
                buffer[at++] = (word ushr shift).toByte()
                shift += 8
                position++
            }
        }
    }

    /** A stream of the first [size] bytes of the data. */
    fun stream(size: Long): InputStream {
        require(size >= 0) { "Negative size $size" }
        return object : InputStream() {
            private var position = 0L
            private val one = ByteArray(1)

            override fun read(): Int = if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xff

            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                if (offset < 0 || length < 0 || offset > buffer.size - length) throw IndexOutOfBoundsException()
                if (length == 0) return 0
                if (position >= size) return -1
                val n = minOf(length.toLong(), size - position).toInt()
                fill(position, buffer, offset, n)
                position += n
                return n
            }
        }
    }

    /** Writes the first [size] bytes of the data to [file], replacing what it held, and flushes them to storage. */
    fun write(file: File, size: Long) {
        require(size >= 0) { "Negative size $size" }
        FileOutputStream(file).use { out ->
            val buffer = ByteArray(1 shl 20)
            var written = 0L
            while (written < size) {
                val n = minOf(buffer.size.toLong(), size - written).toInt()
                fill(written, buffer, 0, n)
                out.write(buffer, 0, n)
                written += n
            }
            out.fd.sync()
        }
    }

    /** SplitMix64's output for the state (k + 1) * 0x9E3779B97F4A7C15. */
    private fun word(k: Long): Long {
        var z = (k + 1) * GOLDEN
        z = (z xor (z ushr 30)) * MIX1
        z = (z xor (z ushr 27)) * MIX2
        return z xor (z ushr 31)
    }
}
