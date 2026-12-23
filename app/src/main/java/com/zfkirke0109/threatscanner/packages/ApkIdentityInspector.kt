package com.zfkirke0109.threatscanner.packages

import com.android.apksig.ApkVerifier
import com.android.apksig.SigningCertificateLineage
import com.android.apksig.apk.ApkFormatException
import com.android.apksig.apk.ApkUtils
import com.android.apksig.util.DataSink
import com.android.apksig.util.DataSource
import com.android.apksig.util.DataSources
import com.android.apksig.zip.ZipFormatException
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.report.Reason
import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.NoSuchAlgorithmException
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.TimeUnit

/** What checking the signature of one APK file found. */
sealed interface ApkInspection {
    /**
     * The check finished. [packageName] and [versionCode] are what the APK declares. They are given only with a
     * verified identity, which signs them; an unsigned or broken file can declare any name.
     */
    data class Checked(val identity: SignerIdentity, val packageName: String?, val versionCode: Long?) : ApkInspection

    /** The check stopped before an answer, so there is no identity. */
    data class NotChecked(val reason: Reason) : ApkInspection

    /**
     * The file is a ZIP archive without AndroidManifest.xml at its root, such as a document, an archive or an app
     * bundle: not an APK, so it has no app signature to check. Android looks the name up exactly, as apksig does.
     */
    data object NotAnApk : ApkInspection
}

/**
 * Issue 09.2: who signed an APK file, as Android [platform] would verify it. Google's apksig checks the signatures for
 * every platform from the APK's own minimum, or Android 9 (API 28, this app's minimum) if that is higher, up to
 * [platform], so the APK must verify on all of them. The signers are those [platform] uses: since Android 13 an APK
 * can name a rotated key for newer releases only (scheme v3.1), so an older platform can see another signer. The
 * platform is taken to be a release build.
 *
 * The file is data from anywhere. Before apksig reads it, the check refuses a file whose central directory, APK
 * Signing Block or any entry apksig reads whole is past this app's limits, and every read apksig makes goes through
 * a guard that stops the check when it is cancelled or exceeds its time budget. An inflating JAR signature check
 * cannot run unbounded that way.
 */
class ApkIdentityInspector(
    private val platform: Int,
    private val budgetNanos: Long = DEFAULT_BUDGET_NANOS,
    private val clock: () -> Long = System::nanoTime,
) {
    /** Checks [apk], read-only. [cancelled] is polled before every read, from apksig's threads too. */
    fun inspect(apk: File, cancelled: () -> Boolean = { false }): ApkInspection {
        val guard = Guard(cancelled, clock, budgetNanos)
        val outcome = try {
            RandomAccessFile(apk, "r").use { file ->
                if (file.length() > MAX_FILE) {
                    ApkInspection.NotChecked(Reason.OVERSIZE)
                } else {
                    check(GuardedSource(DataSources.asDataSource(file), guard))
                }
            }.also { guard.check() }
        } catch (_: IOException) {
            ApkInspection.NotChecked(Reason.READ_ERROR)
        } catch (_: VirtualMachineError) {
            // Within the limits, a file can still take more stack or memory than there is: apksig reads nested ASN.1 by
            // recursion, and it keeps every section of a JAR manifest.
            ApkInspection.NotChecked(Reason.OVERSIZE)
        }
        // A stop wins over whatever apksig made of the read it interrupted.
        return guard.stopped?.let { ApkInspection.NotChecked(it) } ?: outcome
    }

    private fun check(source: DataSource): ApkInspection {
        val sections = try {
            ApkUtils.findZipSections(source)
        } catch (_: ZipFormatException) {
            return INVALID
        } catch (_: RuntimeException) {
            return INVALID
        }
        val directoryOffset = sections.zipCentralDirectoryOffset
        val directorySize = sections.zipCentralDirectorySizeBytes
        if (directorySize > MAX_DIRECTORY || signingBlockSize(source, directoryOffset) > MAX_SIGNING_BLOCK) {
            return ApkInspection.NotChecked(Reason.OVERSIZE)
        }
        val directory = source.getByteBuffer(directoryOffset, directorySize.toInt())
        when (scan(directory, sections.zipCentralDirectoryRecordCount)) {
            Directory.TOO_LARGE -> return ApkInspection.NotChecked(Reason.OVERSIZE)
            Directory.MALFORMED -> return INVALID
            Directory.NO_MANIFEST -> return ApkInspection.NotAnApk
            Directory.WITHIN_LIMITS -> Unit
        }
        // apksig's parsers see data from anywhere: whatever they reject, by any exception, gives no identity.
        return try {
            verify(source)
        } catch (_: ApkFormatException) {
            INVALID
        } catch (_: ZipFormatException) {
            INVALID
        } catch (_: NoSuchAlgorithmException) {
            INVALID
        } catch (_: RuntimeException) {
            INVALID
        }
    }

    private fun verify(source: DataSource): ApkInspection.Checked {
        val manifest = ApkUtils.getAndroidManifest(source)
        val lowest = maxOf(MIN_PLATFORM, ApkUtils.getMinSdkVersionFromBinaryAndroidManifest(manifest.slice()))
        val checked = maxOf(lowest, platform)
        val result = ApkVerifier.Builder(source)
            .setMinCheckedPlatformVersion(lowest)
            .setMaxCheckedPlatformVersion(checked)
            .build()
            .verify()
        if (!result.isVerified) return if (isUnsigned(result)) UNSIGNED else INVALID
        val signers = signersFor(result, checked) ?: return INVALID
        val identity = SignerIdentity.verified(SignerSet.ofCertificates(signers.certificates.map { it.encoded }), pastSigners(signers))
        val name = try {
            ApkUtils.getPackageNameFromBinaryAndroidManifest(manifest.slice())
        } catch (_: ApkFormatException) {
            null
        }
        val version = try {
            ApkUtils.getLongVersionCodeFromBinaryAndroidManifest(manifest.slice())
        } catch (_: ApkFormatException) {
            null
        }
        return ApkInspection.Checked(identity, name, version)
    }

    /** The signers [platform] uses, as Android picks them: scheme v3.1, then v3, then v2, then the JAR scheme. */
    private fun signersFor(result: ApkVerifier.Result, platform: Int): Signers? {
        if (result.isVerifiedUsingV31Scheme) {
            // A rotation that targets a development release does not apply to the release build of that SDK level.
            val applicable = result.v31SchemeSigners.filter {
                platform in it.minSdkVersion..it.maxSdkVersion && !(it.rotationTargetsDevRelease && platform == it.minSdkVersion)
            }
            if (applicable.size > 1) return null
            applicable.singleOrNull()?.let { return Signers(listOf(it.certificate), it.signingCertificateLineage) }
        }
        if (result.isVerifiedUsingV3Scheme) {
            val applicable = result.v3SchemeSigners.filter { platform in it.minSdkVersion..it.maxSdkVersion }
            return applicable.singleOrNull()?.let { Signers(listOf(it.certificate), it.signingCertificateLineage) }
        }
        if (result.isVerifiedUsingV2Scheme) return Signers(result.v2SchemeSigners.map { it.certificate }, null)
        if (result.isVerifiedUsingV1Scheme) return Signers(result.v1SchemeSigners.map { it.certificate }, null)
        return null
    }

    private class Signers(val certificates: List<X509Certificate>, val lineage: SigningCertificateLineage?)

    companion object {
        /** This app's minSdk: Android 9. */
        const val MIN_PLATFORM = 28
        /** The same limit as a whole-file scan. */
        const val MAX_FILE = DigestScanner.MAX_BYTES
        /** apksig reads the central directory into memory. */
        const val MAX_DIRECTORY = 16L * 1024 * 1024
        /** apksig reads the APK Signing Block into memory. Real blocks hold certificates and signatures: kilobytes. */
        const val MAX_SIGNING_BLOCK = 16L * 1024 * 1024
        /** apksig reads AndroidManifest.xml, the JAR signature files and the source stamp whole into memory. */
        const val MAX_WHOLE_ENTRY = 16L * 1024 * 1024
        val DEFAULT_BUDGET_NANOS = TimeUnit.SECONDS.toNanos(30)

        private val INVALID = ApkInspection.Checked(SignerIdentity.invalid(), null, null)
        private val UNSIGNED = ApkInspection.Checked(SignerIdentity.unsigned(), null, null)

        /** The issues apksig reports for an APK that carries no signature at all. */
        private val NO_SIGNATURE = setOf(ApkVerifier.Issue.JAR_SIG_NO_MANIFEST, ApkVerifier.Issue.JAR_SIG_NO_SIGNATURES)

        private const val CENTRAL_RECORD = 0x02014b50
        private const val CENTRAL_RECORD_SIZE = 46
        private const val SIGNING_BLOCK_MAGIC_LO = 0x20676953204b5041L
        private const val SIGNING_BLOCK_MAGIC_HI = 0x3234206b636f6c42L
        private const val FEED_PIECE = 64L * 1024
        private val WHOLE_ENTRY_SUFFIXES = listOf(".MF", ".SF", ".RSA", ".DSA", ".EC")

        private fun isUnsigned(result: ApkVerifier.Result): Boolean =
            result.v1SchemeSigners.isEmpty() && result.v1SchemeIgnoredSigners.isEmpty() && result.v2SchemeSigners.isEmpty() &&
                result.v3SchemeSigners.isEmpty() && result.v31SchemeSigners.isEmpty() &&
                result.allErrors.isNotEmpty() && result.allErrors.all { it.issue in NO_SIGNATURE }

        /**
         * The digests of the keys a single signer proved it rotated from, oldest first. The lineage must end in the
         * current certificate; one that does not is left out rather than guessed at.
         */
        private fun pastSigners(signers: Signers): List<String> {
            val chain = signers.lineage?.certificatesInLineage ?: return emptyList()
            val current = signers.certificates.singleOrNull() ?: return emptyList()
            if (chain.isEmpty() || !chain.last().encoded.contentEquals(current.encoded)) return emptyList()
            return chain.dropLast(1).map { SignerSet.ofCertificates(listOf(it.encoded)).digests().single() }
        }

        /** The size of the APK Signing Block before the central directory, or 0 when there is none. */
        private fun signingBlockSize(source: DataSource, directoryOffset: Long): Long {
            if (directoryOffset < 32) return 0
            val footer = source.getByteBuffer(directoryOffset - 24, 24).order(ByteOrder.LITTLE_ENDIAN)
            if (footer.getLong(8) != SIGNING_BLOCK_MAGIC_LO || footer.getLong(16) != SIGNING_BLOCK_MAGIC_HI) return 0
            val size = footer.getLong(0)
            // A size the file cannot hold is malformed; apksig rejects it without reading it.
            return if (size in 0..directoryOffset - 8) size + 8 else 0
        }

        private enum class Directory { WITHIN_LIMITS, TOO_LARGE, MALFORMED, NO_MANIFEST }

        /**
         * Checks the size each entry that apksig reads whole claims in the central directory, which apksig trusts, and
         * that the archive holds AndroidManifest.xml.
         */
        private fun scan(directory: ByteBuffer, records: Int): Directory {
            val buffer = directory.duplicate().order(ByteOrder.LITTLE_ENDIAN)
            val limit = buffer.limit()
            var position = buffer.position()
            var manifest = false
            repeat(records) {
                if (limit - position < CENTRAL_RECORD_SIZE || buffer.getInt(position) != CENTRAL_RECORD) return Directory.MALFORMED
                val size = buffer.getInt(position + 24).toLong() and 0xffffffffL
                val nameLength = buffer.getShort(position + 28).toInt() and 0xffff
                val end = position + CENTRAL_RECORD_SIZE + nameLength +
                    (buffer.getShort(position + 30).toInt() and 0xffff) + (buffer.getShort(position + 32).toInt() and 0xffff)
                if (end > limit) return Directory.MALFORMED
                val name = ByteArray(nameLength)
                for (i in 0 until nameLength) name[i] = buffer.get(position + CENTRAL_RECORD_SIZE + i)
                val entry = String(name, Charsets.UTF_8)
                if (size > MAX_WHOLE_ENTRY && readWhole(entry)) return Directory.TOO_LARGE
                manifest = manifest || entry == ApkUtils.ANDROID_MANIFEST_ZIP_ENTRY_NAME
                position = end
            }
            return if (manifest) Directory.WITHIN_LIMITS else Directory.NO_MANIFEST
        }

        private fun readWhole(name: String): Boolean {
            if (name == ApkUtils.ANDROID_MANIFEST_ZIP_ENTRY_NAME || name == ApkUtils.SOURCE_STAMP_CERTIFICATE_HASH_ZIP_ENTRY_NAME) return true
            if (!name.startsWith("META-INF/", ignoreCase = true)) return false
            val upper = name.uppercase(Locale.ROOT)
            return WHOLE_ENTRY_SUFFIXES.any { upper.endsWith(it) }
        }
    }

    /** Stops the check when it is cancelled, its thread is interrupted, or it runs past its budget. */
    private class Guard(private val cancelled: () -> Boolean, private val clock: () -> Long, private val budgetNanos: Long) {
        private val start = clock()

        @Volatile var stopped: Reason? = null
            private set

        fun check() {
            stopped?.let { throw Stop(it) }
            val reason = when {
                cancelled() || Thread.currentThread().isInterrupted -> Reason.CANCELLED
                clock() - start >= budgetNanos -> Reason.TIMED_OUT
                else -> return
            }
            stopped = reason
            throw Stop(reason)
        }
    }

    private class Stop(reason: Reason) : InterruptedIOException("APK check stopped: $reason")

    /** Every read apksig makes passes the guard; a long feed passes it every [FEED_PIECE] bytes. */
    private class GuardedSource(private val source: DataSource, private val guard: Guard) : DataSource {
        override fun size(): Long = source.size()

        override fun feed(offset: Long, size: Long, sink: DataSink) {
            guard.check()
            if (size <= 0) return source.feed(offset, size, sink)
            var done = 0L
            while (done < size) {
                if (done > 0) guard.check()
                val piece = minOf(FEED_PIECE, size - done)
                source.feed(offset + done, piece, sink)
                done += piece
            }
        }

        override fun getByteBuffer(offset: Long, size: Int): ByteBuffer {
            guard.check()
            return source.getByteBuffer(offset, size)
        }

        override fun copyTo(offset: Long, size: Int, dest: ByteBuffer) {
            guard.check()
            source.copyTo(offset, size, dest)
        }

        override fun slice(offset: Long, size: Long): DataSource = GuardedSource(source.slice(offset, size), guard)
    }
}
