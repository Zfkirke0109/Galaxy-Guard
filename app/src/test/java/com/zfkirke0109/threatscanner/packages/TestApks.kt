package com.zfkirke0109.threatscanner.packages

import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import com.android.apksig.SigningCertificateLineage
import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Issue 09.4: harmless test APKs signed with disposable keys. The unsigned templates have no code; tools/make_test_apks.py
 * compiles them with aapt2 from the manifests beside them. Every key is generated for the test run and never stored.
 */
object TestApks {
    const val PACKAGE = "org.example.harmless"

    /** A disposable signing key with a self-signed certificate. */
    class Key(val name: String, val privateKey: PrivateKey, val certificate: X509Certificate) {
        /** The last word of the name. apksig names JAR signature files after the first eight letters of a signer. */
        val alias: String get() = name.substringAfterLast(' ')

        override fun toString() = name
    }

    /** An elliptic-curve key, or an RSA key when [rsa] is set. */
    fun key(name: String, rsa: Boolean = false): Key {
        val generator = KeyPairGenerator.getInstance(if (rsa) "RSA" else "EC")
        if (rsa) generator.initialize(2048) else generator.initialize(ECGenParameterSpec("secp256r1"))
        val pair = generator.generateKeyPair()
        val subject = X500Name("CN=$name, O=Android Threat Scanner tests")
        val signer = JcaContentSignerBuilder(if (rsa) "SHA256withRSA" else "SHA256withECDSA").build(pair.private)
        val holder = JcaX509v3CertificateBuilder(subject, BigInteger.ONE, Date(0), Date(4_102_444_800_000L), subject, pair.public)
            .build(signer)
        return Key(name, pair.private, JcaX509CertificateConverter().getCertificate(holder))
    }

    /**
     * A copy of an unsigned template: "base", "feature" (a feature split of the same package) or "newer" (the package
     * at version 2, for Android 13 and later).
     */
    fun template(name: String, dir: File): File {
        val bytes = checkNotNull(TestApks::class.java.getResourceAsStream("/apk/$name-unsigned.apk")) { "No template $name" }
            .use { it.readBytes() }
        return File(dir, "$name-unsigned.apk").apply { writeBytes(bytes) }
    }

    /**
     * Signs a copy of [input] with every key of [signers]. A [lineage] rotates the signing key from its first key to its
     * last, from [rotationMinSdk] on; Android 13 (API 33) is apksig's default, which signs the rotation with scheme v3.1.
     * [rotationTargetsDevRelease] aims the rotation at the development release that follows [rotationMinSdk].
     * [v1Only] signs with the JAR scheme alone and [v3Only] with scheme v3 alone. [minSdk] is the APK's own minimum.
     * [signerMinSdk] is the first release the signers cover; by default apksig's v3 signers cover Android 7 and later,
     * whatever the APK's minimum.
     */
    fun sign(
        input: File,
        output: File,
        signers: List<Key>,
        lineage: List<Key> = emptyList(),
        rotationMinSdk: Int? = null,
        rotationTargetsDevRelease: Boolean = false,
        v1Only: Boolean = false,
        v3Only: Boolean = false,
        minSdk: Int = 28,
        signerMinSdk: Int? = null,
    ): File {
        val configs = signers.map { key -> config(key).also { config -> signerMinSdk?.let { config.setMinSdkVersion(it) } }.build() }
        val builder = ApkSigner.Builder(configs).setInputApk(input).setOutputApk(output).setMinSdkVersion(minSdk)
        if (lineage.isNotEmpty()) builder.setSigningCertificateLineage(lineageOf(lineage))
        rotationMinSdk?.let { builder.setMinSdkVersionForRotation(it) }
        if (rotationTargetsDevRelease) builder.setRotationTargetsDevRelease(true)
        if (v1Only) builder.setV1SigningEnabled(true).setV2SigningEnabled(false).setV3SigningEnabled(false)
        if (v3Only) builder.setV1SigningEnabled(false).setV2SigningEnabled(false).setV3SigningEnabled(true)
        builder.build().sign()
        return output
    }

    /**
     * Signs a copy of [input] with [original] for older platforms and, from each targeted SDK level on, with the last key
     * of that target's lineage: apksig's SDK version targeting, which scheme v3.1 carries.
     */
    fun signTargeted(input: File, output: File, original: Key, targets: List<Pair<Int, List<Key>>>): File {
        val configs = listOf(config(original).build()) +
            targets.map { (minSdk, keys) -> config(keys.last()).setLineageForMinSdkVersion(lineageOf(keys), minSdk).build() }
        ApkSigner.Builder(configs).setInputApk(input).setOutputApk(output).setMinSdkVersion(28)
            .setSigningCertificateLineage(lineageOf(targets.last().second)).setMinSdkVersionForRotation(28).build().sign()
        return output
    }

    private fun config(key: Key) = ApkSigner.SignerConfig.Builder(key.alias, KeyConfig.Jca(key.privateKey), listOf(key.certificate))

    private fun lineageOf(keys: List<Key>): SigningCertificateLineage {
        val configs = keys.map { SigningCertificateLineage.SignerConfig.Builder(KeyConfig.Jca(it.privateKey), it.certificate).build() }
        var lineage = SigningCertificateLineage.Builder(configs[0], configs[1]).build()
        for (i in 2 until configs.size) lineage = lineage.spawnDescendant(configs[i - 1], configs[i])
        return lineage
    }

    /** An unsigned copy of [input] with one more entry, [name], stored uncompressed. */
    fun withStoredEntry(input: File, name: String, content: ByteArray, output: File): File {
        java.util.zip.ZipFile(input).use { zip ->
            java.util.zip.ZipOutputStream(output.outputStream()).use { out ->
                for (entry in zip.entries()) {
                    out.putNextEntry(java.util.zip.ZipEntry(entry.name))
                    zip.getInputStream(entry).use { it.copyTo(out) }
                    out.closeEntry()
                }
                val crc = java.util.zip.CRC32().apply { update(content) }
                out.putNextEntry(java.util.zip.ZipEntry(name).apply {
                    method = java.util.zip.ZipEntry.STORED
                    size = content.size.toLong()
                    compressedSize = content.size.toLong()
                    this.crc = crc.value
                })
                out.write(content)
                out.closeEntry()
            }
        }
        return output
    }

    /**
     * A copy of the unsigned [input] with JAR signature files whose signature is 1 MiB of ASN.1 sequences of indefinite
     * length, each inside the one before it. Two bytes open one, and none is closed.
     */
    fun withNestedSignature(input: File, output: File): File {
        val nested = ByteArray(1 shl 20) { i -> if (i % 2 == 0) 0x30 else 0x80.toByte() }
        val files = listOf("MANIFEST.MF" to "Manifest-Version: 1.0\r\n\r\n".toByteArray(), "A.SF" to "Signature-Version: 1.0\r\n\r\n".toByteArray(), "A.RSA" to nested)
        val last = files.fold(input) { apk, (name, content) -> withStoredEntry(apk, "META-INF/$name", content, File("$output.$name")) }
        return last.copyTo(output)
    }

    /** A copy of [apk] with one byte of its stored resources.arsc changed. The manifest stays readable. */
    fun corrupt(apk: File, output: File): File {
        val bytes = apk.readBytes()
        val record = centralRecord(bytes, "resources.arsc")
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        check(buffer.getShort(record + 10).toInt() == 0) { "resources.arsc is stored" }
        val local = buffer.getInt(record + 42)
        val data = local + 30 + (buffer.getShort(local + 26).toInt() and 0xffff) + (buffer.getShort(local + 28).toInt() and 0xffff)
        bytes[data] = (bytes[data].toInt() xor 1).toByte()
        return output.apply { writeBytes(bytes) }
    }

    /** A copy of [apk] whose central directory claims [size] bytes, uncompressed, for the entry [name]. */
    fun claimSize(apk: File, name: String, size: Long, output: File): File {
        val bytes = apk.readBytes()
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(centralRecord(bytes, name) + 24, size.toInt())
        return output.apply { writeBytes(bytes) }
    }

    /**
     * A copy of [apk] with an unknown ID-value pair of [pad] bytes added to its APK Signing Block. Signatures do not
     * cover the block itself, so a signed APK still verifies.
     */
    fun padSigningBlock(apk: File, pad: Int, output: File): File {
        val input = apk.readBytes()
        val inBuffer = ByteBuffer.wrap(input).order(ByteOrder.LITTLE_ENDIAN)
        val eocd = input.size - 22
        check(inBuffer.getInt(eocd) == 0x06054b50) { "The test APKs have no ZIP comment" }
        val directory = inBuffer.getInt(eocd + 16)
        val size = inBuffer.getLong(directory - 24)
        val start = (directory - size - 8).toInt()
        val out = ByteBuffer.allocate(input.size + pad).order(ByteOrder.LITTLE_ENDIAN)
        out.put(input, 0, start + 8)
        out.putLong(pad - 8L).putInt(0x7e57ed00).put(ByteArray(pad - 12))
        out.put(input, start + 8, input.size - start - 8)
        out.putLong(start, size + pad)
        out.putLong(directory + pad - 24, size + pad)
        out.putInt(input.size + pad - 22 + 16, directory + pad)
        return output.apply { writeBytes(out.array()) }
    }

    /** The offset of the central directory record named [name]. */
    private fun centralRecord(bytes: ByteArray, name: String): Int {
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val eocd = bytes.size - 22
        check(buffer.getInt(eocd) == 0x06054b50) { "The test APKs have no ZIP comment" }
        var record = buffer.getInt(eocd + 16)
        repeat(buffer.getShort(eocd + 10).toInt() and 0xffff) {
            check(buffer.getInt(record) == 0x02014b50) { "Central directory record" }
            val nameLength = buffer.getShort(record + 28).toInt() and 0xffff
            if (String(bytes, record + 46, nameLength, Charsets.UTF_8) == name) return record
            record += 46 + nameLength + (buffer.getShort(record + 30).toInt() and 0xffff) + (buffer.getShort(record + 32).toInt() and 0xffff)
        }
        error("No entry $name")
    }
}
