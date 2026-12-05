package com.zfkirke0109.threatscanner.data

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * A generation activates whole or not at all. Every refusal and every interruption leaves the active
 * generation, and its index, answering exactly as before. The digests here are synthetic test values.
 */
@RunWith(RobolectricTestRunner::class)
class GenerationImporterTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var file: File

    @Before
    fun seed() {
        file = File(tmp.root, "evidence.db")
        EvidenceStore.open(context, file).use { BundledSeed.install(context, it) }
    }

    @Test
    fun aHigherGenerationReplacesTheLookupSet() {
        val text = canonical(digest(1), digest(2))
        EvidenceStore.open(context, file).use { store ->
            assertEquals(ImportResult.Activated(2), GenerationImporter(store).import(generation(2, source("alpha", text))))
            val active = store.active()!!
            assertEquals(2L, active.generation)
            assertEquals(listOf(SourceRevision("alpha", "rev-alpha", DATE, 2)), active.sources)
            store.pin().use { reader ->
                assertEquals(listOf("alpha"), reader.lookup(digest(1)))
                assertEquals(emptyList<String>(), reader.lookup(FIRST_SEED))
            }
        }
    }

    @Test
    fun recordsMustBeCanonical() {
        val a = digest(1).let { minOf(it, digest(2)) }
        val b = digest(1).let { maxOf(it, digest(2)) }
        val cases = mapOf(
            "uppercase" to (a.uppercase() + "\n" to 1),
            "short" to (a.dropLast(1) + "\n" to 1),
            "long" to (a + "0\n" to 1),
            "not hex" to ("g" + a.drop(1) + "\n" to 1),
            "CRLF" to (a + "\r\n" to 1),
            "no final newline" to ("$a\n$b" to 2),
            "empty line" to ("$a\n\n$b\n" to 2),
            "unsorted" to ("$b\n$a\n" to 2),
            "duplicate" to ("$a\n$a\n" to 2),
        )
        for ((name, case) in cases) {
            val (text, count) = case
            assertRefused(name, ImportResult.Rejected(RejectReason.INVALID_RECORD), generation(2, source("alpha", text, count)))
        }
    }

    @Test
    fun countAndDigestMustMatchTheSignedValues() {
        val text = canonical(digest(1), digest(2))
        assertRefused("count", ImportResult.Rejected(RejectReason.COUNT_MISMATCH), generation(2, source("alpha", text, count = 3)))
        assertRefused("fewer", ImportResult.Rejected(RejectReason.COUNT_MISMATCH), generation(2, source("alpha", text, count = 1)))
        assertRefused(
            "digest", ImportResult.Rejected(RejectReason.DIGEST_MISMATCH),
            generation(2, source("alpha", text, canonicalSha256 = sha256(canonical(digest(1))))),
        )
    }

    @Test
    fun metadataIsCheckedBeforeAnyRecordIsRead() {
        val text = canonical(digest(1))
        val unread = { throw AssertionError("records were read") }
        val good = source("alpha", text)
        val cases = mapOf(
            "generation 0" to generation(0, good),
            "no sources" to generation(2),
            "duplicate source" to generation(2, good, good),
            "source ID" to generation(2, source("../alpha", text)),
            "uppercase source ID" to generation(2, source("Alpha", text)),
            "revision" to generation(2, source("alpha", text, revision = "")),
            "revision with space" to generation(2, source("alpha", text, revision = "rev 1")),
            "date" to generation(2, source("alpha", text, sourceDate = "2026-11-30")),
            "canonical digest" to generation(2, source("alpha", text, canonicalSha256 = sha256(text).uppercase())),
            "generation digest" to generation(2, good, digest = "0".repeat(63)),
            "no records" to generation(2, source("alpha", "", count = 0)),
            "over the record bound" to generation(2, SourceSnapshot("alpha", "rev-alpha", DATE, 200_001, sha256(text), unread)),
        )
        for ((name, snapshot) in cases) {
            assertRefused(name, ImportResult.Rejected(RejectReason.INVALID_METADATA), snapshot)
        }
        assertRefused("schema", ImportResult.Rejected(RejectReason.UNSUPPORTED), generation(2, good, schema = 2))
        assertRefused("reader", ImportResult.Rejected(RejectReason.UNSUPPORTED), generation(2, good, minReader = 2))
    }

    @Test
    fun replaysAndOlderGenerationsChangeNothing() {
        val text = canonical(digest(1))
        EvidenceStore.open(context, file).use { store ->
            val importer = GenerationImporter(store)
            assertEquals(ImportResult.Activated(3), importer.import(generation(3, source("alpha", text))))
            assertEquals(ImportResult.AlreadyCurrent, importer.import(generation(3, source("alpha", text))))
            assertEquals(
                ImportResult.Rejected(RejectReason.CONFLICT),
                importer.import(generation(3, source("alpha", text), digest = sha256("another manifest"))),
            )
            assertEquals(ImportResult.Rejected(RejectReason.STALE), importer.import(generation(2, source("alpha", text))))
            assertEquals(3L, store.active()!!.generation)
            store.pin().use { assertEquals(listOf("alpha"), it.lookup(digest(1))) }
        }
    }

    @Test
    fun aReadFailureMidwayKeepsTheActiveGeneration() {
        val hashes = (1..500).map(::digest).sorted()
        val text = canonical(*hashes.toTypedArray())
        val failing = SourceSnapshot("alpha", "rev-alpha", DATE, hashes.size, sha256(text)) {
            failAfter(text.toByteArray(), 65 * 250, IOException("connection reset"))
        }
        assertRefused("read failure", ImportResult.Deferred(DeferReason.READ_FAILED), generation(2, failing))
        EvidenceStore.open(context, file).use { store ->
            assertEquals(ImportResult.Activated(2), GenerationImporter(store).import(generation(2, source("alpha", text))))
        }
    }

    @Test
    fun aProcessDeathMidImportLeavesTheCommittedGeneration() {
        val hashes = (1..40_000).map(::digest).sorted()
        val text = canonical(*hashes.toTypedArray())
        val crash = tmp.newFolder("crash")
        val wal = File(file.path + "-wal")
        var walAtStart = -1L
        var walAtCrash = -1L
        EvidenceStore.open(context, file).use { store ->
            walAtStart = wal.length()
            val dying = SourceSnapshot("alpha", "rev-alpha", DATE, hashes.size, sha256(text)) {
                failAfter(text.toByteArray(), 65 * 30_000, Killed()) {
                    // The files on disk at this moment are what a killed process would leave behind.
                    walAtCrash = wal.length()
                    file.copyTo(File(crash, file.name))
                    wal.copyTo(File(crash, wal.name))
                }
            }
            GenerationImporter(store).import(generation(2, dying))
        }
        assertEquals("the WAL starts empty after a clean close", 0L, walAtStart)
        assertTrue("the import had written uncommitted pages", walAtCrash > 0)

        val restarted = File(crash, file.name)
        EvidenceStore.open(context, restarted).use { store ->
            assertSeedAnswers(store)
            assertEquals(ImportResult.Activated(2), GenerationImporter(store).import(generation(2, source("alpha", text))))
        }
        assertEquals(listOf("40000"), rows(restarted, "SELECT count(*) FROM artifact_evidence WHERE generation = 2"))
    }

    @Test
    fun lowSpaceDefersBeforeWriting() {
        val text = canonical(digest(1))
        EvidenceStore.open(context, file).use { store ->
            val tight = GenerationImporter(store) { GenerationImporter.RESERVE_BYTES }
            assertEquals(ImportResult.Deferred(DeferReason.LOW_SPACE), tight.import(generation(2, source("alpha", text))))
            assertSeedAnswers(store)
            val roomy = GenerationImporter(store) { GenerationImporter.RESERVE_BYTES + 1_000_000 }
            assertEquals(ImportResult.Activated(2), roomy.import(generation(2, source("alpha", text))))
        }
    }

    @Test
    fun aFullDiskMidImportKeepsTheActiveGeneration() {
        val hashes = (1..5_000).map(::digest).sorted()
        val text = canonical(*hashes.toTypedArray())
        EvidenceStore.open(context, file).use { store ->
            val pages = store.write { db -> db.rawQuery("PRAGMA page_count", null).use { it.moveToFirst(); it.getLong(0) } }
            store.write { db -> db.rawQuery("PRAGMA max_page_count = ${pages + 8}", null).use { it.moveToFirst() } }
            assertEquals(ImportResult.Deferred(DeferReason.LOW_SPACE), GenerationImporter(store).import(generation(2, source("alpha", text))))
            assertSeedAnswers(store)
            store.write { db -> db.rawQuery("PRAGMA max_page_count = 1073741823", null).use { it.moveToFirst() } }
            assertEquals(ImportResult.Activated(2), GenerationImporter(store).import(generation(2, source("alpha", text))))
        }
    }

    private fun assertRefused(name: String, expected: ImportResult, snapshot: GenerationSnapshot) {
        EvidenceStore.open(context, file).use { store ->
            assertEquals(name, expected, GenerationImporter(store).import(snapshot))
            assertSeedAnswers(store)
        }
        assertEquals(name, listOf("0"), rows(file, "SELECT count(*) FROM artifact_evidence WHERE generation <> 1"))
    }

    private fun assertSeedAnswers(store: EvidenceStore) {
        assertEquals(1L, store.active()!!.generation)
        store.pin().use { reader ->
            assertEquals(listOf("echap"), reader.lookup(FIRST_SEED))
            assertEquals(emptyList<String>(), reader.lookup(digest(1)))
        }
    }

    private fun rows(db: File, sql: String): List<String> =
        SQLiteDatabase.openDatabase(db.path, null, SQLiteDatabase.OPEN_READONLY).use { database ->
            database.rawQuery(sql, null).use { cursor -> buildList { while (cursor.moveToNext()) add(cursor.getString(0)) } }
        }

    private class Killed : IOException("process killed")

    private companion object {
        const val DATE = "2026-11-30T00:00:00Z"
        const val FIRST_SEED = "00028565c848d277e82cae6a06212bd2bb30f25ab6b5e34f8e5af60e175cfe56"

        fun sha256(text: String): String =
            MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }

        /** A synthetic, harmless digest: the SHA-256 of a short label. */
        fun digest(i: Int) = sha256("synthetic record $i")

        /** The canonical form: sorted digests, each followed by a newline. */
        fun canonical(vararg hashes: String) = hashes.sorted().joinToString("") { it + "\n" }

        fun source(
            id: String,
            text: String,
            count: Int = text.count { it == '\n' },
            canonicalSha256: String = sha256(text),
            revision: String = "rev-$id",
            sourceDate: String = DATE,
        ) = SourceSnapshot(id, revision, sourceDate, count, canonicalSha256) { ByteArrayInputStream(text.toByteArray()) }

        fun generation(
            n: Long,
            vararg sources: SourceSnapshot,
            digest: String = sha256("manifest $n"),
            schema: Int = 1,
            minReader: Int = 1,
        ) = GenerationSnapshot(n, digest, schema, minReader, sources.toList())

        /** Serves [bytes], running [atFailure] and then throwing [failure] once [limit] bytes have been read. */
        fun failAfter(bytes: ByteArray, limit: Int, failure: IOException, atFailure: () -> Unit = {}): InputStream =
            object : InputStream() {
                private var position = 0

                override fun read(): Int {
                    val buffer = ByteArray(1)
                    return if (read(buffer, 0, 1) < 0) -1 else buffer[0].toInt() and 0xff
                }

                override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                    if (position >= limit) {
                        atFailure()
                        throw failure
                    }
                    if (position >= bytes.size) return -1
                    val n = minOf(length, limit - position, bytes.size - position)
                    System.arraycopy(bytes, position, buffer, offset, n)
                    position += n
                    return n
                }
            }
    }
}
