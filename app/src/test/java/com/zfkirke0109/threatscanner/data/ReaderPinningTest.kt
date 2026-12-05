package com.zfkirke0109.threatscanner.data

import android.content.Context
import com.zfkirke0109.threatscanner.data.Snapshots.FIRST_SEED
import com.zfkirke0109.threatscanner.data.Snapshots.canonical
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.Snapshots.generation
import com.zfkirke0109.threatscanner.data.Snapshots.rows
import com.zfkirke0109.threatscanner.data.Snapshots.sha256
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** A scan pins the generation it started with; retired generations go once no reader holds them. */
@RunWith(RobolectricTestRunner::class)
class ReaderPinningTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var file: File
    private val x = digest(1)

    @Before
    fun seed() {
        file = File(tmp.root, "evidence.db")
        EvidenceStore.open(context, file).use { BundledSeed.install(context, it) }
    }

    @Test
    fun aReaderKeepsItsGenerationAcrossActivation() {
        EvidenceStore.open(context, file).use { store ->
            store.pin().use { before ->
                assertEquals(ImportResult.Activated(2), GenerationImporter(store).import(generation(2, Snapshots.source("alpha", canonical(x)))))
                assertEquals(1L, before.generation.generation)
                assertEquals(listOf("echap"), before.lookup(FIRST_SEED))
                assertEquals(emptyList<String>(), before.lookup(x))
                store.pin().use { after ->
                    assertEquals(2L, after.generation.generation)
                    assertEquals(listOf("alpha"), after.lookup(x))
                    assertEquals(emptyList<String>(), after.lookup(FIRST_SEED))
                }
            }
        }
    }

    @Test
    fun aRetiredGenerationIsDeletedOnceNoReaderHoldsIt() {
        EvidenceStore.open(context, file).use { store ->
            val importer = GenerationImporter(store)
            val held = store.pin()
            importer.import(generation(2, Snapshots.source("alpha", canonical(x))))
            assertEquals(listOf("1", "2"), generations())
            held.close()
            held.close() // Closing twice releases once.
            assertThrows(IllegalStateException::class.java) { held.lookup(x) }
            importer.import(generation(3, Snapshots.source("alpha", canonical(x))))
            assertEquals(listOf("3"), generations())
            importer.import(generation(4, Snapshots.source("alpha", canonical(x))))
            assertEquals(listOf("4"), generations())
        }
    }

    @Test
    fun reopeningDeletesGenerationsReleasedSinceTheLastImport() {
        EvidenceStore.open(context, file).use { store ->
            store.pin().use { GenerationImporter(store).import(generation(2, Snapshots.source("alpha", canonical(x)))) }
            assertEquals(listOf("1", "2"), generations())
        }
        EvidenceStore.open(context, file).use { store -> assertEquals(2L, store.active()!!.generation) }
        assertEquals(listOf("2"), generations())
    }

    @Test
    fun lookupsAnswerWhileAnImportIsWriting() {
        val hashes = (1..2_000).map(::digest).toTypedArray()
        val text = canonical(*hashes)
        val writing = CountDownLatch(1)
        val release = CountDownLatch(1)
        val slow = SourceSnapshot("alpha", "rev-alpha", Snapshots.DATE, hashes.size, sha256(text)) {
            pausing(text.toByteArray(), 65 * 1_000, writing, release)
        }
        val worker = Executors.newSingleThreadExecutor()
        try {
            EvidenceStore.open(context, file).use { store ->
                val import = worker.submit<ImportResult> { GenerationImporter(store).import(generation(2, slow)) }
                assertTrue("the import started writing", writing.await(10, TimeUnit.SECONDS))
                store.pin().use { reader ->
                    assertEquals(1L, reader.generation.generation)
                    assertEquals(listOf("echap"), reader.lookup(FIRST_SEED))
                    assertEquals(emptyList<String>(), reader.lookup(hashes.first()))
                }
                release.countDown()
                assertEquals(ImportResult.Activated(2), import.get(30, TimeUnit.SECONDS))
            }
        } finally {
            release.countDown()
            worker.shutdownNow()
        }
    }

    private fun generations() =
        rows(file, "SELECT id FROM generation ORDER BY id").also {
            assertEquals(it, rows(file, "SELECT DISTINCT generation FROM artifact_evidence ORDER BY generation"))
        }

    private companion object {
        /** Serves [bytes]; after [pauseAt] bytes it signals [reached] and waits for [release]. */
        fun pausing(bytes: ByteArray, pauseAt: Int, reached: CountDownLatch, release: CountDownLatch): InputStream =
            object : InputStream() {
                private val data = ByteArrayInputStream(bytes)
                private var position = 0

                override fun read(): Int = throw UnsupportedOperationException()

                override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                    if (position == pauseAt) {
                        reached.countDown()
                        release.await(30, TimeUnit.SECONDS)
                    }
                    val limit = if (position < pauseAt) minOf(length, pauseAt - position) else length
                    val n = data.read(buffer, offset, limit)
                    if (n > 0) position += n
                    return n
                }
            }
    }
}
