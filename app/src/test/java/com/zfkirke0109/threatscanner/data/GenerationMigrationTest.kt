package com.zfkirke0109.threatscanner.data

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * The starter release looked digests up in the bundled schema v1 seed. Schema v2 keeps that data as
 * generation 1 of an app-created evidence store: the same 3,228 rows under the same canonical digest.
 */
@RunWith(RobolectricTestRunner::class)
class GenerationMigrationTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()

    @Test
    fun bundledSeedBecomesGenerationOne() {
        val file = File(tmp.root, "evidence.db")
        EvidenceStore.open(context, file).use { store ->
            BundledSeed.install(context, store)

            val active = present(store.active())
            assertEquals(1L, active.generation)
            assertEquals("2026-10-20T19:19:33Z", active.dataAsOf)
            val echap = active.sources.single()
            assertEquals("echap", echap.id)
            assertEquals("426156175adc84af7fbdd41486c046f9ecb40436", echap.revision)
            assertEquals("2026-10-20T19:19:33Z", echap.sourceDate)
            assertEquals(3228, echap.count)
            assertEquals(CANONICAL, echap.canonicalSha256)
            assertEquals("CC-BY-4.0", echap.license)
            assertEquals("Julien Voisin and Tek for Échap, and repository contributors", echap.attribution)
            assertEquals("echap", echap.independenceGroup)
        }

        val v1 = v1Rows()
        assertEquals(3228, v1.size)
        assertEquals(CANONICAL, sha256(v1.joinToString("") { it + "\n" }))
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
            assertEquals(2, db.version)
            assertEquals(v1, strings(db, "SELECT sha256 FROM artifact_evidence WHERE generation = 1 AND source_id = 'echap' ORDER BY sha256"))
            assertEquals(listOf("3228"), strings(db, "SELECT count(*) FROM artifact_evidence"))
            // Generation 1 is identified by the bundled catalog, the same bytes the feed signs for it.
            val catalog = File(System.getProperty("user.dir")!!).resolveSibling("seed").resolve("catalog.json")
            assertEquals(listOf(sha256(catalog.readText())), strings(db, "SELECT digest FROM generation WHERE id = 1"))
        }
    }

    @Test
    fun generationOneAnswersLookupsAfterRestart() {
        val file = File(tmp.root, "evidence.db")
        EvidenceStore.open(context, file).use { BundledSeed.install(context, it) }

        EvidenceStore.open(context, file).use { store ->
            BundledSeed.install(context, store) // Already current: nothing is imported twice.
            assertEquals(1L, present(store.active()).generation)
            store.pin().use { reader ->
                assertEquals(1L, reader.generation.generation)
                assertEquals(listOf("echap"), reader.lookup(FIRST))
                assertEquals(listOf("echap"), reader.lookup(LAST))
                assertEquals(emptyList<String>(), reader.lookup(SELF_TEST))
                assertEquals(emptyList<String>(), reader.lookup("f".repeat(64)))
            }
        }
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
            assertEquals(listOf("3228"), strings(db, "SELECT count(*) FROM artifact_evidence"))
        }
    }

    @Test
    fun lookupIsAnIndexedSearch() {
        val file = File(tmp.root, "evidence.db")
        EvidenceStore.open(context, file).use { BundledSeed.install(context, it) }
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
            val plan = strings(db, "EXPLAIN QUERY PLAN " + EvidenceStore.LOOKUP_SQL, 3, "1", FIRST).joinToString("\n")
            // Older SQLite releases print "SEARCH TABLE"; either way one indexed search and no scan.
            assertTrue(plan, Regex("""SEARCH (TABLE )?artifact_evidence USING PRIMARY KEY \(generation=\? AND sha256=\?\)""").matches(plan))
        }
    }

    private fun v1Rows(): List<String> {
        // The starter's v1 seed, as the repository keeps it. The APK no longer ships it.
        val copy = tmp.newFile("indicators.sqlite")
        File(System.getProperty("user.dir")!!).resolveSibling("seed").resolve("indicators.sqlite").copyTo(copy, overwrite = true)
        return SQLiteDatabase.openDatabase(copy.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
            assertEquals(1, db.version)
            strings(db, "SELECT sha256 FROM artifact_hash WHERE source_id = 'echap' AND assessment = 'listed' ORDER BY sha256")
        }
    }

    private fun strings(db: SQLiteDatabase, sql: String, column: Int = 0, vararg args: String): List<String> =
        db.rawQuery(sql, args).use { cursor ->
            buildList { while (cursor.moveToNext()) add(cursor.getString(column)) }
        }

    private fun <T> present(value: T?): T {
        assertNotNull(value)
        return value!!
    }

    private fun sha256(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }

    private companion object {
        const val CANONICAL = "3544e17a80e5a7b8e8432ddcd3f6eb5b2fa1830bd045fcf7f93e1cfbf14224c7"
        const val FIRST = "00028565c848d277e82cae6a06212bd2bb30f25ab6b5e34f8e5af60e175cfe56"
        const val LAST = "ffef95c056a19e07ae8f8c968f2ecc43df3ca1ad79ba160c945e8e879431a672"
        const val SELF_TEST = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07"
    }
}
