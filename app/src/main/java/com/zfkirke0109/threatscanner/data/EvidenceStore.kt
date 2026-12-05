package com.zfkirke0109.threatscanner.data

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import android.database.sqlite.SQLiteOpenHelper
import java.io.Closeable
import java.io.File

/** One source's revision inside a generation. All text is source data, never instructions. */
data class SourceRevision(val id: String, val revision: String, val sourceDate: String, val count: Int)

/** An activated set of evidence: a monotonically increasing generation number and its sources. */
data class Generation(val generation: Long, val sources: List<SourceRevision>)

/**
 * The app-created evidence database (schema v2). Every row belongs to a generation, and lookups name the
 * generation they read, so a reader never mixes two generations.
 */
class EvidenceStore private constructor(val file: File, private val helper: Helper) : Closeable {
    /** The active generation, or null before the first import. */
    fun active(): Generation? {
        val rows = helper.readableDatabase.rawQuery(ACTIVE_SQL, null)
        return rows.use { cursor ->
            var generation = 0L
            val sources = buildList {
                while (cursor.moveToNext()) {
                    generation = cursor.getLong(0)
                    add(SourceRevision(cursor.getString(1), cursor.getString(2), cursor.getString(3), cursor.getInt(4)))
                }
            }
            if (sources.isEmpty()) null else Generation(generation, sources)
        }
    }

    /** A reader of the active generation. */
    fun pin(): EvidenceReader {
        val generation = active() ?: throw IllegalStateException("No active generation")
        return EvidenceReader(helper, generation)
    }

    /** Runs [block] in one write transaction; it commits only if [block] returns. */
    internal fun <T> write(block: (SQLiteDatabase) -> T): T {
        val db = helper.writableDatabase
        db.beginTransaction()
        var failure: Throwable? = null
        try {
            val result = block(db)
            db.setTransactionSuccessful()
            return result
        } catch (thrown: Throwable) {
            failure = thrown
            throw thrown
        } finally {
            try {
                db.endTransaction()
            } catch (rollback: SQLiteException) {
                // SQLite may already have rolled back by itself, for example on SQLITE_FULL; then ROLLBACK
                // fails. The block's own exception is the one to report.
                failure?.addSuppressed(rollback) ?: throw rollback
            }
        }
    }

    override fun close() = helper.close()

    internal class Helper(context: Context, file: File) : SQLiteOpenHelper(
        context, file.absolutePath, SCHEMA_VERSION,
        SQLiteDatabase.OpenParams.Builder().addOpenFlags(SQLiteDatabase.NO_LOCALIZED_COLLATORS).build(),
    ) {
        init {
            setWriteAheadLoggingEnabled(true)
        }

        override fun onConfigure(db: SQLiteDatabase) = db.setForeignKeyConstraintsEnabled(true)

        override fun onCreate(db: SQLiteDatabase) = migrate(db, 0)

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = migrate(db, oldVersion)

        private fun migrate(db: SQLiteDatabase, from: Int) {
            for ((version, statements) in MIGRATIONS) {
                if (version > from) statements.forEach(db::execSQL)
            }
        }
    }

    companion object {
        /** Schema v1 is the starter's bundled seed format; the app-created store begins at v2. */
        const val SCHEMA_VERSION = 2

        const val LOOKUP_SQL =
            "SELECT source_id FROM artifact_evidence WHERE generation = ? AND sha256 = ? ORDER BY source_id"

        private const val ACTIVE_SQL =
            "SELECT a.generation, s.source_id, s.revision, s.source_date, s.record_count " +
                "FROM active a JOIN source_revision s ON s.generation = a.generation WHERE a.id = 1 ORDER BY s.source_id"

        /** Versioned migrations, applied in order inside the open helper's transaction. */
        private val MIGRATIONS: List<Pair<Int, List<String>>> = listOf(
            2 to listOf(
                """CREATE TABLE generation (
                    id INTEGER PRIMARY KEY CHECK (id >= 1),
                    digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
                    data_schema INTEGER NOT NULL,
                    min_reader INTEGER NOT NULL
                )""",
                """CREATE TABLE source_revision (
                    generation INTEGER NOT NULL REFERENCES generation(id) ON DELETE CASCADE,
                    source_id TEXT NOT NULL,
                    revision TEXT NOT NULL,
                    source_date TEXT NOT NULL,
                    record_count INTEGER NOT NULL CHECK (record_count >= 0),
                    PRIMARY KEY (generation, source_id)
                ) WITHOUT ROWID""",
                """CREATE TABLE artifact_evidence (
                    generation INTEGER NOT NULL,
                    sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
                    source_id TEXT NOT NULL,
                    PRIMARY KEY (generation, sha256, source_id),
                    FOREIGN KEY (generation, source_id) REFERENCES source_revision(generation, source_id) ON DELETE CASCADE
                ) WITHOUT ROWID""",
                """CREATE TABLE active (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    generation INTEGER NOT NULL REFERENCES generation(id)
                )""",
            ),
        )

        fun open(context: Context, file: File): EvidenceStore = EvidenceStore(file, Helper(context, file))
    }
}

/** Reads one generation. Lookups use bound parameters and the (generation, sha256) primary key. */
class EvidenceReader internal constructor(
    private val helper: EvidenceStore.Helper,
    val generation: Generation,
) : Closeable {
    /** The sources that list [sha256] in this generation, by source ID. */
    fun lookup(sha256: String): List<String> =
        helper.readableDatabase.rawQuery(EvidenceStore.LOOKUP_SQL, arrayOf(generation.generation.toString(), sha256))
            .use { cursor -> buildList { while (cursor.moveToNext()) add(cursor.getString(0)) } }

    override fun close() {}
}
