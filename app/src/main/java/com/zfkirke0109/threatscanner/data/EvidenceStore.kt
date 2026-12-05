package com.zfkirke0109.threatscanner.data

import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import android.database.sqlite.SQLiteOpenHelper
import java.io.Closeable
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One source's revision inside a generation, as the generation's signed catalog describes it: identity, record
 * count and list digest, the raw input's digest, and what the app must show with any result from it (license,
 * attribution, upstream link, transformation notice and scope). Sources in one independence group are not
 * independent corroboration of each other. All text is source data, never instructions.
 */
data class SourceRevision(
    val id: String,
    val revision: String,
    val sourceDate: String,
    val count: Int,
    val canonicalSha256: String,
    val inputSha256: String,
    val license: String,
    val attribution: String,
    val upstream: String,
    val transformation: String,
    val scope: String,
    val independenceGroup: String,
)

/**
 * An activated set of evidence: a monotonically increasing generation number, the time its data was confirmed
 * current, and its sources.
 */
data class Generation(val generation: Long, val dataAsOf: String, val sources: List<SourceRevision>)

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
            var dataAsOf = ""
            val sources = buildList {
                while (cursor.moveToNext()) {
                    generation = cursor.getLong(0)
                    dataAsOf = cursor.getString(1)
                    add(
                        SourceRevision(
                            id = cursor.getString(2), revision = cursor.getString(3), sourceDate = cursor.getString(4),
                            count = cursor.getInt(5), canonicalSha256 = cursor.getString(6),
                            inputSha256 = cursor.getString(7), license = cursor.getString(8),
                            attribution = cursor.getString(9), upstream = cursor.getString(10),
                            transformation = cursor.getString(11), scope = cursor.getString(12),
                            independenceGroup = cursor.getString(13),
                        ),
                    )
                }
            }
            if (sources.isEmpty()) null else Generation(generation, dataAsOf, sources)
        }
    }

    /** Reference counts of generations held by open readers. Guarded by itself. */
    private val pins = HashMap<Long, Int>()

    /**
     * A reader of the active generation. The generation stays readable until the reader is closed, even if a
     * newer one is activated meanwhile.
     */
    fun pin(): EvidenceReader = synchronized(pins) {
        val generation = active() ?: throw IllegalStateException("No active generation")
        pins[generation.generation] = (pins[generation.generation] ?: 0) + 1
        EvidenceReader(this, helper, generation)
    }

    internal fun release(generation: Long) = synchronized(pins) {
        val held = pins.getValue(generation) - 1
        if (held == 0) pins.remove(generation) else pins[generation] = held
    }

    /**
     * Deletes every generation that is neither active nor held by a reader. Holding the pin lock throughout
     * means no reader can pin a generation between choosing what to keep and deleting the rest.
     */
    internal fun collect() = synchronized(pins) {
        val held = pins.keys.toList()
        val notHeld = if (held.isEmpty()) "" else " AND id NOT IN (" + held.joinToString(",") { "?" } + ")"
        write { db ->
            db.execSQL("DELETE FROM generation WHERE id <> (SELECT generation FROM active WHERE id = 1)$notHeld", held.toTypedArray())
        }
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
        /**
         * Schema v1 is the starter's bundled seed format; the app-created store begins at v2. v2 has not shipped
         * in a release: issue 06 added the catalog's data date and source fields to it in place.
         */
        const val SCHEMA_VERSION = 2

        const val LOOKUP_SQL =
            "SELECT source_id FROM artifact_evidence WHERE generation = ? AND sha256 = ? ORDER BY source_id"

        private const val ACTIVE_SQL =
            "SELECT a.generation, g.data_as_of, s.source_id, s.revision, s.source_date, s.record_count, " +
                "s.canonical_sha256, s.input_sha256, s.license, s.attribution, s.upstream, s.transformation, s.scope, " +
                "s.independence_group FROM active a JOIN generation g ON g.id = a.generation " +
                "JOIN source_revision s ON s.generation = a.generation WHERE a.id = 1 ORDER BY s.source_id"

        /** Versioned migrations, applied in order inside the open helper's transaction. */
        private val MIGRATIONS: List<Pair<Int, List<String>>> = listOf(
            2 to listOf(
                """CREATE TABLE generation (
                    id INTEGER PRIMARY KEY CHECK (id >= 1),
                    digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
                    data_schema INTEGER NOT NULL,
                    min_reader INTEGER NOT NULL,
                    data_as_of TEXT NOT NULL
                )""",
                """CREATE TABLE source_revision (
                    generation INTEGER NOT NULL REFERENCES generation(id) ON DELETE CASCADE,
                    source_id TEXT NOT NULL,
                    revision TEXT NOT NULL,
                    source_date TEXT NOT NULL,
                    record_count INTEGER NOT NULL CHECK (record_count >= 0),
                    canonical_sha256 TEXT NOT NULL CHECK (length(canonical_sha256) = 64 AND canonical_sha256 NOT GLOB '*[^0-9a-f]*'),
                    input_sha256 TEXT NOT NULL CHECK (length(input_sha256) = 64 AND input_sha256 NOT GLOB '*[^0-9a-f]*'),
                    license TEXT NOT NULL,
                    attribution TEXT NOT NULL,
                    upstream TEXT NOT NULL,
                    transformation TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    independence_group TEXT NOT NULL,
                    PRIMARY KEY (generation, source_id)
                ) WITHOUT ROWID""",
                """CREATE TABLE artifact_evidence (
                    generation INTEGER NOT NULL,
                    sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
                    source_id TEXT NOT NULL,
                    PRIMARY KEY (generation, sha256, source_id),
                    FOREIGN KEY (generation, source_id) REFERENCES source_revision(generation, source_id) ON DELETE CASCADE
                ) WITHOUT ROWID""",
                """CREATE TABLE withdrawal (
                    generation INTEGER NOT NULL,
                    sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
                    source_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    time TEXT NOT NULL,
                    PRIMARY KEY (generation, sha256, source_id),
                    FOREIGN KEY (generation, source_id) REFERENCES source_revision(generation, source_id) ON DELETE CASCADE
                ) WITHOUT ROWID""",
                """CREATE TABLE active (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    generation INTEGER NOT NULL REFERENCES generation(id)
                )""",
            ),
        )

        /** Opens (creating or migrating) the store and deletes generations released before it was last closed. */
        fun open(context: Context, file: File): EvidenceStore =
            EvidenceStore(file, Helper(context, file)).apply {
                try {
                    collect()
                } catch (failure: Exception) {
                    close()
                    throw failure
                }
            }
    }
}

/**
 * Reads one generation, which stays readable until [close]. Lookups use bound parameters and the
 * (generation, sha256) primary key.
 */
class EvidenceReader internal constructor(
    private val store: EvidenceStore,
    private val helper: EvidenceStore.Helper,
    val generation: Generation,
) : Closeable {
    private val closed = AtomicBoolean(false)

    /** The sources that list [sha256] in this generation, by source ID. */
    fun lookup(sha256: String): List<String> =
        query(EvidenceStore.LOOKUP_SQL, sha256) { it.getString(0) }

    /** Withdrawals recorded in this generation for [sha256]. */
    fun withdrawals(sha256: String): List<Withdrawal> =
        query(WITHDRAWALS_SQL, sha256) { Withdrawal(it.getString(0), sha256, it.getString(1), it.getString(2), it.getString(3)) }

    private fun <T> query(sql: String, sha256: String, row: (Cursor) -> T): List<T> {
        check(!closed.get()) { "Reader closed" }
        return helper.readableDatabase.rawQuery(sql, arrayOf(generation.generation.toString(), sha256))
            .use { cursor -> buildList { while (cursor.moveToNext()) add(row(cursor)) } }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) store.release(generation.generation)
    }

    private companion object {
        const val WITHDRAWALS_SQL =
            "SELECT source_id, reason, reviewer, time FROM withdrawal WHERE generation = ? AND sha256 = ? ORDER BY source_id"
    }
}
