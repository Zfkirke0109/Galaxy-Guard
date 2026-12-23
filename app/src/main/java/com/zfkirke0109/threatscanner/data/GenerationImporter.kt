package com.zfkirke0109.threatscanner.data

import android.annotation.SuppressLint
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteFullException
import java.io.BufferedInputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.format.DateTimeParseException

/** One source in a generation: its catalog entry and its canonical list of lowercase SHA-256 digests, one per line. */
class SourceSnapshot(val source: SourceRevision, val records: () -> InputStream)

/** A reviewer's withdrawal of one digest from one source, as the publisher records it. */
data class Withdrawal(val source: String, val sha256: String, val reason: String, val reviewer: String, val time: String)

/**
 * A generation as authenticated metadata describes it; [digest] identifies that metadata. [dataAsOf] is when the
 * publisher last confirmed the data current, never earlier than any source's date.
 */
class GenerationSnapshot(
    val generation: Long,
    val digest: String,
    val schema: Int,
    val minReader: Int,
    val dataAsOf: String,
    val sources: List<SourceSnapshot>,
    val withdrawals: List<Withdrawal> = emptyList(),
)

/** Content that can never activate. Retrying the same content gives the same answer. */
enum class RejectReason {
    UNSUPPORTED, INVALID_METADATA, STALE, CONFLICT, INVALID_RECORD, COUNT_MISMATCH, DIGEST_MISMATCH,

    /** A source lists a digest that the same generation withdraws from it. */
    WITHDRAWN_LISTED,

    /** catalog.json is not a catalog this reader can parse. */
    INVALID_CATALOG,

    /** The repository's signed metadata or a target did not verify. */
    VERIFICATION_FAILED,

    /** The repository's signed metadata has expired: it stopped being re-signed, or it is being replayed. */
    METADATA_EXPIRED,

    /** The catalog names a target the signed metadata does not list. */
    NOT_LISTED,

    /** The generation is larger than this reader downloads. */
    TOO_LARGE,
}

/** Conditions that may clear: the same content can be retried later. */
enum class DeferReason {
    LOW_SPACE, READ_FAILED,

    /** The repository could not be reached or did not answer in time. */
    TRANSPORT,

    /** The device clock reads earlier than a time already verified; it may be corrected. */
    CLOCK,

    /** The repository published a new generation during the update. */
    REPOSITORY_CHANGED,

    /** The update client failed internally. */
    UNAVAILABLE,
}

sealed interface ImportResult {
    data class Activated(val generation: Long) : ImportResult
    data object AlreadyCurrent : ImportResult
    data class Deferred(val reason: DeferReason) : ImportResult
    data class Rejected(val reason: RejectReason) : ImportResult
}

/**
 * Imports a generation and activates it in one transaction. Metadata is checked before any record is read;
 * records are checked as they stream in. Any refusal or interruption rolls the transaction back, so the
 * previously active generation stays active.
 */
class GenerationImporter(
    private val store: EvidenceStore,
    private val usableSpace: () -> Long = { freeNow(store) },
) {
    fun import(snapshot: GenerationSnapshot): ImportResult {
        check(snapshot)?.let { return ImportResult.Rejected(it) }
        val result = try {
            store.write { db -> importIn(db, snapshot) }
        } catch (refused: Refused) {
            refused.result
        } catch (_: SQLiteFullException) {
            ImportResult.Deferred(DeferReason.LOW_SPACE)
        } catch (_: IOException) {
            ImportResult.Deferred(DeferReason.READ_FAILED)
        }
        // The new generation is committed. Retired generations go now unless a reader holds them; if this
        // fails, the next import or open collects them.
        if (result is ImportResult.Activated) store.collect()
        return result
    }

    /** The first problem with [snapshot]'s metadata alone, or null. Nothing is read or written. */
    fun validate(snapshot: GenerationSnapshot): RejectReason? = check(snapshot)

    /**
     * What [import] would answer before reading any record, or null when it would read them: invalid metadata,
     * the active generation itself, an older or conflicting one, or too little space. A caller can then skip
     * downloading records that would not be used.
     */
    fun precheck(snapshot: GenerationSnapshot): ImportResult? {
        check(snapshot)?.let { return ImportResult.Rejected(it) }
        // A transaction that changes nothing, so the answer is consistent with any import running alongside.
        return store.write { db -> admit(db, snapshot) }
    }

    private fun importIn(db: SQLiteDatabase, snapshot: GenerationSnapshot): ImportResult =
        admit(db, snapshot) ?: insert(db, snapshot)

    /** The answer from the active generation and free space alone, or null when the records should be read. */
    private fun admit(db: SQLiteDatabase, snapshot: GenerationSnapshot): ImportResult? {
        val generation = snapshot.generation
        db.rawQuery(ACTIVE_SQL, null).use { active ->
            if (active.moveToFirst()) {
                val current = active.getLong(0)
                if (generation < current) return ImportResult.Rejected(RejectReason.STALE)
                if (generation == current) {
                    return if (active.getString(1) == snapshot.digest) ImportResult.AlreadyCurrent
                    else ImportResult.Rejected(RejectReason.CONFLICT)
                }
            }
        }
        val needed = RESERVE_BYTES + snapshot.sources.sumOf { it.source.count.toLong() } * BYTES_PER_RECORD
        return if (usableSpace() < needed) ImportResult.Deferred(DeferReason.LOW_SPACE) else null
    }

    private fun insert(db: SQLiteDatabase, snapshot: GenerationSnapshot): ImportResult {
        val generation = snapshot.generation
        db.execSQL(
            "INSERT INTO generation(id, digest, data_schema, min_reader, data_as_of) VALUES (?, ?, ?, ?, ?)",
            arrayOf<Any>(generation, snapshot.digest, snapshot.schema, snapshot.minReader, snapshot.dataAsOf),
        )
        db.compileStatement("INSERT INTO artifact_evidence(generation, sha256, source_id) VALUES (?, ?, ?)").use { insert ->
            for (snapshotSource in snapshot.sources) {
                val source = snapshotSource.source
                db.execSQL(
                    "INSERT INTO source_revision(generation, source_id, revision, source_date, record_count, " +
                        "canonical_sha256, input_sha256, license, attribution, upstream, transformation, scope, " +
                        "independence_group) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    arrayOf<Any>(
                        generation, source.id, source.revision, source.sourceDate, source.count, source.canonicalSha256,
                        source.inputSha256, source.license, source.attribution, source.upstream, source.transformation,
                        source.scope, source.independenceGroup,
                    ),
                )
                val withdrawn = snapshot.withdrawals.filter { it.source == source.id }.mapTo(HashSet()) { it.sha256 }
                CanonicalRecords(snapshotSource.records()).use { records ->
                    while (true) {
                        val sha256 = records.next() ?: break
                        if (records.count > source.count) throw Refused(RejectReason.COUNT_MISMATCH)
                        if (sha256 in withdrawn) throw Refused(RejectReason.WITHDRAWN_LISTED)
                        insert.bindLong(1, generation)
                        insert.bindString(2, sha256)
                        insert.bindString(3, source.id)
                        insert.executeInsert()
                    }
                    if (records.count != source.count) throw Refused(RejectReason.COUNT_MISMATCH)
                    if (records.sha256() != source.canonicalSha256) throw Refused(RejectReason.DIGEST_MISMATCH)
                }
            }
        }
        for (w in snapshot.withdrawals) {
            db.execSQL(
                "INSERT INTO withdrawal(generation, sha256, source_id, reason, reviewer, time) VALUES (?, ?, ?, ?, ?, ?)",
                arrayOf<Any>(generation, w.sha256, w.source, w.reason, w.reviewer, w.time),
            )
        }
        db.execSQL("INSERT OR REPLACE INTO active(id, generation) VALUES (1, ?)", arrayOf<Any>(generation))
        return ImportResult.Activated(generation)
    }

    /** Thrown inside the transaction so it rolls back. */
    private class Refused(reason: RejectReason) : Exception(reason.name) {
        val result = ImportResult.Rejected(reason)
    }

    /**
     * Streams a canonical list: exactly 64 lowercase hex characters and a newline per record, strictly
     * increasing. Any other byte sequence is an invalid record, never a read failure.
     */
    private class CanonicalRecords(input: InputStream) : Closeable {
        private val stream = DataInputStream(BufferedInputStream(input, 1 shl 16))
        private val digest = MessageDigest.getInstance("SHA-256")
        private val record = ByteArray(RECORD_BYTES)
        private var previous: String? = null
        var count = 0
            private set

        /** The next digest, or null at the end of the list. */
        fun next(): String? {
            val first = stream.read()
            if (first < 0) return null
            record[0] = first.toByte()
            try {
                stream.readFully(record, 1, RECORD_BYTES - 1)
            } catch (_: EOFException) {
                throw Refused(RejectReason.INVALID_RECORD)
            }
            if (record[RECORD_BYTES - 1] != NEWLINE) throw Refused(RejectReason.INVALID_RECORD)
            for (i in 0 until RECORD_BYTES - 1) {
                val c = record[i].toInt()
                if (c !in '0'.code..'9'.code && c !in 'a'.code..'f'.code) throw Refused(RejectReason.INVALID_RECORD)
            }
            val value = String(record, 0, RECORD_BYTES - 1, Charsets.US_ASCII)
            previous?.let { if (value <= it) throw Refused(RejectReason.INVALID_RECORD) }
            previous = value
            digest.update(record)
            count++
            return value
        }

        fun sha256(): String = digest.digest().joinToString("") { "%02x".format(it) }

        override fun close() = stream.close()
    }

    companion object {
        /** Free space an import must leave on the volume. */
        const val RESERVE_BYTES = 32L shl 20

        /** A generous per-record estimate of database, index and write-ahead log growth. */
        const val BYTES_PER_RECORD = 256L

        /** The catalog data schema and reader version this app understands. */
        const val DATA_SCHEMA = 1
        const val READER_VERSION = 1

        const val MAX_SOURCES = 16
        const val MAX_RECORDS = 200_000

        private const val RECORD_BYTES = 65
        private const val NEWLINE = '\n'.code.toByte()
        private val HEX64 = Regex("[0-9a-f]{64}")
        private val SOURCE_ID = Regex("[a-z0-9][a-z0-9._-]{0,63}")
        private val REVISION = Regex("[!-~]{1,128}")
        private val TEXT = Regex("[^\\p{Cntrl}]{1,512}")
        private val LICENSE = Regex("[A-Za-z0-9.+-]{1,64}")
        private val HTTPS = Regex("https://[!-~]{1,504}")
        private val UTC_TIME = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

        /**
         * What is free on the database's volume now. Lint suggests `StorageManager.getAllocatableBytes`, which also counts
         * what Android could free by clearing other apps' caches: deliberately not used. Android clears them itself long
         * before as little as [RESERVE_BYTES] is left, and an update can wait: the active generation stays in use.
         */
        @SuppressLint("UsableSpace")
        private fun freeNow(store: EvidenceStore): Long = store.file.absoluteFile.parentFile?.usableSpace ?: 0L

        private const val ACTIVE_SQL =
            "SELECT a.generation, g.digest FROM active a JOIN generation g ON g.id = a.generation WHERE a.id = 1"

        /** The first problem with the metadata alone, or null. No record is read. */
        private fun check(snapshot: GenerationSnapshot): RejectReason? {
            if (snapshot.schema != DATA_SCHEMA || snapshot.minReader > READER_VERSION) return RejectReason.UNSUPPORTED
            val sources = snapshot.sources.map { it.source }
            // UTC times share one fixed-width form, so they compare as text.
            val valid = snapshot.generation >= 1 && HEX64.matches(snapshot.digest) && utc(snapshot.dataAsOf) &&
                sources.size in 1..MAX_SOURCES && sources.map { it.id }.toSet().size == sources.size &&
                sources.all { source -> valid(source) && source.sourceDate <= snapshot.dataAsOf }
            val ids = sources.mapTo(HashSet()) { it.id }
            val withdrawals = snapshot.withdrawals
            val validWithdrawals = withdrawals.size <= MAX_RECORDS &&
                withdrawals.mapTo(HashSet()) { it.source to it.sha256 }.size == withdrawals.size &&
                withdrawals.all { w ->
                    w.source in ids && HEX64.matches(w.sha256) && text(w.reason) && text(w.reviewer) && utc(w.time)
                }
            return if (valid && validWithdrawals) null else RejectReason.INVALID_METADATA
        }

        private fun valid(source: SourceRevision): Boolean = with(source) {
            SOURCE_ID.matches(id) && REVISION.matches(revision) && utc(sourceDate) && count in 1..MAX_RECORDS &&
                HEX64.matches(canonicalSha256) && HEX64.matches(inputSha256) && LICENSE.matches(license) &&
                text(attribution) && HTTPS.matches(upstream) && text(transformation) && text(scope) &&
                SOURCE_ID.matches(independenceGroup)
        }

        /** 1 to 512 characters, no control characters, not only white space. */
        private fun text(value: String): Boolean = TEXT.matches(value) && value.isNotBlank()

        private fun utc(text: String): Boolean =
            UTC_TIME.matches(text) && try {
                Instant.parse(text)
                true
            } catch (_: DateTimeParseException) {
                false
            }
    }
}
