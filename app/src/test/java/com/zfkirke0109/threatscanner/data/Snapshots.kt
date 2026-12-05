package com.zfkirke0109.threatscanner.data

import android.database.sqlite.SQLiteDatabase
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest

/** Builders for synthetic generations. Every digest here is the SHA-256 of a short label, not of a sample. */
internal object Snapshots {
    const val DATE = "2026-11-30T00:00:00Z"
    const val FIRST_SEED = "00028565c848d277e82cae6a06212bd2bb30f25ab6b5e34f8e5af60e175cfe56"

    fun sha256(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }

    /** A synthetic, harmless digest: the SHA-256 of a short label. */
    fun digest(i: Int) = sha256("synthetic record $i")

    /** The canonical form: sorted digests, each followed by a newline. */
    fun canonical(vararg hashes: String) = hashes.sorted().joinToString("") { it + "\n" }

    /** A synthetic source's catalog entry. */
    fun revision(
        id: String,
        count: Int,
        canonicalSha256: String,
        revision: String = "rev-$id",
        sourceDate: String = DATE,
    ) = SourceRevision(
        id, revision, sourceDate, count, canonicalSha256, inputSha256 = sha256("input $id"), license = "CC0-1.0",
        attribution = "Synthetic $id authors", upstream = "https://example.invalid/$id",
        transformation = "Synthetic test records.", scope = "Synthetic test digests", independenceGroup = id,
    )

    fun source(
        id: String,
        text: String,
        count: Int = text.count { it == '\n' },
        canonicalSha256: String = sha256(text),
        revision: String = "rev-$id",
        sourceDate: String = DATE,
    ) = SourceSnapshot(revision(id, count, canonicalSha256, revision, sourceDate)) { ByteArrayInputStream(text.toByteArray()) }

    /** The same records under a changed catalog entry. */
    fun SourceSnapshot.with(change: SourceRevision.() -> SourceRevision) = SourceSnapshot(source.change(), records)

    fun generation(
        n: Long,
        vararg sources: SourceSnapshot,
        digest: String = sha256("manifest $n"),
        schema: Int = 1,
        minReader: Int = 1,
        withdrawals: List<Withdrawal> = emptyList(),
        dataAsOf: String = sources.maxOfOrNull { it.source.sourceDate } ?: DATE,
    ) = GenerationSnapshot(n, digest, schema, minReader, dataAsOf, sources.toList(), withdrawals)

    /** Reads one column of a query against a closed or idle database file. */
    fun rows(db: File, sql: String): List<String> =
        SQLiteDatabase.openDatabase(db.path, null, SQLiteDatabase.OPEN_READONLY).use { database ->
            database.rawQuery(sql, null).use { cursor -> buildList { while (cursor.moveToNext()) add(cursor.getString(0)) } }
        }
}
