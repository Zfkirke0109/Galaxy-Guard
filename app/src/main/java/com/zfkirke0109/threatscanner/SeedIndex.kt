package com.zfkirke0109.threatscanner

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.util.AtomicFile
import com.zfkirke0109.threatscanner.engine.DigestScanner
import org.json.JSONObject
import java.io.File
import java.io.IOException

data class SeedHit(val listed: Boolean, val revision: String, val date: String, val count: Int)

/** Only APK-bundled assets reach this reader. Network targets require the separate update protocol. */
object SeedIndex {
    private const val MAX_SEED = 64L * 1024 * 1024

    @Synchronized
    fun lookup(context: Context, digest: String): SeedHit {
        val meta = context.assets.open("provenance.json").bufferedReader().use { JSONObject(it.readText()) }
        check(meta.getInt("schema") == 1)
        val expected = meta.getString("sqlite_sha256")
        check(expected.matches(Regex("[0-9a-f]{64}")))
        val file = File(context.noBackupFilesDir, "echap-" + expected + ".sqlite")
        val cache = AtomicFile(file)
        if (!verified(cache, expected)) {
            val out = cache.startWrite()
            try {
                context.assets.open("indicators.sqlite").use { source ->
                    val buffer = ByteArray(65536)
                    var total = 0L
                    while (true) {
                        val n = source.read(buffer)
                        if (n < 0) break
                        total += n
                        if (n == 0 || total > MAX_SEED) throw IOException("Invalid bundled seed size")
                        out.write(buffer, 0, n)
                    }
                }
                cache.finishWrite(out)
            } catch (ex: Exception) {
                cache.failWrite(out)
                throw ex
            }
            check(verified(cache, expected))
        }
        val flags = SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS
        val found = SQLiteDatabase.openDatabase(file.path, null, flags).use { db ->
            check(db.version == 1)
            db.rawQuery("SELECT 1 FROM artifact_hash WHERE sha256=? AND source_id='echap' AND assessment='listed'",
                arrayOf(digest)).use { it.moveToFirst() }
        }
        return SeedHit(found, meta.getString("revision"), meta.getString("source_commit_utc"), meta.getInt("unique_hashes"))
    }

    private fun verified(file: AtomicFile, expected: String): Boolean =
        try {
            file.openRead().use { DigestScanner.hash(it, MAX_SEED) { false } } == expected
        } catch (_: IOException) {
            false
        }
}
