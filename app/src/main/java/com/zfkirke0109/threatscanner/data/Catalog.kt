package com.zfkirke0109.threatscanner.data

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * A generation's catalog.json, as publisher/release/build_catalog.py writes it: what the generation holds and
 * which target holds each source's canonical list. Parsing checks the shape: the type of every field this reader
 * uses, and flat, distinct target names. [GenerationImporter] checks the values. Fields this reader does not know
 * are ignored; the publisher raises min_reader for any change an older reader must not ignore. Every value is
 * source data, never instructions.
 */
class Catalog private constructor(
    /** SHA-256 of the catalog bytes, the generation's identity. */
    val digest: String,
    val schema: Int,
    val generation: Long,
    val minReader: Int,
    val dataAsOf: String,
    val sources: List<Entry>,
    val withdrawals: List<Withdrawal>,
) {
    /** One source and the target that holds its canonical list. */
    data class Entry(val source: SourceRevision, val target: String)

    /** The generation this catalog describes, reading each source's records through [records]. */
    fun snapshot(records: (Entry) -> InputStream) = GenerationSnapshot(
        generation, digest, schema, minReader, dataAsOf,
        sources.map { entry -> SourceSnapshot(entry.source) { records(entry) } }, withdrawals,
    )

    /** A catalog this reader cannot use: UNSUPPORTED for a newer schema or reader, otherwise INVALID_CATALOG. */
    class Refused(val reason: RejectReason) : Exception(reason.name)

    companion object {
        const val NAME = "catalog.json"
        private val TARGET = Regex("[a-z0-9][a-z0-9._-]{0,127}")

        fun parse(bytes: ByteArray): Catalog {
            val json = try {
                JSONObject(utf8(bytes))
            } catch (_: JSONException) {
                throw invalid()
            } catch (_: StackOverflowError) {
                // JSONObject reads what is nested by recursion. A catalog nests three levels.
                throw invalid()
            }
            // The format version comes first: a newer catalog is unsupported, whatever else it holds.
            val schema = json.int("schema")
            val minReader = json.int("min_reader")
            if (schema != GenerationImporter.DATA_SCHEMA || minReader > GenerationImporter.READER_VERSION) {
                throw Refused(RejectReason.UNSUPPORTED)
            }
            val sources = json.objects("sources").map { s ->
                val source = SourceRevision(
                    id = s.text("id"), revision = s.text("revision"), sourceDate = s.text("source_date"),
                    count = s.int("count"), canonicalSha256 = s.text("canonical_sha256"),
                    inputSha256 = s.text("input_sha256"), license = s.text("license"), attribution = s.text("attribution"),
                    upstream = s.text("upstream"), transformation = s.text("transformation"), scope = s.text("scope"),
                    independenceGroup = s.text("independence_group"),
                )
                Entry(source, s.text("target"))
            }
            val targets = sources.map { it.target }
            if (targets.any { !TARGET.matches(it) || it == NAME } || targets.toSet().size != targets.size) throw invalid()
            val withdrawals = json.objects("withdrawals").map { w ->
                Withdrawal(w.text("source"), w.text("sha256"), w.text("reason"), w.text("reviewer"), w.text("time"))
            }
            return Catalog(sha256(bytes), schema, json.long("generation"), minReader, json.text("data_as_of"), sources, withdrawals)
        }

        private fun invalid() = Refused(RejectReason.INVALID_CATALOG)

        private fun utf8(bytes: ByteArray): String = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            throw invalid()
        }

        // org.json converts on request ("1" to 1, 1.5 to 1). These accept only a value that already has the type.
        private fun JSONObject.text(name: String): String = opt(name) as? String ?: throw invalid()

        private fun JSONObject.int(name: String): Int = opt(name) as? Int ?: throw invalid()

        private fun JSONObject.long(name: String): Long = when (val value = opt(name)) {
            is Int -> value.toLong()
            is Long -> value
            else -> throw invalid()
        }

        private fun JSONObject.objects(name: String): List<JSONObject> {
            val array = opt(name) as? JSONArray ?: throw invalid()
            return List(array.length()) { i -> array.opt(i) as? JSONObject ?: throw invalid() }
        }

        private fun sha256(bytes: ByteArray) =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    }
}
