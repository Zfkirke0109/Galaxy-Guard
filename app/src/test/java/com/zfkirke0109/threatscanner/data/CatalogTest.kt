package com.zfkirke0109.threatscanner.data

import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** catalog.json, as publisher/release/build_catalog.py writes it. Parsing checks its shape; the importer its values. */
@RunWith(RobolectricTestRunner::class)
class CatalogTest {
    private val seed = File(System.getProperty("user.dir")!!).resolveSibling("seed").resolve("catalog.json").readBytes()

    @Test
    fun theBundledSeedCatalogDescribesGenerationOne() {
        val catalog = Catalog.parse(seed)
        assertEquals(sha256(seed), catalog.digest)
        assertEquals("77b05988d4a5b7e360a5be667c6083c391698fba900b1fa130ca2deea32dffad", catalog.digest)
        assertEquals(listOf<Any>(1, 1L, 1), listOf(catalog.schema, catalog.generation, catalog.minReader))
        assertEquals("2026-10-20T19:19:33Z", catalog.dataAsOf)
        assertEquals(emptyList<Withdrawal>(), catalog.withdrawals)
        assertEquals(listOf(Catalog.Entry(ECHAP, "echap.sha256")), catalog.sources)
    }

    @Test
    fun aCatalogBecomesTheSnapshotItDescribes() {
        val catalog = Catalog.parse(seed)
        val snapshot = catalog.snapshot { entry -> ByteArrayInputStream(entry.target.toByteArray()) }
        assertEquals(listOf<Any>(1L, 1, 1), listOf(snapshot.generation, snapshot.schema, snapshot.minReader))
        assertEquals(catalog.digest, snapshot.digest)
        assertEquals(catalog.dataAsOf, snapshot.dataAsOf)
        assertEquals(listOf(ECHAP), snapshot.sources.map { it.source })
        assertEquals("echap.sha256", snapshot.sources.single().records().readBytes().decodeToString())
    }

    @Test
    fun unknownFieldsAreIgnored() {
        // A field old readers may ignore keeps min_reader; one they must not ignore raises it.
        val json = JSONObject(seed.decodeToString())
        json.put("category_policy", JSONObject().put("echap", "review"))
        json.getJSONArray("sources").getJSONObject(0).put("note", "added later")
        assertEquals(listOf(Catalog.Entry(ECHAP, "echap.sha256")), Catalog.parse(json.toString().toByteArray()).sources)
    }

    @Test
    fun aNewerSchemaOrReaderIsUnsupportedNotMalformed() {
        for ((field, value) in listOf("schema" to 2, "min_reader" to 2)) {
            val json = JSONObject().put("schema", 1).put("min_reader", 1).put(field, value).put("anything", "else")
            assertRefused(field, RejectReason.UNSUPPORTED, json.toString().toByteArray())
        }
    }

    @Test
    fun aMalformedCatalogIsRefused() {
        val withdrawal = JSONObject().put("source", "echap").put("sha256", "a".repeat(64)).put("reason", "r")
            .put("reviewer", "v").put("time", "2026-12-01T00:00:00Z")
        val cases = mapOf<String, (JSONObject) -> Unit>(
            "generation as text" to { it.put("generation", "1") },
            "fractional generation" to { it.put("generation", 1.5) },
            "huge generation" to { it.put("generation", 1e30) },
            "schema as text" to { it.put("schema", "1") },
            "no data date" to { it.remove("data_as_of") },
            "sources not a list" to { it.put("sources", JSONObject()) },
            "source not an object" to { it.put("sources", JSONArray().put("echap")) },
            "count as text" to { source(it).put("count", "3228") },
            "fractional count" to { source(it).put("count", 3228.5) },
            "no license" to { source(it).remove("license") },
            "attribution not text" to { source(it).put("attribution", JSONArray()) },
            "nested target" to { source(it).put("target", "dir/echap.sha256") },
            "catalog as a target" to { source(it).put("target", "catalog.json") },
            "shared target" to { it.getJSONArray("sources").put(JSONObject(source(it).toString()).put("id", "other")) },
            "withdrawals not a list" to { it.put("withdrawals", "none") },
            "withdrawal without reviewer" to { it.put("withdrawals", JSONArray().put(JSONObject(withdrawal.toString()).apply { remove("reviewer") })) },
        )
        for ((name, change) in cases) {
            val json = JSONObject(seed.decodeToString()).also(change)
            assertRefused(name, RejectReason.INVALID_CATALOG, json.toString().toByteArray())
        }
        assertRefused("not JSON", RejectReason.INVALID_CATALOG, "catalog".toByteArray())
        assertRefused("a list", RejectReason.INVALID_CATALOG, "[]".toByteArray())
        // "É" is C3 89 in UTF-8; FF never occurs in UTF-8.
        assertRefused("not UTF-8", RejectReason.INVALID_CATALOG, seed.copyOf().also { it[it.indexOf(0xC3.toByte())] = 0xFF.toByte() })
        // A valid withdrawal still parses.
        val withWithdrawal = JSONObject(seed.decodeToString()).put("withdrawals", JSONArray().put(withdrawal))
        assertEquals(1, Catalog.parse(withWithdrawal.toString().toByteArray()).withdrawals.size)
    }

    /** JSONObject reads what is nested by recursion, so a catalog of brackets would use up the thread's stack. */
    @Test
    fun aCatalogOfNestedBracketsIsRefused() {
        for (bracket in listOf("[", "{\"a\":")) {
            assertRefused(bracket, RejectReason.INVALID_CATALOG, ("{\"note\":" + bracket.repeat(500_000)).toByteArray())
        }
    }

    private fun source(json: JSONObject) = json.getJSONArray("sources").getJSONObject(0)

    private fun assertRefused(name: String, reason: RejectReason, bytes: ByteArray) {
        val refused = assertThrows(name, Catalog.Refused::class.java) { Catalog.parse(bytes) }
        assertEquals(name, reason, refused.reason)
    }

    private companion object {
        val ECHAP = SourceRevision(
            id = "echap",
            revision = "426156175adc84af7fbdd41486c046f9ecb40436",
            sourceDate = "2026-10-20T19:19:33Z",
            count = 3228,
            canonicalSha256 = "3544e17a80e5a7b8e8432ddcd3f6eb5b2fa1830bd045fcf7f93e1cfbf14224c7",
            inputSha256 = "15012b7c5746d90d3bcf49638569dc01eba5faff00ec64c7c803cbc79a54352f",
            license = "CC-BY-4.0",
            attribution = "Julien Voisin and Tek for Échap, and repository contributors",
            upstream = "https://github.com/AssoEchap/stalkerware-indicators/blob/426156175adc84af7fbdd41486c046f9ecb40436/samples.csv",
            transformation = "Retained only the whole-file SHA256 column. Lowercased, deduplicated and sorted.",
            scope = "Exact whole-file SHA-256 values of Android surveillance (stalkerware) apps",
            independenceGroup = "echap",
        )

        fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    }
}
