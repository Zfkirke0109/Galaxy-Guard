package com.zfkirke0109.threatscanner.updates

import android.content.Context
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.GenerationImporter
import com.zfkirke0109.threatscanner.data.RejectReason
import com.zfkirke0109.threatscanner.data.Snapshots.DATE
import com.zfkirke0109.threatscanner.data.Snapshots.canonical
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.Snapshots.sha256
import java.io.File
import java.time.Instant
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * The update flow against an in-memory signed repository: what is downloaded, in which order, and what the
 * store ends up with. The real TUF client is exercised in SignedUpdateRoundTripTest.
 */
@RunWith(RobolectricTestRunner::class)
class UpdateRepositoryTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var store: EvidenceStore

    @Before
    fun openStore() {
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
    }

    @After
    fun close() = store.close()

    @Test
    fun aNewGenerationActivatesFromTheVerifiedBytes() {
        val repository = Repository(bundle(2, digest(1), digest(2)))
        assertEquals(UpdateResult.Activated(2, DATE, UNTIL), UpdateRepository(store, repository).update())
        assertEquals(listOf(CATALOG, listOf("catalog.json", "alpha.sha256")), repository.calls)
        assertEquals(DATE, store.active()!!.dataAsOf)
        store.pin().use { assertEquals(listOf("alpha"), it.lookup(digest(1))) }
    }

    @Test
    fun theActiveGenerationIsNotDownloadedAgain() {
        val repository = Repository(seed())
        assertEquals(UpdateResult.AlreadyCurrent(1, SEED_DATE, UNTIL), UpdateRepository(store, repository).update())
        assertEquals(listOf(CATALOG), repository.calls)
    }

    @Test
    fun anOlderOrConflictingGenerationIsRefusedBeforeItsRecords() {
        UpdateRepository(store, Repository(bundle(2, digest(1)))).update()
        for ((files, reason) in listOf(seed() to RejectReason.STALE, bundle(2, digest(2)) to RejectReason.CONFLICT)) {
            val repository = Repository(files)
            assertEquals(UpdateResult.Rejected(reason), UpdateRepository(store, repository).update())
            assertEquals(listOf(CATALOG), repository.calls)
        }
        assertEquals(2L, store.active()!!.generation)
    }

    @Test
    fun aCatalogThatChangedBetweenRefreshesIsReadAgain() {
        val repository = Repository(bundle(2, digest(1)), bundle(3, digest(2)), bundle(3, digest(2)))
        assertEquals(UpdateResult.Activated(3, DATE, UNTIL), UpdateRepository(store, repository).update())
        assertEquals(4, repository.calls.size)
        store.pin().use { assertEquals(listOf("alpha"), it.lookup(digest(2))) }
    }

    @Test
    fun aCatalogThatKeepsChangingIsDeferred() {
        val repository = Repository(bundle(2, digest(1)), bundle(3, digest(1)), bundle(4, digest(1)), bundle(5, digest(1)))
        val result = UpdateRepository(store, repository).update()
        assertEquals(UpdateResult.Deferred(DeferReason.REPOSITORY_CHANGED), result)
        assertEquals(4, repository.calls.size)
        assertEquals(1L, store.active()!!.generation)
    }

    @Test
    fun metadataIsCheckedBeforeRecordsAreDownloaded() {
        val cases = listOf(
            Triple("license", bundle(2, digest(1)) { it.put("license", "CC0 1.0") }, RejectReason.INVALID_METADATA),
            Triple("not JSON", mapOf("catalog.json" to "catalog".toByteArray()), RejectReason.INVALID_CATALOG),
            Triple("newer reader", bundle(2, digest(1)).withCatalog { it.put("min_reader", 2) }, RejectReason.UNSUPPORTED),
        )
        for ((name, files, reason) in cases) {
            val repository = Repository(files)
            assertEquals(name, UpdateResult.Rejected(reason), UpdateRepository(store, repository).update())
            assertEquals(name, listOf(CATALOG), repository.calls)
        }
        assertEquals(1L, store.active()!!.generation)
    }

    @Test
    fun aGenerationLargerThanTheReaderAllowsIsNotDownloaded() {
        // Three sources of 200,000 records are 39 MB of records, over the 32 MiB a reader-1 client holds.
        val sources = JSONArray()
        for (id in listOf("alpha", "beta", "gamma")) {
            sources.put(source(id, 200_000, sha256("list $id")))
        }
        val repository = Repository(mapOf("catalog.json" to catalog(2, sources).toString().toByteArray()))
        assertEquals(UpdateResult.Rejected(RejectReason.TOO_LARGE), UpdateRepository(store, repository).update())
        assertEquals(listOf(CATALOG), repository.calls)
    }

    @Test
    fun lowSpaceDefersBeforeTheRecordsAreDownloaded() {
        val repository = Repository(bundle(2, digest(1)))
        val full = GenerationImporter(store) { 0L }
        assertEquals(UpdateResult.Deferred(DeferReason.LOW_SPACE), UpdateRepository(store, repository, full).update())
        assertEquals(listOf(CATALOG), repository.calls)
    }

    @Test
    fun recordsMustMatchTheirCatalog() {
        val files = bundle(2, digest(1), digest(2)).toMutableMap()
        files["alpha.sha256"] = canonical(digest(1), digest(3)).toByteArray()
        assertEquals(UpdateResult.Rejected(RejectReason.DIGEST_MISMATCH), UpdateRepository(store, Repository(files)).update())
        assertEquals(1L, store.active()!!.generation)
    }

    @Test
    fun aFailedRefreshIsReportedAsItIs() {
        for (failure in listOf(UpdateResult.Deferred(DeferReason.TRANSPORT), UpdateResult.Rejected(RejectReason.VERIFICATION_FAILED))) {
            val repository = object : TrustedRepository {
                override fun fetch(names: List<String>, maxBytes: Long) = throw TrustedRepository.Refused(failure)
            }
            assertEquals(failure, UpdateRepository(store, repository).update())
        }
        assertEquals(1L, store.active()!!.generation)
    }

    /** Serves [refreshes] in turn, one per call, the last one from then on. Every name must be listed. */
    private class Repository(private vararg val refreshes: Map<String, ByteArray>) : TrustedRepository {
        val calls = mutableListOf<List<String>>()

        override fun fetch(names: List<String>, maxBytes: Long): TrustedRepository.Verified {
            val files = refreshes[minOf(calls.size, refreshes.size - 1)]
            calls += names
            val targets = names.map { name ->
                val bytes = files[name] ?: throw TrustedRepository.Refused(UpdateResult.Rejected(RejectReason.NOT_LISTED))
                if (bytes.size > maxBytes) throw TrustedRepository.Refused(UpdateResult.Rejected(RejectReason.TOO_LARGE))
                bytes
            }
            return TrustedRepository.Verified(targets, UNTIL)
        }
    }

    private companion object {
        val UNTIL: Instant = Instant.parse("2099-12-31T00:00:00Z")
        val CATALOG = listOf("catalog.json")
        const val SEED_DATE = "2026-10-20T19:19:33Z"

        fun seed(): Map<String, ByteArray> {
            val seed = File(System.getProperty("user.dir")!!).resolveSibling("seed")
            return mapOf("catalog.json" to seed.resolve("catalog.json").readBytes(), "echap.sha256" to seed.resolve("echap.sha256").readBytes())
        }

        fun source(id: String, count: Int, canonicalSha256: String): JSONObject = JSONObject()
            .put("id", id).put("revision", "rev-$id").put("source_date", DATE).put("input_sha256", sha256("input $id"))
            .put("count", count).put("canonical_sha256", canonicalSha256).put("target", "$id.sha256")
            .put("license", "CC0-1.0").put("attribution", "Synthetic $id authors").put("upstream", "https://example.invalid/$id")
            .put("transformation", "Synthetic test records.").put("scope", "Synthetic test digests").put("independence_group", id)

        fun catalog(generation: Long, sources: JSONArray): JSONObject = JSONObject()
            .put("schema", 1).put("generation", generation).put("min_reader", 1).put("data_as_of", DATE)
            .put("sources", sources).put("withdrawals", JSONArray())

        /** A one-source generation of synthetic digests; [change] edits the source's catalog entry. */
        fun bundle(generation: Long, vararg records: String, change: (JSONObject) -> JSONObject = { it }): Map<String, ByteArray> {
            val listing = canonical(*records)
            val entry = change(source("alpha", records.size, sha256(listing)))
            return mapOf(
                "catalog.json" to catalog(generation, JSONArray().put(entry)).toString().toByteArray(),
                "alpha.sha256" to listing.toByteArray(),
            )
        }

        fun Map<String, ByteArray>.withCatalog(change: (JSONObject) -> JSONObject): Map<String, ByteArray> =
            this + ("catalog.json" to change(JSONObject(getValue("catalog.json").decodeToString())).toString().toByteArray())
    }
}
