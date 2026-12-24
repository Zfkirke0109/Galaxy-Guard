package com.zfkirke0109.threatscanner.updates

import android.content.Context
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ReportText
import com.zfkirke0109.threatscanner.data.BundledRules
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.RejectReason
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.StoreLookup
import com.zfkirke0109.threatscanner.data.Withdrawal
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.policy.Decision
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.update.TufBridge
import java.io.File
import java.io.IOException
import java.time.Instant
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 06: the signed feed fixtures from publisher/release/sign_feed.py, served over local HTTPS, through the
 * tough bridge and into the evidence store. One datastore and one store are kept across the steps, as on a
 * phone across days. The fixture keys are test-only; the app ships no root or repository URL yet.
 */
@RunWith(RobolectricTestRunner::class)
class SignedUpdateRoundTripTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private val server = LocalHttps()
    private lateinit var store: EvidenceStore
    private lateinit var datastore: File

    @Before
    fun openStore() {
        bridge.value
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
        datastore = tmp.newFolder("tuf")
    }

    @After
    fun close() {
        store.close()
        server.close()
    }

    @Test
    fun theFixtureFeedRunsEndToEnd() {
        val steps = JSONObject(FIXTURES.resolve("index.json").readText()).getJSONArray("steps")
        assertEquals(9, steps.length())
        val updates = UpdateRepository(store, repository())

        // a: generation 2 replaces the bundled seed.
        assertEquals(UpdateResult.Activated(2, "2026-12-01T00:00:00Z", UNTIL), step(updates, 1))
        store.pin().use { reader ->
            assertEquals(listOf("alpha"), reader.lookup(digest(1)))
            // b-tampered: the altered record file fails verification while a reader holds generation 2.
            assertEquals(UpdateResult.Rejected(RejectReason.VERIFICATION_FAILED), step(updates, 2))
            assertEquals(listOf("alpha"), reader.lookup(digest(2)))
            assertEquals(2L, store.active()!!.generation)
        }
        // b, then the same generation under newer metadata.
        assertEquals(UpdateResult.Activated(3, "2026-12-02T00:00:00Z", UNTIL), step(updates, 3))
        store.pin().use { assertEquals(listOf("alpha"), it.lookup(digest(3))) }
        assertEquals(UpdateResult.AlreadyCurrent(3, "2026-12-02T00:00:00Z", UNTIL), step(updates, 4))
        // c: generation 4 withdraws the test indicator.
        assertEquals(UpdateResult.Activated(4, "2026-12-03T00:00:00Z", UNTIL), step(updates, 5))
        store.pin().use { reader ->
            assertEquals(emptyList<String>(), reader.lookup(digest(3)))
            assertEquals(
                listOf(Withdrawal("alpha", digest(3), "Test indicator withdrawn", "fixture-reviewer", "2026-12-03T00:00:00Z")),
                reader.withdrawals(digest(3)),
            )
        }
        // Validly signed, but older than or different from the active generation.
        assertEquals(UpdateResult.Rejected(RejectReason.STALE), step(updates, 6))
        assertEquals(UpdateResult.Rejected(RejectReason.CONFLICT), step(updates, 7))
        // expired: refused, and the data date of what is active stays visible.
        assertEquals(UpdateResult.Rejected(RejectReason.METADATA_EXPIRED), step(updates, 8))
        assertEquals(4L to "2026-12-03T00:00:00Z", store.active()!!.let { it.generation to it.dataAsOf })
        // d: generation 5 under valid metadata.
        assertEquals(UpdateResult.Activated(5, "2026-12-04T00:00:00Z", UNTIL), step(updates, 9))
        assertEquals(UNTIL, TufBridge.trustedUntil(datastore.path))
    }

    @Test
    fun anInterruptedDownloadIsRetried() {
        val https = HttpsFetcher(server.baseUrl, server.sockets)
        var failures = 1
        val flaky = TufBridge.Fetcher { url, maxBytes ->
            if (url.endsWith(".alpha.sha256") && failures-- > 0) throw IOException("connection reset")
            https.fetch(url, maxBytes)
        }
        val updates = UpdateRepository(store, repository(flaky))
        server.serve(FIXTURES.resolve("step-1"))
        assertEquals(UpdateResult.Deferred(DeferReason.TRANSPORT), updates.update())
        assertEquals(1L, store.active()!!.generation)
        assertEquals(UpdateResult.Activated(2, "2026-12-01T00:00:00Z", UNTIL), updates.update())
    }

    @Test
    fun aClockBehindTheLastVerifiedTimeIsDeferred() {
        val updates = UpdateRepository(store, repository())
        assertEquals(UpdateResult.Activated(2, "2026-12-01T00:00:00Z", UNTIL), step(updates, 1))
        datastore.resolve("verified_time").writeText("\"2999-01-01T00:00:00Z\"")
        assertEquals(UpdateResult.Deferred(DeferReason.CLOCK), step(updates, 3))
        assertEquals(2L, store.active()!!.generation)
    }

    /** A check that began while the clock ran ahead, and then failed or was cut off, leaves a time that has not come yet. */
    @Test
    fun aCheckWhileTheClockRanAheadDoesNotStopTheNextOne() {
        val updates = UpdateRepository(store, repository())
        val noted = datastore.resolve("latest_known_time.json")
        noted.writeText("\"2999-01-01T00:00:00Z\"")
        assertEquals(UpdateResult.Activated(2, "2026-12-01T00:00:00Z", UNTIL), step(updates, 1))
        noted.writeText("\"2999-01-01T00:00:00Z\"")
        assertEquals(UpdateResult.Activated(3, "2026-12-02T00:00:00Z", UNTIL), step(updates, 3))
    }

    /**
     * Issue 14.6, the client's half of the withdrawal drill. A file matches because a signed generation lists it. A
     * higher signed generation withdraws that record: the file no longer matches, and the result says why. Then the
     * generation with the mistake is offered again, signed anew, and is refused. tools/withdrawal_drill.py runs this on
     * a feed that it has just signed, made from the data the app ships, and keeps the record; any other run uses the
     * fixtures.
     */
    @Test
    fun aWithdrawnRecordNoLongerMatchesAndDoesNotComeBack() {
        val drill = System.getProperty("withdrawal.drill")?.let(::File)
        val feed = drill ?: FIXTURES
        val (mistake, correction, again) = if (drill == null) listOf("b", "c", "older") else listOf("mistake", "correction", "again")
        val file = drill?.resolve("canary.txt") ?: tmp.newFile().apply { writeText("synthetic record 3") }
        val index = JSONObject(feed.resolve("index.json").readText()).getJSONArray("steps")
        val steps = List(index.length(), index::getJSONObject).associateBy { it.getString("name") }
        val updates = UpdateRepository(store, repository(root = feed.resolve("trusted_root.json")))
        val rules = BundledRules.read(context.assets)
        val record = JSONArray()

        fun check(step: String): Pair<UpdateResult, ScanReport> {
            server.serve(feed.resolve(steps.getValue(step).getString("repository")))
            val started = System.nanoTime()
            val update = updates.update()
            val updated = System.nanoTime()
            val report = DocumentScan.run(file::inputStream, StoreLookup { store }, rules, { false }, DigestScanner.MAX_BYTES)
            val scanned = System.nanoTime()
            record.put(
                JSONObject().put("step", step).put("update", update.toString()).put("update_ms", (updated - started) / 1_000_000)
                    .put("generation", report.database.generation).put("verdict", report.verdict.name)
                    .put("flags", JSONArray(report.flags.map { it.name })).put("scan_ms", (scanned - updated) / 1_000_000),
            )
            return update to report
        }

        val before = DocumentScan.run(file::inputStream, StoreLookup { store }, rules, { false }, DigestScanner.MAX_BYTES)
        assertEquals("the shipped data does not list it", Verdict.NO_KNOWN_MATCH to emptySet<Decision.Flag>(), before.verdict to before.flags)

        val listed = steps.getValue(mistake).getLong("generation")
        val (installed, match) = check(mistake)
        assertEquals(listed, (installed as UpdateResult.Activated).generation)
        assertEquals(Verdict.REVIEW to emptySet<Decision.Flag>(), match.verdict to match.flags)
        assertEquals(listed, match.database.generation)
        val said = context.getString(R.string.flag_withdrawn)
        assertFalse(said in ReportText.render(context, match))

        val withdrawn = steps.getValue(correction).getLong("generation")
        assertTrue("$withdrawn is a correction of $listed", withdrawn > listed)
        val (corrected, cleared) = check(correction)
        assertEquals(withdrawn, (corrected as UpdateResult.Activated).generation)
        assertEquals(Verdict.NO_KNOWN_MATCH to setOf(Decision.Flag.WITHDRAWN), cleared.verdict to cleared.flags)
        assertEquals(match.sha256 to withdrawn, cleared.sha256 to cleared.database.generation)
        assertTrue(said in ReportText.render(context, cleared))

        assertEquals(listed, steps.getValue(again).getLong("generation"))
        val (refused, still) = check(again)
        assertEquals(UpdateResult.Rejected(RejectReason.STALE), refused)
        assertEquals(cleared, still)
        drill?.resolve("client.json")?.writeText(record.toString(2))
    }

    private fun repository(
        fetcher: TufBridge.Fetcher = HttpsFetcher(server.baseUrl, server.sockets),
        root: File = FIXTURES.resolve("trusted_root.json"),
    ) = TufTrustedRepository(root.readBytes(), datastore, server.baseUrl, fetcher)

    private fun step(updates: UpdateRepository, number: Int): UpdateResult {
        server.serve(FIXTURES.resolve("step-$number"))
        return updates.update()
    }

    private companion object {
        val FIXTURES: File = File(System.getProperty("user.dir")!!).resolveSibling("publisher/release/feed-fixtures")
        val UNTIL: Instant = Instant.parse("2099-12-31T00:00:00Z")

        /**
         * The host build of native/tuf-bridge, loaded once. A JVM binds a native library to one class loader, so
         * only this test class loads it into Robolectric's sandbox.
         */
        val bridge = lazy { System.load(System.getProperty("tuf.bridge.library")!!) }
    }
}
