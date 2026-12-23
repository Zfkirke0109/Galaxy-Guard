package com.zfkirke0109.threatscanner.data

import android.content.Context
import com.zfkirke0109.threatscanner.data.Snapshots.DATE
import com.zfkirke0109.threatscanner.data.Snapshots.FIRST_SEED
import com.zfkirke0109.threatscanner.data.Snapshots.canonical
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.Snapshots.generation
import com.zfkirke0109.threatscanner.data.Snapshots.source
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.io.File
import java.util.function.BooleanSupplier
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** The engine's lookup contract over the evidence store: every answer names the generation it read. */
@RunWith(RobolectricTestRunner::class)
class StoreLookupTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var store: EvidenceStore
    private lateinit var lookup: StoreLookup
    private val seed = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    @Before
    fun open() {
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
        lookup = StoreLookup { store }
    }

    @After
    fun close() = store.close()

    @Test
    fun answersNameTheGenerationTheyWereCheckedAgainst() {
        val listed = lookup.lookup(FIRST_SEED)
        assertTrue(listed.listed)
        assertEquals(seed, listed.database)
        val unlisted = lookup.lookup(digest(1))
        assertFalse(unlisted.listed)
        assertEquals(seed, unlisted.database)
    }

    @Test
    fun theProjectFixturesScanCompleteAgainstGenerationOne() {
        val selfTest = scan("self-test.txt")
        assertEquals(Verdict.SELF_TEST, selfTest.verdict)
        assertEquals("67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07", selfTest.sha256)
        assertEquals(seed, selfTest.database)
        val ordinary = scan("ordinary.txt")
        assertEquals(Verdict.NO_KNOWN_MATCH, ordinary.verdict)
        assertEquals("d3425048c5fdc33ebcb759480c72a20229d16b78ba81e10ddad6f9355314f85f", ordinary.sha256)
        assertEquals(seed, ordinary.database)
    }

    @Test
    fun afterAnUpdateAnswersNameTheNewGeneration() {
        GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1)))))
        val hit = lookup.lookup(digest(1))
        assertTrue(hit.listed)
        assertEquals(DatabaseIdentity("alpha", "rev-alpha", DATE, 1, 2), hit.database)
        assertFalse(lookup.lookup(FIRST_SEED).listed)
    }

    /** Issue 14.6: what the source withdrew is no match, and the answer says so, about that file and in that generation only. */
    @Test
    fun aWithdrawnRecordIsSaidButIsNoMatch() {
        val withdrawal = Withdrawal("alpha", digest(3), "Listed by mistake", "reviewer-1", "2026-12-01T00:00:00Z")
        GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1), digest(3)))))
        assertEquals(true to false, lookup.lookup(digest(3)).let { it.listed to it.withdrawn })
        GenerationImporter(store).import(generation(3, source("alpha", canonical(digest(1))), withdrawals = listOf(withdrawal)))
        val answer = lookup.lookup(digest(3))
        assertEquals(false to true, answer.listed to answer.withdrawn)
        assertEquals(DatabaseIdentity("alpha", "rev-alpha", DATE, 1, 3), answer.database)
        assertEquals(true to false, lookup.lookup(digest(1)).let { it.listed to it.withdrawn })
        assertEquals(false to false, lookup.lookup(digest(2)).let { it.listed to it.withdrawn })
        GenerationImporter(store).import(generation(4, source("alpha", canonical(digest(1), digest(3)))))
        assertEquals("a later generation may list it again", true to false, lookup.lookup(digest(3)).let { it.listed to it.withdrawn })
    }

    @Test
    fun aGenerationWithSeveralSourcesIsNotReportedAsOne() {
        assertEquals(Verdict.NO_KNOWN_MATCH, scan("ordinary.txt").verdict)
        GenerationImporter(store).import(
            generation(2, source("alpha", canonical(digest(1))), source("beta", canonical(digest(2)))),
        )
        // Reports name one source today; multi-source reports come with the evidence policy (issue 10).
        val report = scan("ordinary.txt")
        assertEquals(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, 69, null), report)
    }

    /**
     * Issue 11.1: a picked file and every file inside it are checked against one generation. The lookup pins the
     * generation that is active at its first lookup and answers from it until it is closed, whatever is activated
     * meanwhile; then the pin is released.
     */
    @Test
    fun aPinnedLookupAnswersFromOneGenerationUntilClosed() {
        val pinned = PinnedLookup { store }
        assertTrue(pinned.lookup(FIRST_SEED).listed)
        GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1)))))
        val during = pinned.lookup(digest(1))
        assertFalse("generation 1 does not list it", during.listed)
        assertEquals(seed, during.database)
        assertTrue(pinned.lookup(FIRST_SEED).listed)
        assertTrue("a lookup that is not pinned sees generation 2", lookup.lookup(digest(1)).listed)
        assertEquals(listOf("1", "2"), generations())

        pinned.close()
        pinned.close()
        assertThrows(IllegalStateException::class.java) { pinned.lookup(FIRST_SEED) }
        GenerationImporter(store).import(generation(3, source("alpha", canonical(digest(2)))))
        assertEquals("the pin was released, so generation 1 is gone", listOf("3"), generations())
    }

    @Test
    fun aPinnedLookupPinsNothingBeforeItsFirstLookup() {
        val pinned = PinnedLookup { store }
        GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1)))))
        val first = pinned.lookup(digest(1))
        assertTrue(first.listed)
        assertEquals(DatabaseIdentity("alpha", "rev-alpha", DATE, 1, 2), first.database)
        pinned.close()

        val unused = PinnedLookup { throw AssertionError("a closed lookup opened the store") }
        unused.close()
        assertThrows(IllegalStateException::class.java) { unused.lookup(FIRST_SEED) }
    }

    /** A store that cannot be opened fails the lookup, which the engine reports as no verdict, and a later lookup tries again. */
    @Test
    fun aPinnedLookupWhoseStoreFailsTriesAgain() {
        var opened = 0
        val pinned = PinnedLookup {
            opened++
            if (opened == 1) throw IllegalStateException("synthetic: store not open yet") else store
        }
        val failed = DocumentScan.run({ "Harmless text.\n".byteInputStream() }, pinned, BooleanSupplier { false }, DigestScanner.MAX_BYTES)
        assertEquals(Reason.DATABASE_UNAVAILABLE, failed.reason)
        assertTrue(pinned.lookup(FIRST_SEED).listed)
        assertEquals(2, opened)
        pinned.close()
    }

    private fun generations() = Snapshots.rows(File(tmp.root, "evidence.db"), "SELECT id FROM generation ORDER BY id")

    private fun scan(fixture: String): ScanReport {
        val file = File(System.getProperty("user.dir")!!).resolveSibling("fixtures").resolve(fixture)
        return DocumentScan.run({ file.inputStream() }, lookup, BooleanSupplier { false }, DigestScanner.MAX_BYTES)
    }
}
