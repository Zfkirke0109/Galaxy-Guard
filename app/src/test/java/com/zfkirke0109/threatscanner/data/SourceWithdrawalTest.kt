package com.zfkirke0109.threatscanner.data

import android.content.Context
import com.zfkirke0109.threatscanner.data.Snapshots.canonical
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.Snapshots.generation
import com.zfkirke0109.threatscanner.data.Snapshots.source
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * A withdrawal names one source and one digest. The publisher has already removed the digest from that
 * source's list; the client refuses a generation that contradicts its own withdrawal and keeps every other
 * source's evidence for the same digest.
 */
@RunWith(RobolectricTestRunner::class)
class SourceWithdrawalTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var file: File
    private val x = digest(1)
    private val y = digest(2)
    private val withdrawal = Withdrawal("alpha", x, "upstream correction", "reviewer-1", "2026-12-01T00:00:00Z")

    @Before
    fun seed() {
        file = File(tmp.root, "evidence.db")
        EvidenceStore.open(context, file).use { BundledSeed.install(context, it) }
    }

    @Test
    fun anAlternateSourceSurvivesASourceSpecificWithdrawal() {
        EvidenceStore.open(context, file).use { store ->
            val importer = GenerationImporter(store)
            assertEquals(
                ImportResult.Activated(2),
                importer.import(generation(2, source("alpha", canonical(x, y)), source("beta", canonical(x)))),
            )
            store.pin().use { assertEquals(listOf("alpha", "beta"), it.lookup(x)) }

            assertEquals(
                ImportResult.Activated(3),
                importer.import(
                    generation(3, source("alpha", canonical(y)), source("beta", canonical(x)), withdrawals = listOf(withdrawal)),
                ),
            )
            store.pin().use { reader ->
                assertEquals(listOf("beta"), reader.lookup(x))
                assertEquals(listOf("alpha"), reader.lookup(y))
                assertEquals(listOf(withdrawal), reader.withdrawals(x))
                assertEquals(emptyList<Withdrawal>(), reader.withdrawals(y))
            }
        }
    }

    @Test
    fun aSourceCannotListADigestItWithdraws() {
        EvidenceStore.open(context, file).use { store ->
            val importer = GenerationImporter(store)
            assertEquals(
                ImportResult.Rejected(RejectReason.WITHDRAWN_LISTED),
                importer.import(generation(2, source("alpha", canonical(x, y)), withdrawals = listOf(withdrawal))),
            )
            assertEquals(1L, store.active()!!.generation)
            // Another source may still list it.
            assertEquals(
                ImportResult.Activated(2),
                importer.import(
                    generation(2, source("alpha", canonical(y)), source("beta", canonical(x)), withdrawals = listOf(withdrawal)),
                ),
            )
        }
    }

    @Test
    fun withdrawalMetadataIsChecked() {
        val cases = mapOf(
            "unknown source" to withdrawal.copy(source = "gamma"),
            "digest" to withdrawal.copy(sha256 = x.uppercase()),
            "reason" to withdrawal.copy(reason = ""),
            "control character" to withdrawal.copy(reason = "line\nbreak"),
            "reviewer" to withdrawal.copy(reviewer = ""),
            "blank reviewer" to withdrawal.copy(reviewer = " "),
            "blank reason" to withdrawal.copy(reason = " "),
            "time" to withdrawal.copy(time = "2026-12-01"),
        )
        EvidenceStore.open(context, file).use { store ->
            val importer = GenerationImporter(store)
            for ((name, bad) in cases) {
                assertEquals(
                    name,
                    ImportResult.Rejected(RejectReason.INVALID_METADATA),
                    importer.import(generation(2, source("alpha", canonical(y)), withdrawals = listOf(bad))),
                )
            }
            assertEquals(
                "duplicate",
                ImportResult.Rejected(RejectReason.INVALID_METADATA),
                importer.import(generation(2, source("alpha", canonical(y)), withdrawals = listOf(withdrawal, withdrawal))),
            )
            assertEquals(1L, store.active()!!.generation)
        }
    }
}
