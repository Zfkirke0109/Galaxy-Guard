package com.zfkirke0109.threatscanner.updates

import com.zfkirke0109.threatscanner.data.Catalog
import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.GenerationImporter
import com.zfkirke0109.threatscanner.data.ImportResult
import com.zfkirke0109.threatscanner.data.RejectReason
import java.io.ByteArrayInputStream
import java.time.Instant

/**
 * Brings the evidence store up to date from a signed repository (issue 06). One attempt:
 *
 * 1. Refresh the trusted metadata and fetch catalog.json alone.
 * 2. Parse it and ask the importer what it would do. An invalid, older, conflicting or already active generation,
 *    one larger than this reader downloads, or too little space ends the attempt before any record is fetched.
 * 3. Refresh again and fetch catalog.json with every record target it names, all verified against that one
 *    refresh. If catalog.json changed in between, start over, once.
 * 4. Import the verified bytes. They are held in memory, at most [MAX_DOWNLOAD_BYTES], and nothing unverified is
 *    written anywhere.
 *
 * One attempt runs at a time.
 */
class UpdateRepository(
    private val store: EvidenceStore,
    private val repository: TrustedRepository,
    private val importer: GenerationImporter = GenerationImporter(store),
) {
    @Synchronized
    fun update(): UpdateResult = try {
        attempt() ?: attempt() ?: UpdateResult.Deferred(DeferReason.REPOSITORY_CHANGED)
    } catch (refused: TrustedRepository.Refused) {
        refused.failure
    }

    /** One attempt, or null when catalog.json changed between the two refreshes. */
    private fun attempt(): UpdateResult? {
        val first = repository.fetch(listOf(Catalog.NAME), MAX_CATALOG_BYTES)
        val bytes = first.targets.single()
        val catalog = try {
            Catalog.parse(bytes)
        } catch (refused: Catalog.Refused) {
            return UpdateResult.Rejected(refused.reason)
        }
        val unread = catalog.snapshot { throw IllegalStateException("Records are read only after the second refresh") }
        importer.validate(unread)?.let { return UpdateResult.Rejected(it) }
        val counts = catalog.sources.map { it.source.count.toLong() }
        if (counts.sum() * RECORD_BYTES > MAX_DOWNLOAD_BYTES) return UpdateResult.Rejected(RejectReason.TOO_LARGE)
        importer.precheck(unread)?.let { return result(it, catalog, first.trustedUntil) }

        val second = repository.fetch(listOf(Catalog.NAME) + catalog.sources.map { it.target },
            maxOf(MAX_CATALOG_BYTES, counts.max() * RECORD_BYTES))
        if (!second.targets.first().contentEquals(bytes)) return null
        val records = catalog.sources.map { it.target }.zip(second.targets.drop(1)).toMap()
        val imported = importer.import(catalog.snapshot { entry -> ByteArrayInputStream(records.getValue(entry.target)) })
        return result(imported, catalog, second.trustedUntil)
    }

    private fun result(imported: ImportResult, catalog: Catalog, verifiedUntil: Instant): UpdateResult = when (imported) {
        is ImportResult.Activated -> UpdateResult.Activated(imported.generation, catalog.dataAsOf, verifiedUntil)
        // The same digest means the same catalog, so its generation and data date are the active ones.
        ImportResult.AlreadyCurrent -> UpdateResult.AlreadyCurrent(catalog.generation, catalog.dataAsOf, verifiedUntil)
        is ImportResult.Deferred -> UpdateResult.Deferred(imported.reason)
        is ImportResult.Rejected -> UpdateResult.Rejected(imported.reason)
    }

    companion object {
        /** The largest catalog.json this reader accepts. */
        const val MAX_CATALOG_BYTES = 4L shl 20

        /** The most record bytes one generation may hold: they are verified and imported from memory. */
        const val MAX_DOWNLOAD_BYTES = 32L shl 20

        private const val RECORD_BYTES = 65L
    }
}
