package com.zfkirke0109.threatscanner.data

import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan

/**
 * The engine's whole-file lookup over the evidence store. Each lookup pins the active generation, so the
 * answer and the database it is stamped with come from the same generation.
 */
class StoreLookup(private val store: () -> EvidenceStore) : DocumentScan.Lookup {
    override fun lookup(sha256: String): DocumentScan.LookupResult = store().pin().use { reader -> ReaderLookup(reader).lookup(sha256) }
}

/**
 * Lookups in one pinned generation, for a check of many files that must all be stamped with the same data. The
 * caller keeps [reader] open for the whole check and closes it afterwards.
 */
class ReaderLookup(private val reader: EvidenceReader) : DocumentScan.Lookup {
    /** The pinned generation as reports name it. */
    val database: DatabaseIdentity by lazy {
        val generation = reader.generation
        // A report names one source. Combining several sources' evidence is the evidence policy's job (issue 10);
        // until then such a generation is unavailable rather than reported as one of its sources.
        val source = generation.sources.singleOrNull()
            ?: throw IllegalStateException("Generation ${generation.generation} has ${generation.sources.size} sources")
        DatabaseIdentity(source.id, source.revision, source.sourceDate, source.count, generation.generation)
    }

    override fun lookup(sha256: String): DocumentScan.LookupResult =
        DocumentScan.LookupResult(database.source in reader.lookup(sha256), database)
}
