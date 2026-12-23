package com.zfkirke0109.threatscanner.data

import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import java.io.Closeable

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

    override fun lookup(sha256: String): DocumentScan.LookupResult = when {
        database.source in reader.lookup(sha256) -> DocumentScan.LookupResult(true, database)
        // [database] is the generation's only source, and the importer refuses a withdrawal from any other.
        reader.withdrawals(sha256).isNotEmpty() -> DocumentScan.LookupResult.withdrawn(database)
        else -> DocumentScan.LookupResult(false, database)
    }
}

/**
 * Issue 11.1: the lookups of one check of a picked file and of every file inside it. The first lookup pins the active
 * generation and every later one answers from it, so all of the check's reports name the same data, whatever is
 * activated meanwhile. A lookup whose store cannot be opened, or has no active generation, fails and pins nothing,
 * which the engine reports as no verdict; the next lookup tries again. [close] releases the pin, after which a lookup
 * is refused.
 */
class PinnedLookup(private val store: () -> EvidenceStore) : DocumentScan.Lookup, Closeable {
    private var reader: EvidenceReader? = null
    private var pinned: ReaderLookup? = null
    private var closed = false

    @Synchronized
    override fun lookup(sha256: String): DocumentScan.LookupResult {
        check(!closed) { "Lookup closed" }
        val lookup = pinned ?: store().pin().let { generation ->
            reader = generation
            ReaderLookup(generation).also { pinned = it }
        }
        return lookup.lookup(sha256)
    }

    @Synchronized
    override fun close() {
        closed = true
        pinned = null
        reader?.close()
        reader = null
    }
}
