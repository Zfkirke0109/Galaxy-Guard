package com.zfkirke0109.threatscanner.data

import android.content.Context
import java.security.MessageDigest
import org.json.JSONObject

/**
 * The seed bundled in the APK becomes generation 1. It is read from the canonical digest list and its
 * provenance, the same form the publisher reviews, rather than from the starter's v1 SQLite file.
 */
object BundledSeed {
    const val GENERATION = 1L
    private const val LIST = "echap.sha256"

    fun install(context: Context, store: EvidenceStore) {
        if ((store.active()?.generation ?: 0L) >= GENERATION) return
        val manifest = context.assets.open("provenance.json").use { it.readBytes() }
        val meta = JSONObject(String(manifest, Charsets.UTF_8))
        val source = SourceSnapshot(
            id = meta.getString("source"),
            revision = meta.getString("revision"),
            sourceDate = meta.getString("source_commit_utc"),
            count = meta.getInt("unique_hashes"),
            canonicalSha256 = meta.getString("canonical_sha256"),
        ) { context.assets.open(LIST) }
        val digest = MessageDigest.getInstance("SHA-256").digest(manifest).joinToString("") { "%02x".format(it) }
        GenerationImporter(store).import(GenerationSnapshot(GENERATION, digest, meta.getInt("schema"), 1, listOf(source)))
    }
}
