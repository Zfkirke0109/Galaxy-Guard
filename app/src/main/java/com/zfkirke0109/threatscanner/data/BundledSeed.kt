package com.zfkirke0109.threatscanner.data

import android.content.Context

/**
 * The seed bundled in the APK becomes generation 1. It is read from the same catalog and canonical list the
 * publisher builds for the feed (publisher/release/build_catalog.py), so generation 1 has the same identity on
 * every install, rather than from the starter's v1 SQLite file.
 */
object BundledSeed {
    const val GENERATION = 1L

    fun install(context: Context, store: EvidenceStore) {
        if ((store.active()?.generation ?: 0L) >= GENERATION) return
        val catalog = Catalog.parse(context.assets.open(Catalog.NAME).use { it.readBytes() })
        check(catalog.generation == GENERATION) { "The bundled catalog is generation ${catalog.generation}" }
        GenerationImporter(store).import(catalog.snapshot { entry -> context.assets.open(entry.target) })
    }
}
