package com.zfkirke0109.threatscanner.data

import android.content.res.AssetManager
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * Issue 10.4: the project's rule set, rules/rules.json in the repository, which the build puts in the app's assets.
 * It is data, read by the engine's strict, bounded reader, and never more than one byte past the format's limit.
 */
object BundledRules {
    const val ASSET = "rules/rules.json"

    fun read(assets: AssetManager): RuleSet = assets.open(ASSET).use(::parse)

    /** Reads at most one byte more than a rule set may hold, so that the reader refuses a longer one. */
    fun parse(input: InputStream): RuleSet {
        val limit = RuleSet.MAX_BYTES + 1
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (out.size() < limit) {
            val n = input.read(buffer, 0, minOf(buffer.size, limit - out.size()))
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return RuleSet.parse(out.toByteArray())
    }
}
