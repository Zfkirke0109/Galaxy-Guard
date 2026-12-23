package com.zfkirke0109.threatscanner.packages

import android.content.Context
import androidx.annotation.PluralsRes
import com.zfkirke0109.threatscanner.R

/**
 * How much of one result a screen writes out: at most [findings] findings, [names] names in each group and, in all, about
 * [CHARACTERS] characters of them, taken from the top. What does not fit is counted. Without the last limit, a crafted ZIP
 * or folder could hold names for millions of characters. Android draws every line of a text, seen or not, so the screen
 * would not open for a long time, and it gives a screen reader only the first 100,000 characters of a text.
 */
internal class Space private constructor(private val findings: Int, private val names: Int) {
    private var left = CHARACTERS

    /** The first of [items], a finding each, as [text] writes them, then how many more there are. */
    fun <T> findings(context: Context, items: List<T>, text: (T) -> String): List<String> =
        write(context, items, findings, R.plurals.archive_more_findings, text)

    /** The first of [items], the names of one group, as [text] writes them, then how many more there are. */
    fun <T> names(context: Context, items: List<T>, text: (T) -> String): List<String> =
        write(context, items, names, R.plurals.archive_more_names, text)

    private fun <T> write(context: Context, items: List<T>, most: Int, @PluralsRes counted: Int, text: (T) -> String): List<String> {
        val written = mutableListOf<String>()
        for (item in items) {
            if (written.size == most || left <= 0) break
            written += text(item).also { left -= it.length + 1 }
        }
        val more = items.size - written.size
        return if (more == 0) written else written + context.resources.getQuantityString(counted, more, more)
    }

    companion object {
        private const val CHARACTERS = 90_000

        /** The main screen's part of a result. */
        fun summary() = Space(10, 5)

        /** Issue 11.3: the details screen's, which is every finding and every name that fits. */
        fun details() = Space(Int.MAX_VALUE, Int.MAX_VALUE)
    }
}
