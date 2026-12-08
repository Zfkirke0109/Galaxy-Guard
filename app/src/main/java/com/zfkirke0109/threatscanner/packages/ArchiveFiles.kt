package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing
import com.zfkirke0109.threatscanner.engine.archive.ArchiveReader
import com.zfkirke0109.threatscanner.engine.archive.ArchiveSource
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.util.EnumSet
import java.util.function.LongSupplier

/**
 * Issue 11.1: lists the files inside a private copy of a picked file with the engine's bounded reader, within the
 * reader's own limits and [budgetNanos] of time on [clock]. Nothing is extracted: each file inside is read only to hash
 * it. A copy that cannot be opened is a read error and no time left is a timeout, so every outcome is a listing that
 * says why it is not whole.
 */
object ArchiveFiles {
    fun list(
        file: File,
        cancelled: () -> Boolean,
        budgetNanos: Long,
        clock: LongSupplier = LongSupplier(System::nanoTime),
    ): ArchiveListing {
        if (budgetNanos <= 0) return ArchiveListing(emptyList(), EnumSet.of(ArchiveEvent.TIMED_OUT), 0)
        val limits = ArchiveReader.Limits.DEFAULT.let {
            ArchiveReader.Limits(it.members, it.depth, it.memberBytes, it.totalBytes, it.ratioFloor, it.ratio, budgetNanos)
        }
        return try {
            FileInputStream(file).use { stream -> ArchiveReader.read(ArchiveSource.of(stream.channel), limits, { cancelled() }, clock) }
        } catch (_: IOException) {
            ArchiveListing(emptyList(), EnumSet.of(ArchiveEvent.READ_ERROR), 0)
        }
    }
}
