package com.zfkirke0109.threatscanner.files

import android.content.Context
import android.net.Uri
import com.zfkirke0109.threatscanner.DocumentOpener
import com.zfkirke0109.threatscanner.FixtureTreeProvider
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Verdict
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse

/**
 * Issue 13.4: a folder for the folder scan's tests on the JVM and on a device, served by the debug documents provider. It
 * holds the project's self-test marker, an ordinary file, a ZIP with the marker and an ordinary file inside, and a
 * subfolder with a file. [checkWhole] and [checkStopped] are what a scan of it must give, wherever it runs.
 */
object FolderFixture {
    /** The folder's display name. */
    const val NAME = "ATS fixture folder"

    /** How soon a stop during an open that ends on its signal must end the scan, in milliseconds. */
    const val STOP_MS = 2_000L

    /** How soon a stop during an open that ignores its signal must end the scan: the opener's grace period and [STOP_MS]. */
    const val IGNORED_STOP_MS = DocumentOpener.GRACE_MS + STOP_MS

    /** The documents, in the order a scan reads them: each folder's in name order, level by level. */
    val PATHS = listOf(listOf("bundle.zip"), listOf("ordinary.txt"), listOf("self-test.txt"), listOf("sub", "notes.txt"))

    private const val ROOT = "ats-folder"
    private val MARKER = "Android Threat Scanner benign self-test v1\n".toByteArray()
    private val ORDINARY = "An ordinary file in the folder scan's tests.\n".toByteArray()
    private val NOTES = "A file in a subfolder in the folder scan's tests.\n".toByteArray()

    /** Builds the folder and returns its tree, as the system folder picker would. With a [hold], opens of self-test.txt wait on it. */
    fun build(context: Context, hold: FixtureTreeProvider.Hold? = null): Uri {
        FixtureTreeProvider.folder(ROOT, NAME)
        FixtureTreeProvider.document("bundle", "bundle.zip", ROOT, zip("self-test.txt" to MARKER, "ordinary.txt" to ORDINARY))
        FixtureTreeProvider.document("ordinary", "ordinary.txt", ROOT, ORDINARY)
        FixtureTreeProvider.document("marker", "self-test.txt", ROOT, MARKER, hold)
        FixtureTreeProvider.folder("sub", "sub", ROOT)
        FixtureTreeProvider.document("notes", "notes.txt", "sub", NOTES)
        return FixtureTreeProvider.treeUri(context, ROOT)
    }

    /** A whole scan: every document and every file in the ZIP decided, and the marker found at the top and in the ZIP. */
    fun checkWhole(result: FolderResult) {
        assertEquals(NAME, result.name)
        assertEquals(null, result.stopped)
        val report = result.report
        assertEquals(PATHS, report.documents.map { it.path })
        assertEquals(
            listOf(Verdict.NO_KNOWN_MATCH, Verdict.NO_KNOWN_MATCH, Verdict.SELF_TEST, Verdict.NO_KNOWN_MATCH),
            report.documents.map { it.report?.verdict },
        )
        assertEquals(listOf(true, true, true, true), report.documents.map { it.complete() })
        checkZip(report.documents.first())
        assertEquals(emptyList<FolderReport.Folder>(), report.folders)
        assertEquals(Coverage.COMPLETE, report.coverage)
        assertEquals(Verdict.SELF_TEST, report.verdict)
    }

    /**
     * A scan stopped for [reason] during the held open of self-test.txt: the documents before it stay decided, and it
     * and the one after it are passed over for [reason].
     */
    fun checkStopped(result: FolderResult, reason: FolderEvent) {
        assertEquals(NAME, result.name)
        assertEquals(reason, result.stopped)
        val report = result.report
        assertEquals(PATHS, report.documents.map { it.path })
        assertEquals(listOf(Verdict.NO_KNOWN_MATCH, Verdict.NO_KNOWN_MATCH, null, null), report.documents.map { it.report?.verdict })
        assertEquals(listOf(null, null, reason, reason), report.documents.map { it.skipped })
        checkZip(report.documents.first())
        assertEquals(emptyList<FolderReport.Folder>(), report.folders)
        assertEquals(Coverage.PARTIAL, report.coverage)
        // The marker in the ZIP was decided before the stop.
        assertEquals(Verdict.SELF_TEST, report.verdict)
    }

    private fun checkZip(zip: FolderReport.Document) {
        assertFalse("the ZIP's files were checked", zip.insideUnchecked)
        val inside = checkNotNull(zip.inside) { "The ZIP's files were not listed" }
        assertEquals(listOf(listOf("self-test.txt"), listOf("ordinary.txt")), inside.members.map { it.listed.path })
        assertEquals(DigestScanner.SELF_TEST, inside.members.first().listed.sha256)
        assertEquals(listOf(Verdict.SELF_TEST, Verdict.NO_KNOWN_MATCH), inside.members.map { it.report?.verdict })
        assertEquals(Coverage.COMPLETE, inside.coverage)
    }

    private fun zip(vararg files: Pair<String, ByteArray>): ByteArray {
        val bytes = ByteArrayOutputStream()
        ZipOutputStream(bytes).use { zip ->
            for ((name, content) in files) {
                zip.putNextEntry(ZipEntry(name).apply { time = ZIP_TIME })
                zip.write(content)
                zip.closeEntry()
            }
        }
        return bytes.toByteArray()
    }

    /** 2026-01-01, so the ZIP's bytes do not depend on when the test runs. */
    private const val ZIP_TIME = 1_767_225_600_000L
}
