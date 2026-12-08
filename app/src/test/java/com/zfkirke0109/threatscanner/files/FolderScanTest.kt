package com.zfkirke0109.threatscanner.files

import android.content.Context
import android.provider.DocumentsContract
import com.zfkirke0109.threatscanner.DocumentOpener
import com.zfkirke0109.threatscanner.data.BundledRules
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.GenerationImporter
import com.zfkirke0109.threatscanner.data.Snapshots
import com.zfkirke0109.threatscanner.data.Snapshots.canonical
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.Snapshots.generation
import com.zfkirke0109.threatscanner.data.Snapshots.source
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import com.zfkirke0109.threatscanner.engine.report.FolderReport
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import com.zfkirke0109.threatscanner.packages.ApkStaging
import java.io.File
import java.io.IOException
import java.util.EnumSet
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 11.2: one scan of a chosen folder, as the main screen runs it. Every document is checked against one pinned
 * generation and the project's rules, and without either nothing is read. Stopping the scan ends the provider query in
 * progress. The pinned generation is released when the scan ends.
 */
@RunWith(RobolectricTestRunner::class)
class FolderScanTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var provider: FakeTreeProvider
    private lateinit var store: EvidenceStore
    private val tree = DocumentsContract.buildTreeDocumentUri(AUTHORITY, "root")
    private val seed = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)

    /** Cancellations run at once, so each one ends the query it was meant for before the next starts. */
    private val closer = Executor { it.run() }
    private val opens = Executors.newCachedThreadPool()

    private fun scan(store: () -> EvidenceStore = { this.store }, rules: () -> RuleSet = { BundledRules.read(context.assets) }) =
        FolderScan(context.contentResolver, DocumentOpener(context.contentResolver, opens), closer, store, rules) {
            ApkStaging(File(tmp.root, "staging"))
        }

    private fun generations() = Snapshots.rows(File(tmp.root, "evidence.db"), "SELECT id FROM generation ORDER BY id")

    @Before
    fun open() {
        provider = FakeTreeProvider.register(AUTHORITY)
        provider.folder("root", "Chosen")
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
    }

    @After
    fun close() {
        store.close()
        opens.shutdownNow()
    }

    @Test
    fun everyDocumentIsCheckedAgainstOneGenerationAndTheRules() {
        provider.document("d1", "self-test.txt", "root", bytes = MARKER)
        provider.folder("f1", "sub", "root")
        provider.document("d2", "ordinary.txt", "f1", bytes = "An ordinary file.\n".toByteArray())
        val progress = mutableListOf<FolderProgress>()
        val result = (scan().run(tree, FolderJob()) { progress += it } as FolderState.Done).result
        assertEquals("Chosen", result.name)
        assertEquals(listOf(listOf("self-test.txt"), listOf("sub", "ordinary.txt")), result.report.documents.map { it.path })
        assertEquals(listOf(Verdict.SELF_TEST, Verdict.NO_KNOWN_MATCH), result.report.documents.map { it.report?.verdict })
        assertEquals(listOf(1L, 1L), result.report.documents.map { it.report?.rules })
        assertEquals(seed, result.report.database)
        assertEquals(Coverage.COMPLETE, result.report.coverage)
        assertEquals(FolderProgress(2, 2, false), progress.last())
        // The scan's generation was released, so an update deletes it.
        GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1)))))
        assertEquals(listOf("2"), generations())
    }

    /** Without the rules, the data, or a generation a report can name, there is no scan, and the folder is not read. */
    @Test
    fun withoutTheRulesOrTheDataNothingIsRead() {
        provider.document("d1", "a.txt", "root")
        val noRules = scan(rules = { throw IOException("synthetic: the rules could not be read") })
        assertEquals(FolderState.Failed(Reason.DATABASE_UNAVAILABLE), noRules.run(tree, FolderJob()))
        val noStore = scan(store = { throw IllegalStateException("synthetic: the store could not be opened") })
        assertEquals(FolderState.Failed(Reason.DATABASE_UNAVAILABLE), noStore.run(tree, FolderJob()))
        // A report names one source; a generation of several cannot be named until the evidence policy combines them.
        GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1))), source("beta", canonical(digest(2)))))
        assertEquals(FolderState.Failed(Reason.DATABASE_UNAVAILABLE), scan().run(tree, FolderJob()))
        assertEquals(emptyList<List<String>?>(), provider.projections)
        // The generation pinned for that scan was released, so an update deletes it.
        GenerationImporter(store).import(generation(3, source("alpha", canonical(digest(1)))))
        assertEquals(listOf("3"), generations())
    }

    /** Stopping the scan cancels the provider query in progress; a scan stopped before it starts asks the provider nothing. */
    @Test
    fun aScanStoppedBeforeItStartsAsksTheProviderNothing() {
        provider.document("d1", "a.txt", "root")
        val job = FolderJob().apply { stop(FolderEvent.CANCELLED) }
        val result = (scan().run(tree, job) as FolderState.Done).result
        val chosen = FolderReport.Folder(emptyList(), EnumSet.of(FolderEvent.CANCELLED))
        assertEquals(FolderResult(null, FolderReport.of(emptyList(), listOf(chosen)), FolderEvent.CANCELLED), result)
        assertEquals(emptyList<List<String>?>(), provider.projections)
    }

    private companion object {
        const val AUTHORITY = "com.zfkirke0109.threatscanner.test.scan"
        val MARKER = "Android Threat Scanner benign self-test v1\n".toByteArray()
    }
}
