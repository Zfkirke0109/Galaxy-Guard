package com.zfkirke0109.threatscanner.files

import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 11.2: listing a folder tree through `DocumentsContract`, against a provider under Robolectric. Each entry keeps
 * what the provider says of it; a flag means something only on the release that defines it; a listing reads at most
 * the entries asked for; and a provider that breaks the contract fails the listing rather than giving a partial one.
 */
@RunWith(RobolectricTestRunner::class)
class DocumentTreeTest {
    private lateinit var provider: FakeTreeProvider
    private val resolver get() = RuntimeEnvironment.getApplication().contentResolver
    private val treeUri = DocumentsContract.buildTreeDocumentUri(AUTHORITY, "root")

    private fun tree(sdk: Int = 37, signal: CancellationSignal? = null) = DocumentTree(resolver, treeUri, sdk, signal)

    @Before
    fun register() {
        provider = FakeTreeProvider.register(AUTHORITY)
        provider.folder("root", "Chosen")
    }

    @Test
    fun aListingKeepsWhatTheProviderSaysOfEachEntryInItsOrder() {
        provider.document("d1", "a.txt", "root", size = 10, modified = 5)
        provider.folder("f1", "sub", "root")
        provider.document("d2", "b.bin", "root", size = null, modified = null, flags = Document.FLAG_VIRTUAL_DOCUMENT)
        provider.document("d3", "c.bin", "root", flags = Document.FLAG_PARTIAL or Document.FLAG_SUPPORTS_DELETE)
        provider.document("d4", "d.bin", "root", sync = 0)
        provider.document("d5", "e.bin", "root", sync = Document.SYNC_STATE_FLAG_AVAILABLE_LOCALLY or Document.SYNC_STATE_FLAG_UPLOAD_PROGRESS)
        provider.document("d6", "f.bin", "root", flags = null, sync = Document.SYNC_STATE_FLAG_DOWNLOAD_PROGRESS)
        assertEquals(
            FolderRows(
                listOf(
                    DocumentRow("d1", "a.txt", false, 10, 5),
                    DocumentRow("f1", "sub", true, null, null),
                    DocumentRow("d2", "b.bin", false, null, null, virtual = true),
                    DocumentRow("d3", "c.bin", false, 0, 1, partial = true),
                    DocumentRow("d4", "d.bin", false, 0, 1, notLocal = true),
                    DocumentRow("d5", "e.bin", false, 0, 1),
                    DocumentRow("d6", "f.bin", false, 0, 1, notLocal = true),
                ),
            ),
            tree().children("root", 10),
        )
    }

    @Test
    fun aListingReadsAtMostTheEntriesAskedFor() {
        provider.document("d1", "a.txt", "root")
        provider.document("d2", "b.txt", "root")
        provider.document("d3", "c.txt", "root")
        provider.folder("f1", "empty", "root")
        val two = tree().children("root", 2)
        assertEquals(listOf("d1", "d2"), two.rows.map { it.id })
        assertTrue(two.more)
        val four = tree().children("root", 4)
        assertEquals(4, four.rows.size)
        assertFalse(four.more)
        assertEquals(FolderRows(emptyList(), more = true), tree().children("root", 0))
        assertEquals(FolderRows(emptyList()), tree().children("f1", 0))
    }

    @Test
    fun aListingStillLoadingOrWithAnErrorSaysSo() {
        provider.folder("f1", "sub", "root")
        provider.loading += "root"
        provider.errors += "f1"
        assertEquals(FolderRows(listOf(DocumentRow("f1", "sub", true, null, null)), loading = true), tree().children("root", 10))
        assertEquals(FolderRows(emptyList(), error = true), tree().children("f1", 10))
    }

    /** The IDs of up to 2,000 entries are kept until the scan ends, so a provider cannot make each as long as it likes. */
    @Test
    fun anEntryWithAnIdPastTheLimitFailsTheListing() {
        val longest = "d".repeat(16_384)
        provider.document(longest, "a.txt", "root")
        assertEquals(longest, tree().children("root", 10).rows.single().id)
        provider.document(longest + "d", "b.txt", "root")
        assertThrows(IOException::class.java) { tree().children("root", 10) }
    }

    /** Android 10 defined the partial flag and Android 17 the sync state; before them the provider's bits mean nothing. */
    @Test
    fun aFlagMeansSomethingOnlyOnTheReleaseThatDefinesIt() {
        provider.document("d1", "a.bin", "root", flags = Document.FLAG_PARTIAL, sync = 0)
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1), tree(sdk = 28).children("root", 10).rows.single())
        assertFalse(FakeTreeProvider.SYNC in provider.projections.last()!!)
        for (sdk in listOf(29, 36)) {
            assertEquals(DocumentRow("d1", "a.bin", false, 0, 1, partial = true), tree(sdk).children("root", 10).rows.single())
            assertFalse(FakeTreeProvider.SYNC in provider.projections.last()!!)
        }
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1, partial = true, notLocal = true), tree().children("root", 10).rows.single())
        assertTrue(FakeTreeProvider.SYNC in provider.projections.last()!!)
    }

    /** A provider may give a column it was not asked for; before Android 17 the sync state it gives still means nothing. */
    @Test
    fun aSyncStateGivenUnaskedMeansNothingBeforeAndroid17() {
        provider.allColumns = true
        provider.document("d1", "a.bin", "root", sync = 0)
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1), tree(sdk = 36).children("root", 10).rows.single())
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1), tree(sdk = 36).row("d1"))
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1, notLocal = true), tree().row("d1"))
    }

    @Test
    fun aProviderThatRefusesTheSyncStateIsAskedAgainWithoutIt() {
        provider.refuseSyncColumn = true
        provider.document("d1", "a.bin", "root", sync = 0)
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1), tree().children("root", 10).rows.single())
        assertEquals(DocumentRow("d1", "a.bin", false, 0, 1), tree().row("d1"))
        assertEquals(listOf(true, false, true, false), provider.projections.map { FakeTreeProvider.SYNC in it!! })
    }

    @Test
    fun theChosenFolderAndADocumentAreLookedUpByTheirIDs() {
        provider.document("d1", "a.txt", "root", size = 10, modified = 5)
        assertEquals(DocumentRow("root", "Chosen", true, null, null), tree().root())
        assertEquals(DocumentRow("d1", "a.txt", false, 10, 5), tree().row("d1"))
        assertNull("a document that is gone", tree().row("d9"))
    }

    /** A folder gone before it is listed has no listing, which is not the listing of an empty folder. */
    @Test
    fun aFolderGoneBeforeItIsListedHasNoListing() {
        assertThrows(IOException::class.java) { tree().children("gone", 10) }
        assertEquals(listOf("gone"), provider.listed)
    }

    /** A refusal is the provider's answer, so the listing is not asked for again without the sync state. */
    @Test
    fun aRefusedListingThrowsSecurityException() {
        provider.denied += "root"
        assertThrows(SecurityException::class.java) { tree().children("root", 10) }
        assertEquals(listOf("root"), provider.listed)
    }

    /** A query cancelled while the provider answers it ends there; it is not asked for again without the sync state. */
    @Test
    fun aQueryCancelledWhileTheProviderAnswersIsNotAskedAgain() {
        provider.cancelQueries = true
        assertThrows(OperationCanceledException::class.java) { tree().children("root", 10) }
        assertThrows(OperationCanceledException::class.java) { tree().row("root") }
        assertEquals(listOf(true, true), provider.projections.map { FakeTreeProvider.SYNC in it!! })
    }

    /** An entry without the ID, name or type the contract requires cannot be named or checked, so its listing fails. */
    @Test
    fun anEntryMissingWhatTheContractRequiresFailsTheListing() {
        provider.folder("f1", "no-name", "root")
        provider.document("d1", null, "f1")
        provider.folder("f2", "no-type", "root")
        provider.document("d2", "b.txt", "f2", mime = null)
        provider.folder("f3", "no-id", "root")
        provider.document("d3", "c.txt", "f3", listedAs = null)
        for (folder in listOf("f1", "f2", "f3")) {
            assertThrows(folder, IOException::class.java) { tree().children(folder, 10) }
        }
    }

    /**
     * A name longer than 4,096 characters keeps its first and last 2,048, without cutting a character in two. One of
     * 4,096 is kept whole, even with a character across its middle.
     */
    @Test
    fun aLongNameKeepsItsStartAndItsEnd() {
        val face = String(Character.toChars(0x1F600))
        provider.document("d1", "a".repeat(3_000) + "b".repeat(3_000), "root")
        provider.document("d2", "a".repeat(2_047) + face + "c".repeat(5_000), "root")
        provider.document("d3", "a".repeat(5_000) + face + "c".repeat(2_047), "root")
        provider.document("d4", "x".repeat(2_047) + face + "x".repeat(2_047), "root")
        val names = tree().children("root", 10).rows.map { it.name }
        assertEquals("a".repeat(2_048) + "b".repeat(2_048), names[0])
        assertEquals("a".repeat(2_047) + "c".repeat(2_048), names[1])
        assertEquals("a".repeat(2_048) + "c".repeat(2_047), names[2])
        assertEquals("x".repeat(2_047) + face + "x".repeat(2_047), names[3])
    }

    @Test
    fun aCancelledScanAsksTheProviderNothingMore() {
        provider.document("d1", "a.txt", "root")
        val signal = CancellationSignal().apply { cancel() }
        assertThrows(OperationCanceledException::class.java) { tree(signal = signal).root() }
        assertThrows(OperationCanceledException::class.java) { tree(signal = signal).children("root", 10) }
        assertThrows(OperationCanceledException::class.java) { tree(signal = signal).row("d1") }
        assertEquals(emptyList<List<String>?>(), provider.projections)
    }

    /** A document opens through the user's grant for the tree, and only that. */
    @Test
    fun aDocumentOpensThroughTheTree() {
        provider.document("d1", "a.txt", "root", bytes = "synthetic".toByteArray())
        val uri = tree().uri("d1")
        assertEquals(DocumentsContract.buildDocumentUriUsingTree(treeUri, "d1"), uri)
        assertArrayEquals("synthetic".toByteArray(), resolver.openInputStream(uri)!!.use { it.readBytes() })
    }

    private companion object {
        const val AUTHORITY = "com.zfkirke0109.threatscanner.test.documents"
    }
}
