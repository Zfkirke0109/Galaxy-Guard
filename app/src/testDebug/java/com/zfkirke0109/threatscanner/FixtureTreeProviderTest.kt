package com.zfkirke0109.threatscanner

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.io.FileNotFoundException
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 13.4: the debug documents provider that stands in for a user's folder in the folder scan's instrumented tests. It
 * is created here from the merged manifest's declaration, which Android's documents provider checks as it starts.
 */
@RunWith(RobolectricTestRunner::class)
class FixtureTreeProviderTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()
    private val authority get() = context.packageName + ".fixturetree"
    private val opens = Executors.newCachedThreadPool()

    @Before
    fun register() {
        Robolectric.buildContentProvider(FixtureTreeProvider::class.java).create(declared())
    }

    @After
    fun reset() {
        FixtureTreeProvider.reset()
        opens.shutdownNow()
    }

    @Test
    fun itIsDeclaredAsAndroidRequiresAndNoPickerListsIt() {
        val info = declared()
        assertEquals(authority, info.authority)
        assertTrue(info.exported)
        assertTrue(info.grantUriPermissions)
        assertEquals(Manifest.permission.MANAGE_DOCUMENTS, info.readPermission)
        assertEquals(Manifest.permission.MANAGE_DOCUMENTS, info.writePermission)
        // A picker lists the providers that handle the documents provider interface, then their roots.
        val listed = context.packageManager.queryIntentContentProviders(Intent(DocumentsContract.PROVIDER_INTERFACE), 0)
        assertEquals(emptyList<String>(), listed.map { it.providerInfo.name })
        context.contentResolver.query(DocumentsContract.buildRootsUri(authority), null, null, null)!!.use {
            assertEquals(0, it.count)
        }
    }

    @Test
    fun aTreeListsTheFoldersAndDocumentsATestAdds() {
        FixtureTreeProvider.folder("top", "Top")
        FixtureTreeProvider.document("b", "b.txt", "top", byteArrayOf(1, 2, 3))
        FixtureTreeProvider.folder("sub", "Sub", "top")
        FixtureTreeProvider.document("a", "a.txt", "sub", ByteArray(0))
        val tree = FixtureTreeProvider.treeUri(context, "top")
        assertEquals(DocumentsContract.buildTreeDocumentUri(authority, "top"), tree)
        assertEquals(listOf(listOf("top", "Top", Document.MIME_TYPE_DIR, null)), rows(DocumentsContract.buildDocumentUriUsingTree(tree, "top")))
        assertEquals(
            listOf(listOf("b", "b.txt", DOCUMENT_TYPE, 3L), listOf("sub", "Sub", Document.MIME_TYPE_DIR, null)),
            rows(DocumentsContract.buildChildDocumentsUriUsingTree(tree, "top")),
        )
        assertEquals(listOf(listOf("a", "a.txt", DOCUMENT_TYPE, 0L)), rows(DocumentsContract.buildChildDocumentsUriUsingTree(tree, "sub")))
        // A document has no entries.
        assertNull(context.contentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(tree, "b"), COLUMNS, null, null))
    }

    @Test
    fun aDocumentIsServedWholeAndReadOnly() {
        FixtureTreeProvider.folder("top", "Top")
        FixtureTreeProvider.document("b", "b.txt", "top", "the bytes".toByteArray())
        val tree = FixtureTreeProvider.treeUri(context, "top")
        val uri = DocumentsContract.buildDocumentUriUsingTree(tree, "b")
        repeat(2) { assertEquals("the bytes", read(context.contentResolver.openFileDescriptor(uri, "r")!!)) }
        for (mode in listOf("w", "wt", "rw")) {
            assertThrows(mode, FileNotFoundException::class.java) { context.contentResolver.openFileDescriptor(uri, mode) }
        }
        assertThrows(FileNotFoundException::class.java) {
            context.contentResolver.openFileDescriptor(DocumentsContract.buildDocumentUriUsingTree(tree, "top"), "r")
        }
    }

    @Test
    fun noCopyOfADocumentIsLeftInTheAppsCache() {
        FixtureTreeProvider.folder("top", "Top")
        FixtureTreeProvider.document("b", "b.txt", "top", "the bytes".toByteArray())
        val uri = DocumentsContract.buildDocumentUriUsingTree(FixtureTreeProvider.treeUri(context, "top"), "b")
        val descriptor = context.contentResolver.openFileDescriptor(uri, "r")!!
        assertEquals("the copy is gone while its descriptor is open", emptyList<String>(), copies())
        assertEquals("the bytes", read(descriptor))
    }

    @Test
    fun aTreeReachesItsOwnDocumentsOnly() {
        FixtureTreeProvider.folder("top", "Top")
        FixtureTreeProvider.folder("sub", "Sub", "top")
        FixtureTreeProvider.document("inner", "inner.txt", "sub", byteArrayOf(1))
        FixtureTreeProvider.document("outer", "outer.txt", "top", byteArrayOf(2))
        val top = FixtureTreeProvider.treeUri(context, "top")
        val sub = FixtureTreeProvider.treeUri(context, "sub")
        // A document below the tree's folder, at any depth, is in the tree.
        assertEquals(1, rows(DocumentsContract.buildDocumentUriUsingTree(top, "inner")).size)
        assertEquals(1, rows(DocumentsContract.buildDocumentUriUsingTree(sub, "inner")).size)
        // Its folder's parent, the parent's other documents and documents that are not there are not.
        for (id in listOf("top", "outer", "missing")) {
            assertThrows(id, SecurityException::class.java) { rows(DocumentsContract.buildDocumentUriUsingTree(sub, id)) }
        }
        assertThrows(SecurityException::class.java) {
            context.contentResolver.openFileDescriptor(DocumentsContract.buildDocumentUriUsingTree(sub, "outer"), "r")
        }
    }

    @Test
    fun aTreeWhoseFolderIsNotThereHasNothing() {
        val gone = FixtureTreeProvider.treeUri(context, "gone")
        assertNull(context.contentResolver.query(DocumentsContract.buildDocumentUriUsingTree(gone, "gone"), COLUMNS, null, null))
        assertNull(context.contentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(gone, "gone"), COLUMNS, null, null))
        assertThrows(FileNotFoundException::class.java) {
            context.contentResolver.openFileDescriptor(DocumentsContract.buildDocumentUriUsingTree(gone, "gone"), "r")
        }
    }

    @Test
    fun aHeldOpenWaitsUntilTheTestReleasesIt() {
        val hold = FixtureTreeProvider.Hold()
        val uri = held(hold)
        val open = opens.submit(Callable { read(context.contentResolver.openFileDescriptor(uri, "r")!!) })
        assertTrue(hold.reached.await(5, TimeUnit.SECONDS))
        assertThrows(TimeoutException::class.java) { open.get(300, TimeUnit.MILLISECONDS) }
        assertEquals("still waiting", 1L, hold.ended.count)
        hold.release.countDown()
        assertEquals("held", open.get(5, TimeUnit.SECONDS))
        assertEquals("no longer waiting", 0L, hold.ended.count)
        assertEquals("never cancelled", 1L, hold.cancelled.count)
    }

    @Test
    fun aHeldOpenEndsWhenItsSignalIsCancelled() {
        val hold = FixtureTreeProvider.Hold()
        val uri = held(hold)
        val signal = CancellationSignal()
        val open = opens.submit(Callable { openThroughClient(uri, signal) })
        assertTrue(hold.reached.await(5, TimeUnit.SECONDS))
        signal.cancel()
        val failure = assertThrows(ExecutionException::class.java) { open.get(5, TimeUnit.SECONDS) }
        assertTrue(failure.cause.toString(), failure.cause is OperationCanceledException)
        assertEquals("the provider saw the signal cancelled", 0L, hold.cancelled.count)
        assertEquals("and stopped waiting", 0L, hold.ended.count)
    }

    @Test
    fun aHeldOpenThatIgnoresItsSignalWaitsForItsReleaseAnyway() {
        val hold = FixtureTreeProvider.Hold(ignoresSignal = true)
        val uri = held(hold)
        val signal = CancellationSignal()
        val open = opens.submit(Callable { openThroughClient(uri, signal) })
        assertTrue(hold.reached.await(5, TimeUnit.SECONDS))
        signal.cancel()
        assertTrue("the provider sees the signal cancelled", hold.cancelled.await(5, TimeUnit.SECONDS))
        assertThrows(TimeoutException::class.java) { open.get(300, TimeUnit.MILLISECONDS) }
        assertEquals("but waits on", 1L, hold.ended.count)
        hold.release.countDown()
        assertEquals("held", open.get(5, TimeUnit.SECONDS))
    }

    @Test
    fun resetReleasesEveryHeldOpenAndEmptiesTheTree() {
        val hold = FixtureTreeProvider.Hold(ignoresSignal = true)
        val uri = held(hold)
        val open = opens.submit(Callable { read(context.contentResolver.openFileDescriptor(uri, "r")!!) })
        assertTrue(hold.reached.await(5, TimeUnit.SECONDS))
        FixtureTreeProvider.reset()
        assertEquals("an open in progress ends with the document it found", "held", open.get(5, TimeUnit.SECONDS))
        assertNull(context.contentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(FixtureTreeProvider.treeUri(context, "top"), "top"), COLUMNS, null, null))
    }

    /** The copies of documents in the app's cache. */
    private fun copies() = context.cacheDir.list().orEmpty().filter { it.startsWith("fixture-tree") }

    private fun declared() = context.packageManager.getProviderInfo(ComponentName(context, FixtureTreeProvider::class.java), 0)

    /** A document "held.txt" whose opens wait on [hold]. */
    private fun held(hold: FixtureTreeProvider.Hold): Uri {
        FixtureTreeProvider.folder("top", "Top")
        FixtureTreeProvider.document("held", "held.txt", "top", "held".toByteArray(), hold)
        return DocumentsContract.buildDocumentUriUsingTree(FixtureTreeProvider.treeUri(context, "top"), "held")
    }

    /** Opens [uri] as the app's document opener does, through the provider's client, which passes [signal] on. */
    private fun openThroughClient(uri: Uri, signal: CancellationSignal): String =
        context.contentResolver.acquireUnstableContentProviderClient(uri)!!.use { read(it.openFile(uri, "r", signal)!!) }

    private fun read(descriptor: ParcelFileDescriptor): String =
        ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes().decodeToString() }

    /** Each row's ID, name, type and size. */
    private fun rows(uri: Uri): List<List<Any?>> = context.contentResolver.query(uri, COLUMNS, null, null)!!.use { cursor ->
        buildList {
            while (cursor.moveToNext()) {
                add(listOf(cursor.getString(0), cursor.getString(1), cursor.getString(2), if (cursor.isNull(3)) null else cursor.getLong(3)))
            }
        }
    }

    private companion object {
        const val DOCUMENT_TYPE = "application/octet-stream"
        val COLUMNS = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE)
    }
}
