package com.zfkirke0109.threatscanner

import android.content.Context
import android.content.pm.ProviderInfo
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import com.zfkirke0109.threatscanner.performance.BenignData
import java.io.FileNotFoundException
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 13.3: the debug fixture provider serves a file of harmless data to the performance harness, either as the file's
 * own descriptor, as a provider of local files does, or streamed through a pipe. It counts the opens of each, so the
 * harness can tell that a scan has reached its data. Robolectric stands a temporary file in for a pipe, so the streamed
 * form is checked on a device, where the harness compares each scan's digest with the data's.
 */
@RunWith(RobolectricTestRunner::class)
class FixtureProviderTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()

    private lateinit var provider: FixtureProvider

    @Before
    fun register() {
        provider = Robolectric.buildContentProvider(FixtureProvider::class.java)
            .create(ProviderInfo().apply { authority = context.packageName + ".fixtures" }).get()
    }

    @After
    fun reset() = FixtureProvider.reset()

    @Test
    fun aFileServedDirectlyIsOpenedAsItself() {
        val file = tmp.newFile("data")
        BenignData.write(file, 100_003)
        val served = FixtureProvider.serveFile("direct", file, direct = true)
        assertEquals(0, served.opens.get())
        repeat(2) { time ->
            val descriptor = context.contentResolver.openFileDescriptor(FixtureProvider.uri(context, "direct"), "r")!!
            assertEquals("the descriptor is the file's own", file.length(), descriptor.statSize)
            val bytes = ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes() }
            assertArrayEquals(file.readBytes(), bytes)
            assertEquals(time + 1, served.opens.get())
        }
    }

    @Test
    fun aDirectDescriptorIsTheFileItselfAndNotACopy() {
        val file = tmp.newFile("data")
        file.writeText("first")
        FixtureProvider.serveFile("direct", file, direct = true)
        val descriptor = context.contentResolver.openFileDescriptor(FixtureProvider.uri(context, "direct"), "r")!!
        // A copy, had one been made, is whole by now.
        Thread.sleep(100)
        file.appendText(" and more")
        assertEquals("first and more", ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes().decodeToString() })
    }

    @Test
    fun eachServedFileCountsItsOwnOpens() {
        val one = FixtureProvider.serveFile("one", tmp.newFile("one"), direct = true)
        val two = FixtureProvider.serveFile("two", tmp.newFile("two"), direct = false)
        context.contentResolver.openFileDescriptor(FixtureProvider.uri(context, "one"), "r")!!.close()
        assertEquals(1, one.opens.get())
        assertEquals(0, two.opens.get())
    }

    /**
     * Asked to open a served file with a signal already stopped, the provider refuses, as for a scripted document. The
     * provider's client refuses such a signal before it asks the provider, so the provider itself is asked here.
     */
    @Test
    fun aCancelledOpenOfAServedFileIsRefused() {
        FixtureProvider.serveFile("data", tmp.newFile("data"), direct = true)
        val uri = FixtureProvider.uri(context, "data")
        assertThrows(OperationCanceledException::class.java) { provider.openFile(uri, "r", CancellationSignal().apply { cancel() }) }
    }

    /** A scripted document is as long as its script says, whatever is sent. The provider answers about no other. */
    @Test
    fun aScriptedDocumentHasTheSizeItsScriptGives() {
        FixtureProvider.serve("short", FixtureProvider.Script(ByteArray(3), size = 5))
        FixtureProvider.serve("unknown", FixtureProvider.Script(ByteArray(3)))
        FixtureProvider.serveFile("file", tmp.newFile("file"), direct = true)
        fun size(name: String): Long? = context.contentResolver.query(FixtureProvider.uri(context, name), arrayOf(OpenableColumns.SIZE), null, null)
            ?.use { row -> if (row.moveToFirst()) row.getLong(row.getColumnIndexOrThrow(OpenableColumns.SIZE)) else null }
        assertEquals(listOf(5L, null, null, null), listOf("short", "unknown", "file", "missing").map(::size))
    }

    @Test
    fun aServedFileIsReadOnlyAndGoneAfterAReset() {
        FixtureProvider.serveFile("data", tmp.newFile("data"), direct = true)
        val uri = FixtureProvider.uri(context, "data")
        assertThrows(FileNotFoundException::class.java) { context.contentResolver.openFileDescriptor(uri, "w") }
        FixtureProvider.reset()
        assertThrows(FileNotFoundException::class.java) { context.contentResolver.openFileDescriptor(uri, "r") }
    }
}
