package com.zfkirke0109.threatscanner

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Looper
import android.provider.DocumentsContract
import android.view.View
import android.widget.Button
import android.widget.TextView
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.files.FakeTreeProvider
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowToast

/**
 * Issue 11.2 on the main screen: "Scan a folder" opens the system folder picker, scans the folder chosen there one file
 * at a time as a picked file is checked, and shows what it found. Nothing else reads while it runs, and it can be
 * stopped.
 */
@RunWith(RobolectricTestRunner::class)
class MainActivityFolderTest {
    private lateinit var provider: FakeTreeProvider
    private val tree = DocumentsContract.buildTreeDocumentUri(AUTHORITY, "root")

    @Before
    fun register() {
        provider = FakeTreeProvider.register(AUTHORITY)
        provider.folder("root", "Pick")
    }

    @Test
    fun scanningAFolderShowsWhatWasFound() {
        provider.document("d1", "self-test.txt", "root", bytes = MARKER)
        provider.document("d2", "ordinary.txt", "root", bytes = "An ordinary file.\n".toByteArray())
        provider.folder("f1", "sub", "root")
        provider.document("d3", "notes.txt", "f1", bytes = "Notes.\n".toByteArray())
        provider.document("d4", "cloud.txt", "root", sync = 0)
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val pickFolder = activity.findViewById<Button>(R.id.pick_folder)
        val stopFolder = activity.findViewById<Button>(R.id.stop_folder)
        val status = activity.findViewById<TextView>(R.id.folder_status)
        val pick = activity.findViewById<Button>(R.id.pick)
        val checkApps = activity.findViewById<Button>(R.id.check_apps)
        assertEquals(activity.getString(R.string.folder_ready), status.text.toString())
        assertEquals(View.GONE, stopFolder.visibility)

        choose(activity, pickFolder)
        // One read at a time: no other scan starts while the folder is scanned.
        assertFalse(pickFolder.isEnabled)
        assertFalse(pick.isEnabled)
        assertFalse(checkApps.isEnabled)
        assertEquals(View.VISIBLE, stopFolder.visibility)

        await(status) { it.startsWith("Folder: ") }
        assertEquals(
            listOf(
                "Folder: Pick",
                "A file in this folder is the harmless project self-test marker. This folder was not checked completely.",
                "3 of 4 files were checked.",
                "",
                "Findings",
                "$BULLET self-test.txt",
                "  Harmless project self-test marker recognized.",
                "  SHA-256 ${DigestScanner.SELF_TEST}",
                "  Project self-test marker · exact file hash · from project-self-test · record self-test-v1",
                "",
                "Not checked",
                "Not stored on this phone, so not downloaded or checked (1):",
                "$BULLET cloud.txt",
                "",
                "Checked against generation 1: echap revision 426156175adc84af7fbdd41486c046f9ecb40436, 2026-10-20T19:19:33Z.",
                "Project rules: revision 1",
            ),
            status.text.lines(),
        )
        assertTrue(pickFolder.isEnabled)
        assertTrue(pick.isEnabled)
        assertTrue(checkApps.isEnabled)
        assertEquals(View.GONE, stopFolder.visibility)
    }

    /** Stopping cancels the read in progress; what was checked before it stays, and the rest is counted. */
    @Test
    fun stoppingAScanKeepsWhatItChecked() {
        provider.document("d1", "a.txt", "root", bytes = "First.\n".toByteArray())
        provider.document("d2", "b.txt", "root", bytes = "Second.\n".toByteArray())
        val opening = CountDownLatch(1)
        val release = CountDownLatch(1)
        provider.beforeOpen = { id ->
            if (id == "d2") {
                opening.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
        }
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val pickFolder = activity.findViewById<Button>(R.id.pick_folder)
        val stopFolder = activity.findViewById<Button>(R.id.stop_folder)
        val status = activity.findViewById<TextView>(R.id.folder_status)

        choose(activity, pickFolder)
        assertTrue("the scan reached the second file", opening.await(30, TimeUnit.SECONDS))
        stopFolder.performClick()
        assertEquals("Stopping the scan$ELLIPSIS", status.text.toString())
        assertFalse(stopFolder.isEnabled)
        release.countDown()

        await(status) { it.startsWith("Folder: ") }
        assertEquals(
            listOf(
                "Folder: Pick",
                "You stopped the scan before it finished.",
                "Nothing that was checked matched this database, but this folder was not checked completely, so there is no result for all of it.",
                "1 of 2 files were checked.",
                "",
                "Not checked",
                "Not checked: the scan was stopped (1):",
                "$BULLET b.txt",
                "",
                "Checked against generation 1: echap revision 426156175adc84af7fbdd41486c046f9ecb40436, 2026-10-20T19:19:33Z.",
                "Project rules: revision 1",
            ),
            status.text.lines(),
        )
    }

    /** Only a folder tree from a documents provider is scanned: neither one document nor a file path is. */
    @Test
    fun aChoiceThatIsNotAFolderTreeIsNotScanned() {
        provider.document("d1", "a.txt", "root")
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val pickFolder = activity.findViewById<Button>(R.id.pick_folder)
        val status = activity.findViewById<TextView>(R.id.folder_status)
        for (choice in listOf(DocumentsContract.buildDocumentUri(AUTHORITY, "d1"), Uri.parse("file:///tree/root"))) {
            choose(activity, pickFolder, choice)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(choice.toString(), activity.getString(R.string.folder_unavailable), status.text.toString())
            assertTrue(pickFolder.isEnabled)
        }
        assertEquals(emptyList<List<String>?>(), provider.projections)
    }

    /** Android's documents app shows both pickers. A phone can lack it, or have it turned off by its owner or an administrator. */
    @Test
    fun aPhoneWithoutAFilePickerGetsAMessageInstead() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        // Robolectric then starts only activities that some installed app declares; nothing here declares a picker.
        shadowOf(RuntimeEnvironment.getApplication()).checkActivities(true)
        for (id in listOf(R.id.pick, R.id.pick_folder)) {
            ShadowToast.reset()
            activity.findViewById<Button>(id).performClick()
            assertEquals("This phone has no file picker, or it is turned off.", ShadowToast.getTextOfLatestToast())
            assertTrue(activity.findViewById<Button>(id).isEnabled)
        }
        assertEquals(activity.getString(R.string.ready), activity.findViewById<TextView>(R.id.status).text.toString())
        assertEquals(activity.getString(R.string.folder_ready), activity.findViewById<TextView>(R.id.folder_status).text.toString())
    }

    /** Taps "Scan a folder" and chooses [choice], the provider's folder unless another is given, in the system picker. */
    private fun choose(activity: MainActivity, pickFolder: Button, choice: Uri = tree) {
        pickFolder.performClick()
        val started = shadowOf(activity).nextStartedActivityForResult
        assertEquals(Intent.ACTION_OPEN_DOCUMENT_TREE, started.intent.action)
        shadowOf(activity).receiveResult(started.intent, Activity.RESULT_OK, Intent().setData(choice))
    }

    private fun await(status: TextView, done: (String) -> Boolean) {
        shadowOf(Looper.getMainLooper()).idle()
        val deadline = System.nanoTime() + 30_000_000_000
        while (!done(status.text.toString()) && System.nanoTime() < deadline) {
            Thread.sleep(20)
            shadowOf(Looper.getMainLooper()).idle()
        }
    }

    private companion object {
        const val AUTHORITY = "com.zfkirke0109.threatscanner.test.folders"
        val MARKER = "Android Threat Scanner benign self-test v1\n".toByteArray()
        val BULLET = Char(0x2022)
        val ELLIPSIS = Char(0x2026)
    }
}
