package com.zfkirke0109.threatscanner

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Looper
import android.provider.DocumentsContract
import android.view.View
import android.widget.Button
import android.widget.TextView
import com.zfkirke0109.threatscanner.details.Details
import com.zfkirke0109.threatscanner.details.DetailsActivity
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.files.FakeTreeProvider
import com.zfkirke0109.threatscanner.packages.InventoryConsent
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

/**
 * Issue 11.3 on the main screen: each result held in memory gets a details button, which hands that one result to the
 * details screen and opens it. A folder scan's details are not kept once the app has restarted, so after that only its
 * summary shows; a picked file's own result is kept, so its details still open.
 */
@RunWith(RobolectricTestRunner::class)
class MainActivityDetailsTest {
    private val app get() = RuntimeEnvironment.getApplication() as ThreatScannerApp
    private lateinit var provider: FakeTreeProvider

    @Before
    fun register() {
        provider = FakeTreeProvider.register(AUTHORITY)
        provider.folder("root", "Pick")
        provider.document("d1", "self-test.txt", "root", bytes = MARKER)
    }

    private fun MainActivity.visibility(id: Int) = findViewById<View>(id).visibility

    @Test
    fun noDetailsBeforeAResult() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        for (id in listOf(R.id.file_details, R.id.folder_details, R.id.apps_details)) assertEquals(View.GONE, activity.visibility(id))
    }

    @Test
    fun aPickedFileOpensItsDetails() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        pick(activity, DocumentsContract.buildDocumentUri(AUTHORITY, "d1"))
        await(activity.findViewById(R.id.status)) { it.startsWith("Harmless project self-test marker recognized.") }
        assertEquals(View.VISIBLE, activity.visibility(R.id.file_details))
        assertEquals(View.GONE, activity.visibility(R.id.folder_details))
        activity.findViewById<Button>(R.id.file_details).performClick()
        assertOpened(activity)
        val details = app.details as Details.File
        assertEquals(Verdict.SELF_TEST, details.state.report.verdict)
    }

    /** A file that could not be read has no verdict and so no details. */
    @Test
    fun aFileThatWasNotReadHasNoDetails() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        pick(activity, DocumentsContract.buildDocumentUri(AUTHORITY, "missing"))
        val status = activity.findViewById<TextView>(R.id.status)
        await(status) { it != activity.getString(R.string.ready) && it != activity.getString(R.string.busy) }
        assertTrue(activity.findViewById<Button>(R.id.pick).isEnabled)
        assertEquals(View.GONE, activity.visibility(R.id.file_details))
    }

    @Test
    fun aFolderScanOpensItsDetails() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        choose(activity)
        await(activity.findViewById(R.id.folder_status)) { it.startsWith("Folder: ") }
        assertEquals(View.VISIBLE, activity.visibility(R.id.folder_details))
        assertEquals(View.GONE, activity.visibility(R.id.file_details))
        activity.findViewById<Button>(R.id.folder_details).performClick()
        assertOpened(activity)
        val details = app.details as Details.Folder
        assertEquals("Pick", details.result.name)
        assertEquals(listOf(listOf("self-test.txt")), details.result.report.documents.map { it.path })
    }

    @Test
    fun aCheckOfInstalledAppsOpensItsDetails() {
        InventoryConsent.of(app).give()
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        activity.findViewById<Button>(R.id.check_apps).performClick()
        await(activity.findViewById(R.id.apps_status)) { it.startsWith("Checked completely:") }
        assertEquals(View.VISIBLE, activity.visibility(R.id.apps_details))
        activity.findViewById<Button>(R.id.apps_details).performClick()
        assertOpened(activity)
        val details = app.details as Details.Apps
        assertTrue(details.result.reports.isNotEmpty())
    }

    /**
     * After a restart, a folder scan has only its summary, so no details; a picked file's own result was kept, and its
     * details open, saying that the files inside were not kept.
     */
    @Test
    fun afterARestartOnlyWhatWasKeptHasDetails() {
        val first = Robolectric.buildActivity(MainActivity::class.java).setup()
        pick(first.get(), DocumentsContract.buildDocumentUri(AUTHORITY, "d1"))
        await(first.get().findViewById(R.id.status)) { it.startsWith("Harmless project self-test marker recognized.") }
        choose(first.get())
        await(first.get().findViewById(R.id.folder_status)) { it.startsWith("Folder: ") }
        val saved = Bundle()
        first.saveInstanceState(saved).pause().stop().destroy()
        app.details = null

        val restored = Robolectric.buildActivity(MainActivity::class.java).setup(saved).get()
        assertEquals(View.GONE, restored.visibility(R.id.folder_details))
        assertEquals(View.VISIBLE, restored.visibility(R.id.file_details))
        restored.findViewById<Button>(R.id.file_details).performClick()
        assertOpened(restored)
        val details = app.details as Details.File
        assertEquals(Coverage.COMPLETE, details.state.report.coverage)
    }

    private fun assertOpened(activity: MainActivity) {
        val started = shadowOf(activity).nextStartedActivity
        assertEquals(DetailsActivity::class.java.name, started.component?.className)
        assertNull(started.extras)
    }

    /** Taps "Choose a file", which asks for files of every type, and chooses [choice] in the system file picker. */
    private fun pick(activity: MainActivity, choice: Uri) {
        activity.findViewById<Button>(R.id.pick).performClick()
        val started = shadowOf(activity).nextStartedActivityForResult
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, started.intent.action)
        assertArrayEquals(arrayOf("*/*"), started.intent.getStringArrayExtra(Intent.EXTRA_MIME_TYPES))
        shadowOf(activity).receiveResult(started.intent, Activity.RESULT_OK, Intent().setData(choice))
    }

    /** Taps "Scan a folder" and chooses the provider's folder in the system folder picker. */
    private fun choose(activity: MainActivity) {
        activity.findViewById<Button>(R.id.pick_folder).performClick()
        val started = shadowOf(activity).nextStartedActivityForResult
        assertEquals(Intent.ACTION_OPEN_DOCUMENT_TREE, started.intent.action)
        shadowOf(activity).receiveResult(started.intent, Activity.RESULT_OK,
            Intent().setData(DocumentsContract.buildTreeDocumentUri(AUTHORITY, "root")))
    }

    private fun await(status: TextView, done: (String) -> Boolean) {
        shadowOf(Looper.getMainLooper()).idle()
        val deadline = System.nanoTime() + 30_000_000_000
        while (!done(status.text.toString()) && System.nanoTime() < deadline) {
            Thread.sleep(20)
            shadowOf(Looper.getMainLooper()).idle()
        }
        assertTrue(status.text.toString(), done(status.text.toString()))
    }

    private companion object {
        const val AUTHORITY = "com.zfkirke0109.threatscanner.test.details"
        val MARKER = "Android Threat Scanner benign self-test v1\n".toByteArray()
    }
}
