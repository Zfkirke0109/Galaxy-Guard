package com.zfkirke0109.threatscanner.data

import android.content.Context
import com.zfkirke0109.threatscanner.data.Snapshots.FIRST_SEED
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Upgrading from the starter release, and one store for the whole process. */
@RunWith(RobolectricTestRunner::class)
class AppEvidenceTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()

    @Test
    fun theStarterReleasesSeedCopyIsRemovedOnUpgrade() {
        // What the starter release left in no-backup storage: a verified copy of the v1 seed, and AtomicFile's
        // leftovers from an interrupted copy.
        val dir = context.noBackupFilesDir
        val copy = "echap-3a2f7cd2ae119b771ad344c487607a3be1ba23e08156856a9b59ab46d510b22d.sqlite"
        val legacy = listOf(copy, "$copy.bak", "$copy.new").map { File(dir, it).apply { writeText("v1 seed copy") } }
        val unrelated = listOf("echap-notes.sqlite", "keep.txt").map { File(dir, it).apply { writeText("not ours to remove") } }

        val store = AppEvidence(context).store()

        legacy.forEach { assertFalse(it.name, it.exists()) }
        unrelated.forEach { assertTrue(it.name, it.exists()) }
        store.pin().use { reader ->
            assertEquals(1L, reader.generation.generation)
            assertEquals(listOf("echap"), reader.lookup(FIRST_SEED))
        }
        assertEquals(File(dir, "evidence.db"), store.file)
    }

    @Test
    fun oneStoreServesTheProcess() {
        // Readers pin generations in their store; a second store on the same file could delete a pinned one.
        val evidence = AppEvidence(context)
        assertSame(evidence.store(), evidence.store())
    }
}
