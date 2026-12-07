package com.zfkirke0109.threatscanner.data

import com.zfkirke0109.threatscanner.engine.rules.RuleFormatException
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Issue 10.4: the app bundles the repository's rule set and reads it within the format's bounds. */
@RunWith(RobolectricTestRunner::class)
class BundledRulesTest {
    @Test
    fun theBundledRuleSetIsTheRepositorysOwn() {
        val repository = File(System.getProperty("user.dir")!!).resolveSibling("rules").resolve("rules.json")
        val shipped = RuleSet.parse(repository.readBytes())
        val bundled = BundledRules.read(RuntimeEnvironment.getApplication().assets)
        assertEquals(shipped.revision, bundled.revision)
        assertEquals(shipped.rules.map { it.summary() }, bundled.rules.map { it.summary() })
    }

    /** A rule set over the limit is refused after reading one byte past it, never read whole. */
    @Test
    fun aRuleSetOverTheLimitIsRefusedWithoutReadingItAll() {
        var read = 0L
        val endless = object : InputStream() {
            override fun read(): Int = if (read++ < Long.MAX_VALUE) ' '.code else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill(' '.code.toByte(), off, off + len)
                read += len
                return len
            }
        }
        val refused = assertThrows(RuleFormatException::class.java) { BundledRules.parse(endless) }
        assertEquals("A rule set is at most ${RuleSet.MAX_BYTES} bytes", refused.message)
        assertTrue("read $read bytes", read <= RuleSet.MAX_BYTES + 1L)
        val empty = """{"format":"ats-rules-v1","revision":3,"rules":[]}""".toByteArray()
        assertEquals(3L, BundledRules.parse(ByteArrayInputStream(empty + ByteArray(RuleSet.MAX_BYTES - empty.size) { ' '.code.toByte() })).revision)
    }
}
