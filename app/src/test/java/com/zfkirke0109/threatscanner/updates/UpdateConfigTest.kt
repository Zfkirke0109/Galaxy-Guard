package com.zfkirke0109.threatscanner.updates

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Issue 07: a build has an update path only when it was given both a repository and the root it trusts first. */
@RunWith(RobolectricTestRunner::class)
class UpdateConfigTest {
    @Test
    fun theTestBuildHasNoUpdateRepository() {
        assertNull(UpdateConfig.load(RuntimeEnvironment.getApplication().assets))
    }

    @Test
    fun noFilesMeanNoUpdatePath() {
        assertNull(UpdateConfig.from(null, null))
    }

    @Test
    fun bothFilesConfigureTheRepository() {
        val config = UpdateConfig.from(ROOT, "https://updates.example/feed/\n".toByteArray())!!
        assertArrayEquals(ROOT, config.root)
        assertEquals("https://updates.example/feed/", config.repositoryUrl)
    }

    @Test
    fun halfAConfigurationIsABuildError() {
        for ((root, repository) in listOf(ROOT to null, null to "https://updates.example/".toByteArray())) {
            val thrown = runCatching { UpdateConfig.from(root, repository) }.exceptionOrNull()
            assertEquals(IllegalStateException::class.java, thrown?.javaClass)
            assertEquals("A build with updates needs both update/root.json and update/repository.txt", thrown?.message)
        }
    }

    @Test
    fun theRepositoryIsAnHttpsDirectory() {
        val refused = listOf(
            "http://updates.example/", "https://updates.example", "https://updates.example/feed", "ftp://updates.example/",
            "https:///feed/", "https://user@updates.example/", "https://updates.example/?generation=2/",
            "https://updates.example/#latest/", "https://updates example/", "", "/feed/",
        )
        for (url in refused) {
            val thrown = runCatching { UpdateConfig.from(ROOT, url.toByteArray()) }.exceptionOrNull()
            assertEquals(url, IllegalArgumentException::class.java, thrown?.javaClass)
        }
        assertEquals("https://10.0.2.2:8443/", UpdateConfig.from(ROOT, "https://10.0.2.2:8443/".toByteArray())!!.repositoryUrl)
    }

    private companion object {
        val ROOT = """{"signed":{"_type":"root"}}""".toByteArray()
    }
}
