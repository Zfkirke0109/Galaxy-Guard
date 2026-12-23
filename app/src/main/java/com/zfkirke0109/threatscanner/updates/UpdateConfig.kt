package com.zfkirke0109.threatscanner.updates

import android.content.res.AssetManager
import java.io.FileNotFoundException
import java.net.URI
import java.net.URISyntaxException

/**
 * Where this build's signed updates come from (issue 07). The build adds both files when it has the properties
 * `updateRepository` and `updateRoot`, as app/build.gradle.kts says; without them the app has no update path, schedules
 * nothing and scans with the bundled data. [root] is the TUF root.json the app trusts first. [repositoryUrl] is the
 * https directory that holds `metadata/` and `targets/`.
 */
class UpdateConfig private constructor(val root: ByteArray, val repositoryUrl: String) {
    companion object {
        const val ROOT = "update/root.json"
        const val REPOSITORY = "update/repository.txt"

        fun load(assets: AssetManager): UpdateConfig? = from(read(assets, ROOT), read(assets, REPOSITORY))

        /** Null without either file. Only one of them, or an unusable URL, means the build was made wrongly. */
        fun from(root: ByteArray?, repository: ByteArray?): UpdateConfig? {
            if (root == null && repository == null) return null
            check(root != null && repository != null) { "A build with updates needs both $ROOT and $REPOSITORY" }
            val url = repository.toString(Charsets.UTF_8).trim()
            require(isRepositoryUrl(url)) { "$REPOSITORY must hold an https URL that ends in /, without credentials, query or fragment" }
            return UpdateConfig(root, url)
        }

        private fun isRepositoryUrl(url: String): Boolean {
            val uri = try {
                URI(url)
            } catch (unparsable: URISyntaxException) {
                return false
            }
            return uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.rawUserInfo == null &&
                uri.rawQuery == null && uri.rawFragment == null && uri.rawPath.orEmpty().endsWith("/")
        }

        private fun read(assets: AssetManager, path: String): ByteArray? = try {
            assets.open(path).use { it.readBytes() }
        } catch (absent: FileNotFoundException) {
            null
        }
    }
}
