package com.zfkirke0109.threatscanner.updates

import com.zfkirke0109.threatscanner.update.TufBridge
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URISyntaxException
import java.time.Duration
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * The TUF client's only network access: HTTPS to the repository's origin, no redirects and no caches, at most
 * `maxBytes + 1` bytes read, and a deadline per request. Requests carry a fixed User-Agent instead of the
 * platform's, which names the device model and OS build. A 404 means the document does not exist; every other
 * failure is an [IOException], which the bridge reports as a transport failure. [sockets] replaces the system's
 * trusted certificates; only tests pass it.
 */
class HttpsFetcher(
    repositoryUrl: String,
    private val sockets: SSLSocketFactory? = null,
    private val connectTimeout: Duration = Duration.ofSeconds(15),
    private val readTimeout: Duration = Duration.ofSeconds(30),
    private val deadline: Duration = Duration.ofMinutes(2),
) : TufBridge.Fetcher {
    private val origin = origin(URI(repositoryUrl)) ?: throw IllegalArgumentException("$repositoryUrl is not an https URL")

    override fun fetch(url: String, maxBytes: Long): ByteArray? {
        val started = System.nanoTime()
        val uri = try {
            URI(url)
        } catch (e: URISyntaxException) {
            throw IOException("Unreadable URL", e)
        }
        if (origin(uri) != origin) throw IOException("$url is outside the repository")
        val connection = uri.toURL().openConnection() as HttpsURLConnection
        sockets?.let { connection.sslSocketFactory = it }
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.connectTimeout = connectTimeout.toMillis().toInt()
        connection.readTimeout = readTimeout.toMillis().toInt()
        // No transparent decompression: the size limit applies to what is on the wire.
        connection.setRequestProperty("Accept-Encoding", "identity")
        connection.setRequestProperty("User-Agent", USER_AGENT)
        try {
            return when (val status = connection.responseCode) {
                HttpURLConnection.HTTP_OK -> connection.inputStream.use { read(it, maxBytes, started) }
                HttpURLConnection.HTTP_NOT_FOUND -> null
                else -> throw IOException("HTTP $status for $url")
            }
        } finally {
            connection.disconnect()
        }
    }

    /** At most [maxBytes] + 1 bytes: one byte over the limit is enough for the caller to refuse the document. */
    private fun read(input: InputStream, maxBytes: Long, started: Long): ByteArray {
        val limit = if (maxBytes >= MAX_ARRAY) MAX_ARRAY else (maxBytes + 1).toInt()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() < limit) {
            if (System.nanoTime() - started > deadline.toNanos()) throw IOException("The download took longer than $deadline")
            val read = input.read(buffer, 0, minOf(buffer.size, limit - out.size()))
            if (read < 0) break
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    private companion object {
        const val MAX_ARRAY = Int.MAX_VALUE - 8

        /** The client and the catalog reader version it implements; nothing about the device. */
        const val USER_AGENT = "ThreatScannerUpdate/1"

        /** host:port of an https URL, or null for any other URL. */
        fun origin(uri: URI): String? {
            if (!uri.scheme.equals("https", ignoreCase = true) || uri.host == null) return null
            return uri.host.lowercase() + ":" + (if (uri.port == -1) 443 else uri.port)
        }
    }
}
