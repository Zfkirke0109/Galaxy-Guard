package com.zfkirke0109.threatscanner.updates

import java.io.IOException
import java.time.Duration
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The TUF client's only network access: one HTTPS origin, no redirects or caches, bounded size and time. */
class HttpsFetcherTest {
    @get:Rule val tmp = TemporaryFolder()

    private val server = LocalHttps()
    private val fetcher = HttpsFetcher(server.baseUrl, server.sockets)

    @After
    fun stop() = server.close()

    @Test
    fun aDocumentIsReturnedWhole() {
        val root = tmp.newFolder("repo")
        val bytes = ByteArray(5_000) { (it % 251).toByte() }
        root.resolve("metadata").mkdirs()
        root.resolve("metadata/timestamp.json").writeBytes(bytes)
        server.serve(root)
        assertArrayEquals(bytes, fetcher.fetch(server.baseUrl + "metadata/timestamp.json", 5_000))
    }

    @Test
    fun aMissingDocumentIsNull() {
        server.serve(tmp.newFolder("empty"))
        assertNull(fetcher.fetch(server.baseUrl + "metadata/2.root.json", 1_000))
    }

    @Test
    fun anyOtherStatusIsATransportFailure() {
        for (status in listOf(204, 304, 403, 410, 500, 503)) {
            server.handler = { it.sendResponseHeaders(status, -1) }
            assertThrows("HTTP $status", IOException::class.java) { fetcher.fetch(server.baseUrl + "metadata/timestamp.json", 1_000) }
        }
    }

    @Test
    fun requestsNameOnlyTheClient() {
        var headers: Map<String, List<String>> = emptyMap()
        server.handler = { exchange ->
            headers = exchange.requestHeaders.mapKeys { it.key.lowercase() }
            exchange.sendResponseHeaders(404, -1)
        }
        fetcher.fetch(server.baseUrl + "metadata/timestamp.json", 1_000)
        // Android's default User-Agent names the device model and OS build; the update host needs neither.
        assertEquals(listOf("ThreatScannerUpdate/1"), headers["user-agent"])
        assertEquals(listOf("identity"), headers["accept-encoding"])
        assertNull(headers["cookie"])
    }

    @Test
    fun aRedirectIsNotFollowed() {
        server.handler = { exchange ->
            if (exchange.requestURI.path == "/moved") {
                exchange.sendResponseHeaders(200, 2)
                exchange.responseBody.write("{}".toByteArray())
            } else {
                exchange.responseHeaders.add("Location", server.baseUrl + "moved")
                exchange.sendResponseHeaders(302, -1)
            }
        }
        assertThrows(IOException::class.java) { fetcher.fetch(server.baseUrl + "metadata/timestamp.json", 1_000) }
        assertEquals(listOf("/metadata/timestamp.json"), server.requests.toList())
    }

    @Test
    fun onlyTheRepositoryOriginIsFetched() {
        server.handler = { it.sendResponseHeaders(200, 0) }
        for (url in listOf(
            "http://127.0.0.1:${server.port}/metadata/timestamp.json",
            "https://localhost:${server.port}/metadata/timestamp.json",
            "https://127.0.0.1:${server.port + 1}/metadata/timestamp.json",
            "https://127.0.0.1/metadata/timestamp.json",
            "ftp://127.0.0.1:${server.port}/metadata/timestamp.json",
        )) {
            assertThrows(url, IOException::class.java) { fetcher.fetch(url, 1_000) }
        }
        assertEquals(emptyList<String>(), server.requests.toList())
    }

    @Test
    fun readingStopsOneByteAfterTheLimit() {
        val body = ByteArray(100_000) { 'x'.code.toByte() }
        for (length in listOf(body.size.toLong(), 0L)) { // a declared length, then chunked
            server.handler = { exchange ->
                exchange.sendResponseHeaders(200, length)
                exchange.responseBody.write(body)
            }
            val fetched = fetcher.fetch(server.baseUrl + "targets/big", 100)!!
            assertEquals("declared length $length", 101, fetched.size)
        }
    }

    @Test
    fun aStalledServerTimesOut() {
        val impatient = HttpsFetcher(server.baseUrl, server.sockets, readTimeout = Duration.ofMillis(300))
        server.handler = { Thread.sleep(3_000) }
        val started = System.nanoTime()
        assertThrows(IOException::class.java) { impatient.fetch(server.baseUrl + "metadata/timestamp.json", 1_000) }
        assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(2))
    }

    @Test
    fun aTricklingServerMeetsTheDeadline() {
        val hurried = HttpsFetcher(server.baseUrl, server.sockets, deadline = Duration.ofMillis(500))
        server.handler = { exchange ->
            exchange.sendResponseHeaders(200, 100)
            repeat(100) {
                exchange.responseBody.write('x'.code)
                exchange.responseBody.flush()
                Thread.sleep(50)
            }
        }
        val started = System.nanoTime()
        assertThrows(IOException::class.java) { hurried.fetch(server.baseUrl + "targets/slow", 1_000) }
        assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(2))
    }

    @Test
    fun anUntrustedCertificateIsRefused() {
        server.handler = { it.sendResponseHeaders(200, 0) }
        val systemTrust = HttpsFetcher(server.baseUrl)
        assertThrows(IOException::class.java) { systemTrust.fetch(server.baseUrl + "metadata/timestamp.json", 1_000) }
    }
}
