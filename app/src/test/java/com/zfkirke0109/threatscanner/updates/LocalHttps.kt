package com.zfkirke0109.threatscanner.updates

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.Closeable
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/**
 * An HTTPS server on 127.0.0.1 with a certificate made for this test run, which only [sockets] trusts. Each request
 * goes to [handler], which tests replace as they go.
 */
class LocalHttps : Closeable {
    @Volatile
    var handler: (HttpExchange) -> Unit = { it.sendResponseHeaders(404, -1) }

    /** Paths requested so far, in order. */
    val requests: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())

    private val keys: KeyStore = keyStore()
    private val context = SSLContext.getInstance("TLS").apply {
        val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, PASSWORD) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(keys) }
        init(keyManagers.keyManagers, trust.trustManagers, null)
    }
    private val executor = Executors.newCachedThreadPool()
    private val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0).apply {
        httpsConfigurator = HttpsConfigurator(context)
        createContext("/") { exchange ->
            try {
                requests += exchange.requestURI.path
                handler(exchange)
            } finally {
                exchange.close()
            }
        }
        executor = this@LocalHttps.executor
        start()
    }

    /** Trusts this server's certificate and nothing else. */
    val sockets: SSLSocketFactory = context.socketFactory

    val port: Int get() = server.address.port

    val baseUrl: String get() = "https://127.0.0.1:$port/"

    /** Serves files under [root] by request path; anything else is a 404. */
    fun serve(root: File) {
        handler = { exchange ->
            val file = File(root, exchange.requestURI.path.removePrefix("/"))
            if (file.isFile && file.canonicalPath.startsWith(root.canonicalPath + File.separator)) {
                val bytes = file.readBytes()
                exchange.sendResponseHeaders(200, bytes.size.toLong())
                exchange.responseBody.write(bytes)
            } else {
                exchange.sendResponseHeaders(404, -1)
            }
        }
    }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
        executor.awaitTermination(5, TimeUnit.SECONDS)
    }

    private companion object {
        val PASSWORD = "local-test-only".toCharArray()

        /** A new self-signed key for 127.0.0.1, made with the test JDK's keytool. */
        fun keyStore(): KeyStore {
            val dir = Files.createTempDirectory("local-https").toFile()
            try {
                val file = File(dir, "server.p12")
                val keytool = File(System.getProperty("java.home"), "bin/keytool").path
                val process = ProcessBuilder(
                    keytool, "-genkeypair", "-keystore", file.path, "-storetype", "PKCS12",
                    "-storepass", String(PASSWORD), "-keypass", String(PASSWORD), "-alias", "server",
                    "-keyalg", "EC", "-groupname", "secp256r1", "-validity", "2", "-dname", "CN=127.0.0.1",
                    "-ext", "SAN=ip:127.0.0.1",
                ).redirectErrorStream(true).start()
                val output = process.inputStream.readBytes().decodeToString()
                check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { "keytool failed: $output" }
                return KeyStore.getInstance("PKCS12").apply { file.inputStream().use { load(it, PASSWORD) } }
            } finally {
                dir.deleteRecursively()
            }
        }
    }
}
