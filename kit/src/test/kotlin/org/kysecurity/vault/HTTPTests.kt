package org.kysecurity.vault

import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.vault.account.HTTPClient
import org.kysecurity.vault.account.HTTPRequest
import org.kysecurity.vault.account.VaultError

/** A server on this machine: `/size/N` sends N bytes in pieces, `/told/N` says beforehand how many, `/away` redirects, `/wait` never answers. */
class HTTPTests {
    private val asked = CountDownLatch(1)
    private val done = CountDownLatch(1)
    private val threads = Executors.newCachedThreadPool()
    private val server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0).apply {
        executor = threads
        createContext("/size/") { exchange ->
            var left = exchange.requestURI.path.substringAfterLast('/').toInt()
            exchange.sendResponseHeaders(200, 0)
            runCatching {
                exchange.responseBody.use { while (left > 0) { it.write(ByteArray(minOf(left, 400)) { 7 }); left -= 400 } }
            }
            exchange.close()
        }
        createContext("/told/") { exchange ->
            val size = exchange.requestURI.path.substringAfterLast('/').toInt()
            exchange.sendResponseHeaders(200, if (size == 0) -1 else size.toLong())
            runCatching { exchange.responseBody.use { it.write(ByteArray(size) { 7 }) } }
            exchange.close()
        }
        createContext("/away") { it.responseHeaders.add("Location", "/size/1"); it.sendResponseHeaders(302, -1); it.close() }
        createContext("/wait") { asked.countDown(); done.await(); it.close() }
        start()
    }
    private val client = HTTPClient(maxBody = 1000)

    @AfterEach fun stop() { done.countDown(); server.stop(0); threads.shutdownNow() }

    private suspend fun get(path: String, limit: Long = Long.MAX_VALUE, isSealed: Boolean = false) = client.send(
        HTTPRequest("GET", "http://127.0.0.1:${server.address.port}$path", maxReply = limit, isSealed = isSealed).header("X-Test", "1"),
    )

    @Test fun readsAnswersUpToTheLimit() {
        fun files() = File(System.getProperty("java.io.tmpdir")).list { _, name -> name.startsWith("answer") }!!.toSet()
        val before = files()
        for ((way, isSealed) in listOf("size" to false, "told" to false, "size" to true, "told" to true)) {
            for (size in listOf(0, 1, 1000)) {
                val reply = runBlocking { get("/$way/$size", isSealed = isSealed) }
                assertEquals(200, reply.status)
                assertTrue(reply.body.contentEquals(ByteArray(size) { 7 }))
            }
            assertEquals(500, runBlocking { get("/$way/500", 500, isSealed) }.body.size)
            val refusal = VaultError.Refused("This is too large for the app.")
            refuses(refusal) { get("/$way/501", 500, isSealed) }
            refuses(refusal) { get("/$way/1001", isSealed = isSealed) }
            refuses(refusal) { get("/$way/900000", isSealed = isSealed) }
        }
        assertEquals(before, files())
        refuses(VaultError.Unreachable) { client.send(HTTPRequest("GET", "http://127.0.0.1:1/")) }
    }

    @Test fun followsNoRedirect() = runBlocking { assertEquals(302, get("/away").status) }

    @Test fun aCancelledRequestEnds() = runBlocking {
        val request = async(kotlinx.coroutines.Dispatchers.IO) { get("/wait") }
        while (!asked.await(0, TimeUnit.SECONDS)) delay(5)
        withTimeout(5_000) { request.cancelAndJoin() }
    }
}
