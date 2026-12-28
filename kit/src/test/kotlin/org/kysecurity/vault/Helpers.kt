package org.kysecurity.vault

import java.io.ByteArrayOutputStream
import java.net.URI
import java.time.Instant
import java.util.Collections
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.fail
import org.kysecurity.vault.account.HTTPReply
import org.kysecurity.vault.account.HTTPRequest
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.Transport
import org.kysecurity.vault.crypto.AES
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.fromBase64
import org.kysecurity.vault.crypto.hmacSHA256
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultAttachment
import org.kysecurity.vault.model.VaultItem

/** `vectors/v1.json` and `v2.json` hold throwaway accounts made with another implementation of both formats. */
object Vectors {
    fun load(name: String): JSON = JSON.parse(javaClass.getResourceAsStream("/vectors/$name.json")!!.readBytes())

    fun userKey(vectors: JSON): VaultKey = VaultKey.decode(vectors["userKey"]!!.string!!.fromBase64()!!)

    /** What a server would answer to a sync of these accounts. */
    fun sync(vectors: JSON): JSON {
        val ciphers = vectors["items"]!!.array!!.mapIndexed { index, item ->
            item["enc"]!!["cipher"]!!.with("id", JSON.Text("item-$index"))
                .with("revisionDate", JSON.Text("2026-12-01T10:00:00.123456Z"))
        }
        var profile = JSON.of("id" to vectors["userId"]!!, "email" to JSON.Text("v@example.test"))
            .with("privateKey", vectors["privateKey"])
        val id = vectors["orgId"]
        val key = vectors["orgKey"]
        if (id != null && key != null) {
            profile = profile.with("organizations", JSON.Arr(listOf(JSON.of("id" to id, "key" to key, "name" to JSON.Text("Team")))))
        }
        val folder = vectors["folder"]!!.with("id", JSON.Text("folder"))
        return JSON.of("profile" to profile, "ciphers" to JSON.Arr(ciphers), "folders" to JSON.Arr(listOf(folder)))
    }

    fun vault(name: String): Vault = load(name).let { Vault.open(sync(it).data, userKey(it)) }
}

fun bytes(hex: String): ByteArray = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

fun randomKey(): VaultKey = VaultKey.decode(randomBytes(64))

/** Runs [block] and checks that it throws exactly [error]. */
fun refuses(error: Exception, block: suspend () -> Unit) {
    try {
        runBlocking { block() }
    } catch (found: Exception) {
        if (error is CryptoError) assertEquals(error.reason, (found as? CryptoError)?.reason) else assertEquals(error, found)
        return
    }
    fail<Unit>("Nothing was refused, expected $error")
}

val HTTPRequest.path: String get() = URI(url).path

/** A server made of a function, which remembers what it was asked. */
class FakeServer(private val answer: (HTTPRequest, Int) -> HTTPReply) {
    val requests: MutableList<HTTPRequest> = Collections.synchronizedList(ArrayList())
    fun count(path: String) = requests.toList().count { it.path == path }
    val transport: Transport = { request ->
        val count = synchronized(requests) { requests.add(request); requests.size }
        yield()
        answer(request, count)
    }
}

fun reply(status: Int, json: JSON = JSON.of(), date: Instant? = null) = HTTPReply(status, json.data, date)

fun session(refresh: String? = "old-refresh", expires: Instant = Instant.now().plusSeconds(3600), token: String = "old") = Session(
    ServerAddress.typed("vault.example.test")!!, "a@example.test", null, "d", token, expires, refresh, isKrotri = false,
)

/** The whole of an attached file. */
fun Vault.open(file: VaultAttachment, item: VaultItem, sealed: ByteArray): ByteArray =
    ByteArrayOutputStream().also { open(file, item, sealed, it) }.toByteArray()

/** An attached file, sealed as a web vault does it. */
fun sealFile(content: ByteArray, key: VaultKey.AesHmac): ByteArray {
    val iv = randomBytes(16)
    val body = AES.sealCBC(content, key.encryption, iv)
    return byteArrayOf(2) + iv + hmacSHA256(key.mac, iv + body) + body
}
