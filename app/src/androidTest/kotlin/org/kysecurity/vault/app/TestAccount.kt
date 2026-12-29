package org.kysecurity.vault.app

import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.kysecurity.vault.account.HTTPReply
import org.kysecurity.vault.account.HTTPRequest
import org.kysecurity.vault.account.PasswordSignIn
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.Transport
import org.kysecurity.vault.account.VaultAPI
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.Vault

/**
 * A new account on a test server, made from the phone itself: the machine it hangs on needs no Gradle for that.
 * The same steps as in `ServerTests`, with encryption of its own, because the app has no reason to offer these.
 */
class TestAccount(private val server: ServerAddress, private val transport: Transport, private val email: String, private val password: String) {
    private val userKey = random(64)
    private lateinit var session: Session
    private lateinit var api: VaultAPI

    suspend fun make() {
        val master = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(password.toCharArray(), email.toByteArray(), ROUNDS, 256)).encoded
        val stretched = hmac(master, "enc".toByteArray() + 1) + hmac(master, "mac".toByteArray() + 1)
        val hash = hmac(master, password.toByteArray() + ByteBuffer.allocate(4).putInt(1).array())
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val asked = send("/identity/accounts/register/send-verification-email", JSON.of(
            "email" to JSON.Text(email), "name" to JSON.Text("Test"), "receiveMarketingEmails" to JSON.Bool(false),
        ))
        // A server that sends no mail answers with what would have been in it.
        val token = JSON.parse(asked.body).string!!
        send("/identity/accounts/register/finish", JSON.of(
            "email" to JSON.Text(email), "name" to JSON.Text("Test"), "masterPasswordHash" to JSON.Text(hash.base64),
            "emailVerificationToken" to JSON.Text(token), "userSymmetricKey" to JSON.Text(seal(userKey, stretched)),
            "userAsymmetricKeys" to JSON.of(
                "publicKey" to JSON.Text(pair.public.encoded.base64),
                "encryptedPrivateKey" to JSON.Text(seal(pair.private.encoded, userKey)),
            ),
            "kdf" to JSON.Num(0), "kdfIterations" to JSON.Num(ROUNDS.toLong()),
        ))
        val signedIn = PasswordSignIn(server, email, PhoneInfo(UUID.randomUUID().toString(), "Test phone"), transport = transport).start(password)
        session = signedIn.first
        api = VaultAPI(session, transport) {}
        check(signedIn.second.encoded.contentEquals(userKey)) { "The account has another key" }
    }

    /** Returns the ID of the new login. */
    suspend fun addLogin(name: String, username: String, password: String, site: String): String {
        val vault = Vault.open(api.sync(), VaultKey.decode(userKey), isNew = true)
        val content = ItemContent(
            ItemKind.LOGIN, name, values = mapOf("username" to username, "password" to password), uris = listOf(LoginURI(site)),
        )
        return vault.replacing(api.saveItem(vault.saveRequest(content, null, null, false, false), null)).second.id
    }

    suspend fun attach(itemID: String, name: String, content: ByteArray) {
        val fileKey = random(64)
        val itemKey = JSON.parse(api.item(itemID))["key"]?.string?.let { open(it, userKey) } ?: userKey
        val iv = random(16)
        val body = cipher(Cipher.ENCRYPT_MODE, fileKey, iv, content)
        val sealed = byteArrayOf(2) + iv + hmac(fileKey.copyOfRange(32, 64), iv + body) + body
        val entry = JSON.parse(send("/api/ciphers/$itemID/attachment/v2", JSON.of(
            "key" to JSON.Text(seal(fileKey, itemKey)), "fileName" to JSON.Text(seal(name.toByteArray(), itemKey)),
            "fileSize" to JSON.Num(sealed.size.toLong()), "adminRequest" to JSON.Bool(false),
        )).body)
        val line = "file-boundary"
        val form = "--$line\r\nContent-Disposition: form-data; name=\"data\"; filename=\"file\"\r\n".toByteArray() +
            "Content-Type: application/octet-stream\r\n\r\n".toByteArray() + sealed + "\r\n--$line--\r\n".toByteArray()
        send("/api" + entry["url"]!!.string!!, "multipart/form-data; boundary=$line", form)
    }

    private suspend fun send(path: String, body: JSON) = send(path, "application/json", body.data)

    private suspend fun send(path: String, type: String, body: ByteArray): HTTPReply {
        val headers = if (::session.isInitialized) mapOf("Authorization" to "Bearer ${session.accessToken}") else emptyMap()
        val reply = transport(HTTPRequest("POST", server.origin + path, headers + ("Accept" to "application/json")).body(type, body))
        check(reply.isSuccess) { "The server answered ${reply.status} to ${path.substringBefore("?").replace(Regex("[0-9a-f-]{36}"), "…")}" }
        return reply
    }

    private companion object {
        const val ROUNDS = 600_000
        val ByteArray.base64: String get() = Base64.getEncoder().encodeToString(this)
        fun random(count: Int) = ByteArray(count).also(SecureRandom()::nextBytes)

        fun hmac(key: ByteArray, data: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

        fun cipher(mode: Int, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray = Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(mode, SecretKeySpec(key, 0, 32, "AES"), IvParameterSpec(iv))
            doFinal(data)
        }

        fun seal(plain: ByteArray, key: ByteArray): String {
            val iv = random(16)
            val body = cipher(Cipher.ENCRYPT_MODE, key, iv, plain)
            return "2.${iv.base64}|${body.base64}|${hmac(key.copyOfRange(32, 64), iv + body).base64}"
        }

        fun open(text: String, key: ByteArray): ByteArray {
            val (iv, body, mac) = text.removePrefix("2.").split("|").map { Base64.getDecoder().decode(it) }
            check(hmac(key.copyOfRange(32, 64), iv + body).contentEquals(mac)) { "Damaged" }
            return cipher(Cipher.DECRYPT_MODE, key, iv, body)
        }
    }
}
