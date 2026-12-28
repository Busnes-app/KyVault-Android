package org.kysecurity.vault

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.CBOR
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.fromBase64URL
import org.kysecurity.vault.crypto.sha256
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.Passkey
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.adding
import org.kysecurity.vault.model.canTake
import org.kysecurity.vault.model.passkeys
import org.kysecurity.vault.tools.AppLinks
import org.kysecurity.vault.tools.PasskeyCaller
import org.kysecurity.vault.tools.PasskeyCreation
import org.kysecurity.vault.tools.PasskeyRequest
import org.kysecurity.vault.tools.SiteMatch

class PasskeyTests {
    private val page = PasskeyCaller("https://login.bank.test")

    private fun creation(more: String = "", site: String = "bank.test", algorithms: String = """{"type":"public-key","alg":-7}""") =
        PasskeyCreation.parse(
            """{"rp":{"id":"$site","name":"The Bank"},"user":{"id":"dXNlci0x","name":"ada","displayName":"Ada L"},
            "challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[$algorithms]$more}""",
        )

    private fun request(site: String = "bank.test", allowed: String = "") =
        PasskeyRequest.parse("""{"rpId":"$site","challenge":"bm93","allowCredentials":[$allowed]}""")!!

    private fun JSON.bytes(name: String) = this["response"]!![name]!!.string!!.fromBase64URL()!!

    /** What a site does with the two answers, by WebAuthn's own steps. */
    @Test fun aSiteAcceptsBoth() {
        val made = creation(""","extensions":{"credProps":true}""")!!.make()
        val registered = JSON.parse(made.answer(page))
        val clientData = JSON.parse(registered.bytes("clientDataJSON"))
        assertEquals("webauthn.create", clientData["type"]!!.string)
        assertEquals("Y2hhbGxlbmdl", clientData["challenge"]!!.string)
        assertEquals("https://login.bank.test", clientData["origin"]!!.string)
        assertEquals(true, registered["clientExtensionResults"]!!["credProps"]!!["rk"]!!.bool)

        val attestation = CBOR.decode(registered.bytes("attestationObject"))
        assertEquals("none", attestation["fmt"]!!.text)
        val data = attestation["authData"]!!.bytes!!
        assertArrayEquals(sha256("bank.test".utf8), data.copyOf(32))
        assertEquals(0x5d, data[32].toInt())
        assertEquals(16, data[54].toInt())
        val id = data.copyOfRange(55, 71)
        assertEquals(id.base64URL, registered["id"]!!.string)
        assertArrayEquals(made.passkey.rawID, id)
        val key = CBOR.decode(data.copyOfRange(71, data.size))
        assertEquals(-7L, key[3]!!.int)
        val spki = registered.bytes("publicKey")
        assertArrayEquals(key[-2]!!.bytes!! + key[-3]!!.bytes!!, spki.copyOfRange(spki.size - 64, spki.size))

        val answer = JSON.parse(request().answer(made.passkey, page))
        assertEquals("dXNlci0x", answer["response"]!!["userHandle"]!!.string)
        val signed = answer.bytes("authenticatorData")
        assertEquals(37, signed.size)
        assertEquals(0x1d, signed[32].toInt())
        fun verifies(hash: ByteArray, signature: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)))
            update(signed); update(hash)
            verify(signature)
        }
        assertTrue(verifies(sha256(answer.bytes("clientDataJSON")), answer.bytes("signature")))
        // A browser that only gives the hash of its own data.
        val hash = sha256("theirs".utf8)
        val other = JSON.parse(request().answer(made.passkey, PasskeyCaller("https://bank.test", hash)))
        assertTrue(verifies(hash, other.bytes("signature")))
    }

    @Test fun whatIsAskedFor() {
        val passkey = creation()!!.make().passkey
        val id = passkey.rawID!!.base64URL
        assertTrue(request().accepts(passkey))
        assertTrue(request(allowed = """{"type":"public-key","id":"$id"}""").accepts(passkey))
        assertFalse(request(allowed = """{"type":"public-key","id":"AAAA"}""").accepts(passkey))
        assertFalse(request(allowed = """{"type":"public-key","id":"***"}""").accepts(passkey))
        assertFalse(request("other.test").accepts(passkey))
        assertFalse(request("login.bank.test").accepts(passkey))
        assertFalse(request().accepts(passkey.copy(isDiscoverable = false)))
        assertFalse(request().accepts(passkey.copy(curve = "P-384")))
        assertFalse(request().accepts(passkey.copy(credentialID = "something else")))
        refuses(CryptoError.unsupported()) { request("other.test").answer(passkey, page) }

        assertTrue(creation(""","excludeCredentials":[{"id":"$id"}]""")!!.excludes(passkey))
        assertFalse(creation()!!.excludes(passkey))
        assertNull(creation(algorithms = """{"type":"public-key","alg":-257}"""))
        assertNotNull(creation(algorithms = ""))
        for (site in listOf("", "test", "co.za", "10.0.0.1", "bank.test/x", "bank.test:8443", "BANK.test", "a@bank.test")) assertNull(creation(site = site), site)
        assertNull(PasskeyRequest.parse("not json"))
    }

    @Test fun aKeyOfAnotherCurveIsRefused() {
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair().private
        refuses(CryptoError.unsupported()) { request().answer(creation()!!.make().passkey.copy(key = key.encoded.base64URL), page) }
        refuses(CryptoError.malformed()) { request().answer(creation()!!.make().passkey.copy(key = "AAAA"), page) }
    }

    @Test fun whichPagesMayUseASite() {
        assertTrue(SiteMatch.mayUsePasskeys("https://bank.test", "bank.test"))
        assertTrue(SiteMatch.mayUsePasskeys("https://login.bank.test:8443", "bank.test"))
        assertFalse(SiteMatch.mayUsePasskeys("https://bank.test", "login.bank.test"))
        assertFalse(SiteMatch.mayUsePasskeys("http://bank.test", "bank.test"))
        assertFalse(SiteMatch.mayUsePasskeys("https://evilbank.test", "bank.test"))
        assertFalse(SiteMatch.mayUsePasskeys("https://bank.test.evil.example", "bank.test"))
        assertFalse(SiteMatch.mayUsePasskeys("https://bank.co.za", "co.za"))
        assertFalse(SiteMatch.mayUsePasskeys("https://me.github.io", "github.io"))
        assertFalse(SiteMatch.mayUsePasskeys("android:apk-key-hash:x", "bank.test"))
    }

    /** Both formats: saved, read again, and what this app does not know stays. */
    @Test fun inTheVault() {
        for (key in listOf(randomKey(), Vectors.userKey(Vectors.load("v2")))) {
            val empty = Vault.open("""{"profile":{"id":"u","email":"v@example.test"},"ciphers":[],"folders":[]}""".utf8, key)
            val first = creation()!!.make().passkey
            val body = empty.saveRequest(ItemContent(ItemKind.LOGIN, "Bank").with("password", "p").adding(first), null, null, false, false)
            fun saved(body: ByteArray, revision: String) = JSON.parse(body).with("id", JSON.Text("i")).with("revisionDate", JSON.Text(revision))
            var cipher = saved(body, "2026-12-01T10:00:00Z")
            for (secret in listOf(first.key, "bank.test", first.credentialID, "dXNlci0x")) assertFalse(secret in cipher.encoded)
            val stored = cipher["login"]?.get("fido2Credentials")?.array
            if (stored != null) {
                val more = stored.single().with("later", JSON.Text("kept"))
                cipher = cipher.with("login", cipher["login"]!!.with("fido2Credentials", JSON.Arr(listOf(more, JSON.of("odd" to JSON.Num(1))))))
            }
            val (vault, item) = empty.replacing(cipher.data)
            val read = item.passkeys("bank.test").single()
            assertEquals(first, read.copy(source = null))
            assertTrue(item.passkeys("other.test").isEmpty())
            assertTrue(request().accepts(read))

            // Another change leaves the entries alone.
            val renamed = JSON.parse(vault.saveRequest(item.content!!.copy(name = "New"), item, null, false, false))
            if (stored != null) assertEquals(cipher["login"]!!["fido2Credentials"], renamed["login"]!!["fido2Credentials"])
            val again = vault.replacing(saved(renamed.data, "2026-12-02T10:00:00Z").data).second
            assertEquals(read, again.passkeys("bank.test").single())

            // A new one for the same account takes the old one's place; for another account it does not.
            val next = creation()!!.make().passkey
            assertEquals(stored == null, item.canTake(next) && !vault.canTake(next, item))
            assertFalse(item.canTake(next.copy(userHandle = "b3RoZXI")))
            val replaced = JSON.parse(vault.saveRequest(item.content.adding(next), item, null, false, false))
            if (stored != null) assertTrue("odd" in replaced["login"]!!["fido2Credentials"]!!.encoded)
            val now = vault.replacing(saved(replaced.data, "2026-12-03T10:00:00Z").data).second
            assertEquals(next.credentialID, now.passkeys("bank.test").single().credentialID)
        }
    }

    @Test fun nothingPrints() {
        val passkey = creation()!!.make().passkey
        assertEquals("Passkey", "$passkey")
        assertFalse(passkey.key in ItemContent(ItemKind.LOGIN).adding(passkey).toString())
    }

    @Test fun whoseAppItIs() = runBlocking {
        val print = "AB".repeat(32)
        val colons = List(32) { "ab" }.joinToString(":")
        fun links(app: String = "test.bank.app", relation: String = "delegate_permission/common.get_login_creds") =
            JSON.parse("""[{"relation":["$relation"],"target":{"namespace":"android_app","package_name":"$app","sha256_cert_fingerprints":["$colons"]}}]""")
        suspend fun asks(status: Int, json: JSON, vararg certificates: String = arrayOf(print)): Boolean {
            val server = FakeServer { request, _ ->
                assertEquals("https://bank.test/.well-known/assetlinks.json", request.url)
                assertTrue(request.headers.isEmpty())
                reply(status, json)
            }
            return AppLinks(server.transport).allows("bank.test", "test.bank.app", certificates.toSet())
        }
        assertTrue(asks(200, links()))
        assertFalse(asks(404, links()))
        assertFalse(asks(301, links()))
        assertFalse(asks(200, links(app = "test.other.app")))
        assertFalse(asks(200, links(relation = "delegate_permission/common.handle_all_urls")))
        assertFalse(asks(200, links(), "CD".repeat(32)))
        assertFalse(asks(200, links(), print, "CD".repeat(32)))
        assertFalse(asks(200, JSON.of()))
        assertFalse(AppLinks { throw VaultError.Unreachable }.allows("bank.test", "test.bank.app", setOf(print)))

        // A yes is remembered for a while, a no is not.
        val server = FakeServer { _, count -> if (count == 1) reply(404) else reply(200, links()) }
        val apps = AppLinks(server.transport)
        assertEquals(listOf(false, true, true), List(3) { apps.allows("bank.test", "test.bank.app", setOf(print)) })
        assertEquals(2, server.requests.size)
    }
}
