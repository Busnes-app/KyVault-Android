package org.kysecurity.vault

import java.net.URLEncoder
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.AES
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.base64
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.fromBase64URL
import org.kysecurity.vault.crypto.hex
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.krotri.HostedVault
import org.kysecurity.vault.krotri.KeyringAttempt
import org.kysecurity.vault.krotri.KeyringBinding
import org.kysecurity.vault.krotri.KeyringHandoff
import org.kysecurity.vault.krotri.KrotriSignIn
import org.kysecurity.vault.krotri.XWing
import org.kysecurity.vault.model.JSON

class KrotriTests {
    private val vectors = Vectors.load("keyring-handoff")

    @Test fun transcripts() {
        for (entry in vectors["canonical_transcripts"]!!.array!!) {
            val fields = entry["parts"]!!.array!!.map<JSON, Any> { it.string ?: it.int!! }
            assertEquals(entry["expected_utf8_hex"]!!.string, KeyringHandoff.transcript(*fields.toTypedArray()).hex, entry["name"]!!.string)
        }
    }

    @Test fun sealedKeys() {
        for (entry in vectors["handoff_xwing"]!!.array!!) {
            val binding = KeyringBinding.read(entry["binding"]!!.with("delivered", JSON.Bool(true)))!!
            fun open(name: String) = KeyringHandoff.open(
                KeyringHandoff.SealedKey(entry[name]!!.string!!.fromBase64URL()!!, entry["key_version"]!!.int!!, entry["keyring_version"]!!.string!!),
                binding, entry["seed"]!!.string!!.fromBase64URL()!!,
            )
            assertEquals(entry["subkey"]!!.string, open("sealed").base64URL)
            assertThrows(CryptoError::class.java) { open("tampered_sealed") }
        }
    }

    // The whole sign-in, against a server and a sign-in page made here

    enum class Trick {
        NONE, SHORT_LIVED_TOKEN, OTHER_STATE, OTHER_NONCE, OTHER_PERSON, OTHER_VERSION, OTHER_AUTHORIZE_HOST,
        DUPLICATE_PARAMETER, NO_KEY, NO_KEY_BUT_DELIVERED, DAMAGED_KEY, ENDED, OTHER_CALLBACK
    }

    private fun signIn(trick: Trick): Triple<Session, VaultKey, VaultKey> {
        val vault = HostedVault("vault.example.test", "https://id.example.test")
        val userKey = randomKey()
        val subkey = randomBytes(32)
        val ring = "26142ca4-a93c-4dc3-b314-dad35b7fb82f"
        var start: JSON = JSON.Null
        fun binding(user: String, nonce: String) = JSON.of(
            "handoff_expected" to JSON.Bool(true), "issuer" to JSON.Text(vault.issuer), "org_id" to JSON.Text("org-1"),
            "user_id" to JSON.Text(user), "client_id" to JSON.Text("kyvault-client"),
            "redirect_uri" to JSON.Text(vault.redirectURI), "code" to JSON.Text("krotri-code"),
            "nonce" to JSON.Text(nonce), "keyring_pk" to start["keyring_pk"]!!, "delivered" to JSON.Bool(trick != Trick.NO_KEY),
        )
        val server = FakeServer { request, _ ->
            val body = request.body?.let { runCatching { JSON.parse(it) }.getOrNull() } ?: JSON.Null
            when (request.path) {
                "/identity/connect/native/start" -> {
                    start = body
                    assertEquals("android", body["platform"]?.string)
                    val issuer = if (trick == Trick.OTHER_AUTHORIZE_HOST) "https://id.other.test" else vault.issuer
                    val address = "$issuer/oauth/authorize?response_type=code&client_id=kyvault-client&nonce=n1" +
                        "&redirect_uri=" + URLEncoder.encode(vault.redirectURI, Charsets.UTF_8) +
                        "&state=${body["state"]!!.string}&code_challenge=${body["code_challenge"]!!.string}" +
                        "&code_challenge_method=S256&keyring_pk=${body["keyring_pk"]!!.string}"
                    reply(200, JSON.of("authorize_url" to JSON.Text(address), "redirect_uri" to JSON.Text(vault.redirectURI)))
                }
                "/identity/connect/native/exchange" -> {
                    assertEquals(start["code_challenge"]?.string, KeyringAttempt.challenge(body["code_verifier"]!!.string!!))
                    reply(200, JSON.of("code" to JSON.Text("vault-code"), "state" to body["state"]!!))
                }
                "/identity/connect/token" -> {
                    val isFirst = "authorization_code" in request.body!!.decodeToString()
                    reply(200, JSON.of(
                        "access_token" to JSON.Text("t"), "refresh_token" to JSON.Text(if (isFirst) "r" else "r2"),
                        "expires_in" to JSON.Num(if (isFirst && trick == Trick.SHORT_LIVED_TOKEN) 1 else 7200),
                    ))
                }
                "/api/tenancy/keyring/binding" -> reply(200, binding("alice", if (trick == Trick.OTHER_NONCE) "n2" else "n1"))
                "/api/tenancy/keyring" -> {
                    val info = KeyringHandoff.wrapInfo(KeyringBinding.read(binding("alice", "n1"))!!, 3)
                    val nonce = randomBytes(12)
                    val sealed = AES.sealGCM(userKey.encoded, KeyringHandoff.wrapKey(subkey, info), nonce, info)
                    reply(200, JSON.of("keyVersion" to JSON.Num(3), "hasMasterPassword" to JSON.Bool(false),
                        "keyringUserKey" to JSON.Text((byteArrayOf(1, 0, 0, 0, 3) + nonce + sealed).base64)))
                }
                else -> reply(404)
            }
        }
        val (session, key) = runBlocking {
            KrotriSignIn(vault, PhoneInfo("d", "Phone"), server.transport).signIn { page ->
                assertTrue(page.startsWith("https://id.example.test/"))
                val state = if (trick == Trick.OTHER_STATE) "other" else start["state"]!!.string!!
                if (trick == Trick.ENDED) return@signIn "${vault.redirectURI}?error=access_denied&state=$state"
                val front = if (trick == Trick.OTHER_CALLBACK) "https://vault.example.test.other/auth/android/callback" else vault.redirectURI
                var back = "$front?code=krotri-code&state=$state"
                if (trick == Trick.DUPLICATE_PARAMETER) back += "&code=other"
                if (trick == Trick.NO_KEY || trick == Trick.NO_KEY_BUT_DELIVERED) return@signIn back
                val version = if (trick == Trick.OTHER_VERSION) 2 else 3
                val named = KeyringBinding.read(binding(if (trick == Trick.OTHER_PERSON) "mallory" else "alice", "n1"))!!
                val transcript = KeyringHandoff.transcript(
                    "ky-keyring/1", "handoff-xwing/2", named.issuer, named.orgID, named.userID, ring, named.clientID,
                    version, named.code, named.redirectURI, named.keyringPK, named.nonce,
                )
                val packet = XWing.seal(subkey, named.keyringPK.fromBase64URL()!!, "kyidentity/keyring-handoff/2\u0000".utf8 + transcript, transcript)
                val text = packet.base64URL.let { if (trick == Trick.DAMAGED_KEY) it.dropLast(4) else it }
                "$back#kh=$text&kh_pk=xwing:1&kh_kv=$version&kh_rv=$ring"
            }
        }
        return Triple(session, key, userKey)
    }

    @Test fun signsIn() {
        val (session, key, expected) = signIn(Trick.NONE)
        assertEquals(expected, key)
        assertTrue(session.isKrotri)
        assertEquals("r" to "https://vault.example.test", session.refreshToken to session.server.origin)
    }

    /** Tokens renewed on the way are the ones that count. */
    @Test fun keepsTheNewestTokens() = assertEquals("r2", signIn(Trick.SHORT_LIVED_TOKEN).first.refreshToken)

    @ParameterizedTest @EnumSource(names = ["NONE", "SHORT_LIVED_TOKEN"], mode = EnumSource.Mode.EXCLUDE)
    fun refusesWhatIsNotItsOwn(trick: Trick) {
        val error = runCatching { signIn(trick) }.exceptionOrNull()
        val hasNoRing = trick == Trick.NO_KEY || trick == Trick.OTHER_VERSION
        assertTrue(error is CryptoError || error == if (hasNoRing) VaultError.NoKeyring else VaultError.Unfinished, "$trick $error")
    }
}
