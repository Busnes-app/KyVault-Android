package org.kysecurity.vault.tools

import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.UUID
import org.kysecurity.vault.crypto.CBOR
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.fromBase64URL
import org.kysecurity.vault.crypto.sha256
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.Passkey

/**
 * Who asks for a passkey. [origin] is a web page's `https://…` or, for an app, `android:apk-key-hash:…`. A browser may
 * keep what it signs over to itself and give only its hash.
 */
class PasskeyCaller(val origin: String, val clientDataHash: ByteArray? = null) {
    /** What the site gets to read, and its hash. */
    internal fun clientData(type: String, challenge: ByteArray): Pair<ByteArray, ByteArray> {
        val data = JSON.of(
            "type" to JSON.Text(type), "challenge" to JSON.Text(challenge.base64URL), "origin" to JSON.Text(origin),
            "crossOrigin" to JSON.Bool(false),
        ).data
        return data to (clientDataHash ?: sha256(data))
    }

    companion object {
        /** [certificate]: the one the app is signed with. */
        fun app(certificate: ByteArray) = PasskeyCaller("android:apk-key-hash:" + sha256(certificate).base64URL)
    }
}

/** A site asks for a new passkey: `PublicKeyCredentialCreationOptions` of WebAuthn, as JSON. */
class PasskeyCreation private constructor(
    val site: String, val siteName: String, val userName: String, private val displayName: String,
    private val userHandle: ByteArray, private val challenge: ByteArray, private val excluded: List<String>,
    private val tellsProperties: Boolean,
) {
    class Made(val passkey: Passkey, private val answer: (PasskeyCaller) -> String) {
        /** `RegistrationResponseJSON`, for the site. */
        fun answer(caller: PasskeyCaller): String = answer.invoke(caller)
    }

    /** The site knows this one already and does not want a second one from here. */
    fun excludes(passkey: Passkey): Boolean = passkey.site == site && passkey.rawID?.base64URL in excluded

    fun make(now: Instant = Instant.now()): Made {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val public = pair.public as ECPublicKey
        val passkey = Passkey.new(
            UUID.randomUUID(), pair.private.encoded.base64URL, site, siteName, userHandle.base64URL, userName, displayName, now,
        )
        val id = passkey.rawID!!
        val key = CBOR.of(
            1L to CBOR.Num(2), 3L to CBOR.Num(ES256), -1L to CBOR.Num(1),
            -2L to CBOR.Bytes(public.w.affineX.bytes32), -3L to CBOR.Bytes(public.w.affineY.bytes32),
        ).encoded
        val data = authenticatorData(passkey, HAS_KEY) + ByteArray(16) + byteArrayOf(0, id.size.toByte()) + id + key
        val attestation = CBOR.named("fmt" to CBOR.Text("none"), "attStmt" to CBOR.named(), "authData" to CBOR.Bytes(data)).encoded
        return Made(passkey) { caller ->
            credential(
                id, JSON.of(
                    "clientDataJSON" to bytes(caller.clientData("webauthn.create", challenge).first),
                    "attestationObject" to bytes(attestation), "authenticatorData" to bytes(data),
                    "publicKey" to bytes(public.encoded), "publicKeyAlgorithm" to JSON.Num(ES256),
                    "transports" to JSON.Arr(listOf(JSON.Text("internal"), JSON.Text("hybrid"))),
                ),
                if (tellsProperties) JSON.of("credProps" to JSON.of("rk" to JSON.Bool(true))) else JSON.of(),
            )
        }
    }

    override fun toString() = "PasskeyCreation"

    companion object {
        /** Null when this app can't do what is asked for. */
        fun parse(text: String): PasskeyCreation? = parsing(text) { json ->
            val site = json["rp"]?.get("id")?.string?.takeIf(SiteMatch::isSite)
            val user = json["user"]
            val handle = user?.get("id")?.string?.fromBase64URL()?.takeIf { it.size in 1..64 }
            val challenge = json["challenge"]?.string?.fromBase64URL()
            val algorithms = json["pubKeyCredParams"]?.array.orEmpty().map { it["alg"]?.int?.toLong() }
            if (site == null || handle == null || challenge == null || algorithms.isNotEmpty() && ES256 !in algorithms) null
            else PasskeyCreation(
                site, json["rp"]?.get("name")?.string.orEmpty(), user["name"]?.string.orEmpty(),
                user["displayName"]?.string.orEmpty(), handle, challenge, names(json["excludeCredentials"]),
                json["extensions"]?.get("credProps")?.bool == true,
            )
        }
    }
}

/** A site asks for a sign-in: `PublicKeyCredentialRequestOptions` of WebAuthn, as JSON. */
class PasskeyRequest private constructor(val site: String, private val challenge: ByteArray, private val allowed: List<String>) {
    fun accepts(passkey: Passkey): Boolean = passkey.site == site && passkey.isUsable &&
        if (allowed.isEmpty()) passkey.isDiscoverable else passkey.rawID?.base64URL in allowed

    /** `AuthenticationResponseJSON`, for the site. The caller has made sure that it belongs there. */
    fun answer(passkey: Passkey, caller: PasskeyCaller): String {
        if (!accepts(passkey)) throw CryptoError.unsupported()
        val (clientData, hash) = caller.clientData("webauthn.get", challenge)
        val data = authenticatorData(passkey)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey(passkey))
            update(data)
            update(hash)
            sign()
        }
        return credential(
            passkey.rawID!!, JSON.of(
                "clientDataJSON" to bytes(clientData), "authenticatorData" to bytes(data), "signature" to bytes(signature),
                "userHandle" to if (passkey.userHandle.isEmpty()) JSON.Null else bytes(passkey.userHandle.fromBase64URL()!!),
            ),
            JSON.of(),
        )
    }

    override fun toString() = "PasskeyRequest"

    companion object {
        fun parse(text: String): PasskeyRequest? = parsing(text) { json ->
            val site = json["rpId"]?.string?.takeIf(SiteMatch::isSite)
            val challenge = json["challenge"]?.string?.fromBase64URL()
            if (site == null || challenge == null) null
            else PasskeyRequest(site, challenge, names(json["allowCredentials"]))
        }
    }
}

private const val ES256 = -7L
private const val HAS_KEY = 0x40

/** The person was there and was checked, and the key is kept on a server as well as on this phone. */
private const val CHECKED_AND_SYNCED = 0x01 or 0x04 or 0x08 or 0x10

private fun <T> parsing(text: String, read: (JSON) -> T?): T? = runCatching { read(JSON.parse(text)) }.getOrNull()

/** Written once more by this app, so that names compare equal however they were padded. One that is no name fits nothing. */
private fun names(list: JSON?): List<String> =
    list?.array.orEmpty().map { it["id"]?.string?.fromBase64URL()?.base64URL ?: "?" }

private fun bytes(value: ByteArray): JSON = JSON.Text(value.base64URL)

private fun authenticatorData(passkey: Passkey, flags: Int = 0): ByteArray =
    ByteBuffer.allocate(37).put(sha256(passkey.site.utf8)).put((CHECKED_AND_SYNCED or flags).toByte())
        .putInt(passkey.counter.toUInt().toInt()).array()

private fun credential(id: ByteArray, response: JSON, extensions: JSON): String = JSON.of(
    "id" to bytes(id), "rawId" to bytes(id), "type" to JSON.Text("public-key"),
    "authenticatorAttachment" to JSON.Text("platform"), "response" to response, "clientExtensionResults" to extensions,
).encoded

private val BigInteger.bytes32: ByteArray
    get() = toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else ByteArray(32 - it.size) + it }

private fun privateKey(passkey: Passkey): ECPrivateKey = try {
    val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(passkey.key.fromBase64URL())) as ECPrivateKey
    val curve = AlgorithmParameters.getInstance("EC").run {
        init(ECGenParameterSpec("secp256r1"))
        getParameterSpec(ECParameterSpec::class.java)
    }.curve
    if (key.params.curve != curve) throw CryptoError.unsupported()
    key
} catch (_: GeneralSecurityException) {
    throw CryptoError.malformed()
}
