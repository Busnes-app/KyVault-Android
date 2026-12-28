package org.kysecurity.vault.krotri

import java.nio.ByteBuffer
import org.kysecurity.vault.account.VaultAPI
import org.kysecurity.vault.crypto.AES
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.HKDF
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.from
import org.kysecurity.vault.crypto.fromBase64
import org.kysecurity.vault.crypto.fromBase64URL
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.crypto.sha256
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.crypto.utf8Text
import org.kysecurity.vault.model.JSON

/** The hosted vault a build signs in to. Compiled in: no server answer changes it. */
data class HostedVault(val host: String, val issuer: String) {
    val origin: String get() = "https://$host"
    val redirectURI: String get() = origin + CALLBACK_PATH

    companion object {
        const val CALLBACK_PATH = "/auth/android/callback"
        internal const val CLIENT_ID = "kyvault-client"
    }
}

/**
 * One sign-in attempt's own secrets, in memory only. [verifier] is for the code that Krotri gives the vault server,
 * [vaultVerifier] for the code the vault server gives this phone.
 */
internal class KeyringAttempt(
    val vault: HostedVault, val seed: ByteArray = XWing.newSeed(), val state: String = randomBytes(32).base64URL,
    val verifier: String = randomBytes(32).base64URL, val vaultVerifier: String = randomBytes(32).base64URL,
) {
    val publicKey: String = XWing.publicKey(seed).base64URL

    companion object {
        fun challenge(verifier: String): String = sha256(verifier.utf8).base64URL
    }
}

/** The vault server's record of who signed in. Holds the spent code and nonce: never log it. */
internal class KeyringBinding(
    val handoffExpected: Boolean, val issuer: String, val orgID: String, val userID: String, val clientID: String,
    val redirectURI: String, val code: String, val nonce: String, val keyringPK: String, val delivered: Boolean,
) {
    companion object {
        /** Null when anything is missing or of another type. */
        fun read(json: JSON): KeyringBinding? {
            fun text(name: String) = json[name]?.string
            return KeyringBinding(
                json["handoff_expected"]?.bool ?: return null, text("issuer") ?: return null,
                text("org_id") ?: return null, text("user_id") ?: return null, text("client_id") ?: return null,
                text("redirect_uri") ?: return null, text("code") ?: return null, text("nonce") ?: return null,
                text("keyring_pk") ?: return null, json["delivered"]?.bool ?: return null,
            )
        }
    }
}

/**
 * The checks on what the sign-in page and the vault server send, and the keys inside. Contract: KyIdentity-server
 * docs/KEYRING.md. Pure functions; nothing here talks to the network, stores or logs.
 */
internal object KeyringHandoff {
    /** The sealed key in the callback's fragment, checked for shape but not opened. */
    class SealedKey(val packet: ByteArray, val keyVersion: Int, val ringVersion: String)

    sealed interface Callback {
        /** [key] is null when the page signed the person in without one. */
        class Code(val code: String, val key: SealedKey?) : Callback
        data object Ended : Callback
    }

    private const val PACKET_BYTES = 1169
    private val urlCharacters = Regex("[A-Za-z0-9\\-._~:/?\\[\\]@!$&'()*+,;=%]+")

    /** The nonce of the address to open, or null if it differs in any way from what this attempt asked for. */
    fun checkAuthorizeURL(raw: String, attempt: KeyringAttempt): String? {
        // The whole front, so no user info, port, other host or other path fits.
        val front = attempt.vault.issuer + "/oauth/authorize?"
        if (!raw.startsWith(front) || !urlCharacters.matches(raw)) return null
        val query = parameters(raw.removePrefix(front)) ?: return null
        val isOwn = query["state"] == attempt.state && query["client_id"] == HostedVault.CLIENT_ID &&
            query["redirect_uri"] == attempt.vault.redirectURI && query["keyring_pk"] == attempt.publicKey &&
            query["code_challenge"] == KeyringAttempt.challenge(attempt.verifier) &&
            query["code_challenge_method"] == "S256" && "none" !in query["prompt"].orEmpty()
        return query["nonce"]?.takeIf { isOwn && it.isNotEmpty() }
    }

    /** Null unless this is exactly the attempt's own callback. A damaged key also gives null, never "no key". */
    fun parseCallback(raw: String, attempt: KeyringAttempt): Callback? {
        val front = attempt.vault.redirectURI + "?"
        if (!raw.startsWith(front)) return null
        val parts = raw.removePrefix(front).split("#", limit = 2)
        val query = parameters(parts[0]) ?: return null
        if (query["state"] != attempt.state) return null
        query["error"]?.let { return if ("code" !in query && parts.size == 1 && it.isNotEmpty()) Callback.Ended else null }
        val code = query["code"]?.ifEmpty { null } ?: return null
        if (parts.size == 1) return Callback.Code(code, null)
        return Callback.Code(code, sealedKey(parts[1]) ?: return null)
    }

    private fun sealedKey(fragment: String): SealedKey? {
        val fields = parameters(fragment) ?: return null
        if (fields.keys != setOf("kh", "kh_pk", "kh_kv", "kh_rv") || fields["kh_pk"] != "xwing:1") return null
        val text = fields.getValue("kh")
        val packet = text.fromBase64URL() ?: return null
        if (packet.base64URL != text || packet.size != PACKET_BYTES || packet[0] != 1.toByte()) return null
        val version = fields.getValue("kh_kv").toIntOrNull()?.takeIf { it >= 1 && it.toString() == fields["kh_kv"] } ?: return null
        val ring = fields.getValue("kh_rv")
        return if (VaultAPI.isUUID(ring)) SealedKey(packet, version, ring) else null
    }

    /** True only for a binding of this very attempt, which names a person and their organisation. */
    fun isOwn(binding: KeyringBinding, attempt: KeyringAttempt, code: String, nonce: String): Boolean =
        binding.issuer == attempt.vault.issuer && binding.clientID == HostedVault.CLIENT_ID &&
            binding.redirectURI == attempt.vault.redirectURI && binding.keyringPK == attempt.publicKey &&
            code.isNotEmpty() && binding.code == code && nonce.isNotEmpty() && binding.nonce == nonce &&
            listOf(binding.orgID, binding.userID).all { it.utf8.size in 1..512 && '\u0000' !in it }

    /** The person's 32-byte vault subkey. Call [isOwn] first: only checked values may enter the transcript. */
    fun open(key: SealedKey, binding: KeyringBinding, seed: ByteArray): ByteArray {
        val transcript = transcript(
            "ky-keyring/1", "handoff-xwing/2", binding.issuer, binding.orgID, binding.userID, key.ringVersion,
            binding.clientID, key.keyVersion, binding.code, binding.redirectURI, binding.keyringPK, binding.nonce,
        )
        val subkey = XWing.open(key.packet, seed, "kyidentity/keyring-handoff/2\u0000".utf8 + transcript, transcript)
        if (subkey.size != 32) throw CryptoError.malformed()
        return subkey
    }

    /**
     * Opens the user key as the vault server keeps it:
     * `0x01 | key version (4, big endian) | nonce (12) | AES-256-GCM ciphertext and tag`.
     */
    fun openUserKey(wrapped: String, subkey: ByteArray, binding: KeyringBinding, keyVersion: Int): VaultKey {
        val envelope = wrapped.fromBase64()
        if (envelope == null || envelope.size <= 1 + 4 + 12 + 16 || envelope[0] != 1.toByte() || keyVersion < 1 ||
            ByteBuffer.wrap(envelope).getInt(1) != keyVersion
        ) throw CryptoError.malformed()
        val info = wrapInfo(binding, keyVersion)
        return VaultKey.decode(AES.openGCM(envelope.from(17), wrapKey(subkey, info), envelope.copyOfRange(5, 17), info))
    }

    fun wrapInfo(binding: KeyringBinding, keyVersion: Int): ByteArray =
        listOf("vault/keyring-wrap/v1", binding.orgID, binding.userID, "user-key", keyVersion.toString())
            .joinToString("\u0000").utf8

    fun wrapKey(subkey: ByteArray, info: ByteArray): ByteArray = HKDF.derive(subkey, ByteArray(32), info)

    /** The bytes ECMAScript's `JSON.stringify` gives for an array of texts and whole numbers. */
    fun transcript(vararg fields: Any): ByteArray = fields.joinToString(",", "[", "]") { field ->
        if (field !is String) field.toString() else buildString {
            append('"')
            for (char in field) when (char) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000c' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (char < ' ') append("\\u%04x".format(char.code)) else append(char)
            }
            append('"')
        }
    }.utf8

    /** Form parameters. Null when a name appears twice or is itself encoded, or anything is badly encoded. */
    private fun parameters(query: String): Map<String, String>? {
        val found = HashMap<String, String>()
        for (pair in query.split('&')) {
            val halves = pair.split("=", limit = 2)
            if (halves.size != 2 || halves[0].isEmpty() || !halves[0].all { it in 'a'..'z' || it in '0'..'9' || it == '_' }) return null
            if (found.put(halves[0], unescaped(halves[1]) ?: return null) != null) return null
        }
        return found
    }

    private fun unescaped(text: String): String? {
        val bytes = text.replace('+', ' ').utf8
        val out = java.io.ByteArrayOutputStream()
        var at = 0
        while (at < bytes.size) {
            if (bytes[at] != '%'.code.toByte()) { out.write(bytes[at++].toInt()); continue }
            val digits = (1..2).map { Character.digit(bytes.getOrElse(at + it) { 0 }.toInt().toChar(), 16) }
            if (digits.any { it < 0 }) return null
            out.write(digits[0] * 16 + digits[1])
            at += 3
        }
        return runCatching { out.toByteArray().utf8Text() }.getOrNull()
    }
}
