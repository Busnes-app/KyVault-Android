package org.kysecurity.vault.crypto

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Never carries the value it failed on. */
class CryptoError(val reason: Reason) : Exception(reason.name) {
    enum class Reason { MALFORMED, UNSUPPORTED, WRONG_KEY }

    companion object {
        fun malformed() = CryptoError(Reason.MALFORMED)
        fun unsupported() = CryptoError(Reason.UNSUPPORTED)
        fun wrongKey() = CryptoError(Reason.WRONG_KEY)
    }
}

private val random = SecureRandom()

internal fun randomBytes(count: Int): ByteArray = ByteArray(count).also(random::nextBytes)

/** A fair number below [bound]. */
internal fun randomIndex(bound: Int): Int = random.nextInt(bound)

internal val ByteArray.base64: String get() = Base64.getEncoder().encodeToString(this)

internal val ByteArray.base64URL: String get() = Base64.getUrlEncoder().withoutPadding().encodeToString(this)

internal fun String.fromBase64(): ByteArray? =
    if (length % 4 != 0) null else runCatching { Base64.getDecoder().decode(this) }.getOrNull()

internal fun String.fromBase64URL(): ByteArray? = runCatching { Base64.getUrlDecoder().decode(this) }.getOrNull()

internal val ByteArray.hex: String get() = joinToString("") { "%02x".format(it.toInt() and 0xff) }

internal val String.utf8: ByteArray get() = encodeToByteArray()

/** Refuses bytes that are not UTF-8 instead of replacing them, which would damage the value when it is saved. */
internal fun ByteArray.utf8Text(): String = try {
    Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(this)).toString()
} catch (_: CharacterCodingException) {
    throw CryptoError.malformed()
}

internal fun ByteArray.from(start: Int): ByteArray = copyOfRange(start, size)

/** PKCS#7-style padding to a multiple of [block]. The newer formats use it to hide the length of short values. */
internal fun ByteArray.padded(block: Int): ByteArray {
    val count = block - size % block
    return this + ByteArray(count) { count.toByte() }
}

internal fun ByteArray.unpadded(): ByteArray {
    val count = lastOrNull()?.toInt()?.and(0xff) ?: throw CryptoError.malformed()
    if (count == 0 || count > size || (size - count until size).any { this[it] != last() }) throw CryptoError.malformed()
    return copyOf(size - count)
}

internal fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

internal fun hmacSHA256(key: ByteArray, data: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

/** HKDF-SHA256 (RFC 5869) for one block of output. */
internal object HKDF {
    fun extract(salt: ByteArray, input: ByteArray): ByteArray =
        hmacSHA256(if (salt.isEmpty()) ByteArray(32) else salt, input)

    fun expand(key: ByteArray, info: ByteArray): ByteArray = hmacSHA256(key, info + byteArrayOf(1))

    fun derive(input: ByteArray, salt: ByteArray, info: ByteArray): ByteArray = expand(extract(salt, input), info)
}
