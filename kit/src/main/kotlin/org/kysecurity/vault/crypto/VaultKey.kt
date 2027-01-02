package org.kysecurity.vault.crypto

import java.security.MessageDigest

/** The ciphers of the newer format. Both take a 32-byte key and a 24-byte nonce and add a 16-byte tag. */
enum class CoseAlgorithm(internal val id: Long) {
    XCHACHA20_POLY1305(-70000),
    XAES_256_GCM(-70010);

    internal fun seal(plain: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray = when (this) {
        XCHACHA20_POLY1305 -> XChaCha20Poly1305.seal(plain, key, nonce, aad)
        XAES_256_GCM -> XAES256GCM.seal(plain, key, nonce, aad)
    }

    internal fun open(sealed: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray = when (this) {
        XCHACHA20_POLY1305 -> XChaCha20Poly1305.open(sealed, key, nonce, aad)
        XAES_256_GCM -> XAES256GCM.open(sealed, key, nonce, aad)
    }

    internal companion object {
        const val NONCE_BYTES = 24
    }
}

/** A symmetric vault key in one of the two formats accounts use. */
sealed class VaultKey {
    /** 32 bytes AES-256-CBC and 32 bytes HMAC-SHA256. */
    class AesHmac internal constructor(internal val encryption: ByteArray, internal val mac: ByteArray) : VaultKey()

    /** A 32-byte COSE key, the format of newer accounts. */
    class Cose internal constructor(
        internal val algorithm: CoseAlgorithm, internal val keyID: ByteArray, internal val secret: ByteArray,
    ) : VaultKey()

    override fun toString() = "VaultKey(redacted)"
    override fun equals(other: Any?) = other is VaultKey && MessageDigest.isEqual(encoded, other.encoded)
    override fun hashCode() = 0

    val encoded: ByteArray get() = when (this) {
        is AesHmac -> encryption + mac
        is Cose -> CBOR.of(
            1L to CBOR.Num(4), 2L to CBOR.Bytes(keyID), 3L to CBOR.Num(algorithm.id),
            4L to CBOR.Arr(listOf(3L, 4L, 5L, 6L).map(CBOR::Num)), -1L to CBOR.Bytes(secret),
        ).encoded.paddedKey()
    }

    /** 32 lowercase hex characters, for the formats that name their key. */
    val id: String? get() = (this as? Cose)?.keyID?.hex

    companion object {
        /** Reads the 64 plain bytes, or a padded COSE key. The padding tells them apart: it is never 64 bytes long. */
        fun decode(encoded: ByteArray): VaultKey {
            if (encoded.size == 64) return AesHmac(encoded.copyOf(32), encoded.from(32))
            if (encoded.size < 64) throw CryptoError.malformed()
            val cose = CBOR.decode(encoded.unpadded())
            val algorithm = CoseAlgorithm.entries.firstOrNull { it.id == cose[3]?.int }
            val id = cose[2]?.bytes
            val key = cose[-1]?.bytes
            if (cose[1]?.int != 4L || algorithm == null || id?.size != 16 || key?.size != 32) throw CryptoError.unsupported()
            return Cose(algorithm, id, key)
        }

        /** A new key for one item or attached file. */
        internal fun newItemKey(): AesHmac = AesHmac(randomBytes(32), randomBytes(32))
    }
}

/** A written COSE key has to be longer than 64 bytes, or it would read as the older kind. */
internal fun ByteArray.paddedKey(): ByteArray {
    val count = maxOf(65 - size, 1)
    return this + ByteArray(count) { count.toByte() }
}
