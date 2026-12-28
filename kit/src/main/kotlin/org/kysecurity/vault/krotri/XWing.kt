package org.kysecurity.vault.krotri

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.from
import org.kysecurity.vault.crypto.randomBytes

/**
 * Opens what the Krotri sign-in page seals for this phone: X-Wing (ML-KEM-768 with X25519) HPKE, suite `xwing:1`.
 *
 *     0x01 || encapsulated key (1120) || AES-256-GCM ciphertext and tag
 */
internal object XWing {
    private const val ENCAPSULATED_BYTES = 1120

    private fun suite() = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)

    fun newSeed(): ByteArray = randomBytes(32)

    fun publicKey(seed: ByteArray): ByteArray = XWingPrivateKeyParameters(seed).publicKeyParameters.encoded

    fun open(sealed: ByteArray, seed: ByteArray, info: ByteArray, aad: ByteArray): ByteArray {
        if (sealed.firstOrNull() != 1.toByte() || sealed.size < 1 + ENCAPSULATED_BYTES + 16) throw CryptoError.malformed()
        val key = XWingPrivateKeyParameters(seed)
        return try {
            suite().setupBaseR(
                sealed.copyOfRange(1, 1 + ENCAPSULATED_BYTES), AsymmetricCipherKeyPair(key.publicKeyParameters, key), info,
            ).open(aad, sealed.from(1 + ENCAPSULATED_BYTES))
        } catch (_: InvalidCipherTextException) {
            throw CryptoError.wrongKey()
        } catch (_: RuntimeException) {
            // A damaged encapsulated key can fail before the cipher sees it.
            throw CryptoError.wrongKey()
        }
    }

    /** What the sign-in page does; only the tests need it here. */
    fun seal(plain: ByteArray, publicKey: ByteArray, info: ByteArray, aad: ByteArray): ByteArray {
        val suite = suite()
        val context = suite.setupBaseS(suite.deserializePublicKey(publicKey), info)
        return byteArrayOf(1) + context.encapsulation + context.seal(aad, plain)
    }
}
