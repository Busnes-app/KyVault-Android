package org.kysecurity.vault.crypto

import java.io.OutputStream
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

/** The AES modes the formats are made of. */
internal object AES {
    private const val TAG_BYTES = 16
    private const val PIECE = 64 * 1024

    /** PKCS#7 padding. Only [EncString] uses it, after or before the HMAC. */
    fun sealCBC(plain: ByteArray, key: ByteArray, iv: ByteArray): ByteArray =
        cbc(Cipher.ENCRYPT_MODE, key, iv).doFinal(plain)

    fun cbcEncrypt(key: ByteArray, iv: ByteArray): Cipher = cbc(Cipher.ENCRYPT_MODE, key, iv)

    fun openCBC(sealed: ByteArray, key: ByteArray, iv: ByteArray): ByteArray = try {
        cbc(Cipher.DECRYPT_MODE, key, iv).doFinal(sealed)
    } catch (_: GeneralSecurityException) {
        throw CryptoError.wrongKey()
    }

    /** Everything in [sealed] behind [start], in pieces. */
    fun openCBC(sealed: ByteArray, start: Int, key: ByteArray, iv: ByteArray, to: OutputStream) = try {
        val cipher = cbc(Cipher.DECRYPT_MODE, key, iv)
        for (at in start until sealed.size step PIECE) {
            cipher.update(sealed, at, minOf(PIECE, sealed.size - at))?.let(to::write)
        }
        to.write(cipher.doFinal())
    } catch (_: GeneralSecurityException) {
        throw CryptoError.wrongKey()
    }

    /** Ciphertext followed by the tag. */
    fun sealGCM(plain: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray =
        gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plain)

    fun openGCM(sealed: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray {
        if (sealed.size < TAG_BYTES) throw CryptoError.malformed()
        return try {
            gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(sealed)
        } catch (_: GeneralSecurityException) {
            throw CryptoError.wrongKey()
        }
    }

    /** One raw block. */
    fun block(input: ByteArray, key: ByteArray): ByteArray =
        Cipher.getInstance("AES/ECB/NoPadding").run { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES")); doFinal(input) }

    private fun cbc(mode: Int, key: ByteArray, iv: ByteArray) =
        Cipher.getInstance("AES/CBC/PKCS5Padding").apply { init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(iv)) }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(8 * TAG_BYTES, nonce))
            updateAAD(aad)
        }
}

/** XAES-256-GCM (C2SP): AES-256-GCM with a key derived from the first half of a 24-byte nonce. */
internal object XAES256GCM {
    fun seal(plain: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray =
        AES.sealGCM(plain, derived(key, nonce), nonce.from(12), aad)

    fun open(sealed: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray =
        AES.openGCM(sealed, derived(key, nonce), nonce.from(12), aad)

    private fun derived(key: ByteArray, nonce: ByteArray): ByteArray {
        if (key.size != 32 || nonce.size != CoseAlgorithm.NONCE_BYTES) throw CryptoError.malformed()
        // One CMAC block per half of the key, so K1 is the only subkey needed.
        val l = AES.block(ByteArray(16), key).map { it.toInt() and 0xff }
        val k1 = IntArray(16) { (l[it] shl 1 or (l.getOrElse(it + 1) { 0 } shr 7)) and 0xff }
        if (l[0] and 0x80 != 0) k1[15] = k1[15] xor 0x87
        return byteArrayOf(1, 2).map { counter ->
            val message = byteArrayOf(0, counter, 0x58, 0) + nonce.copyOf(12)
            AES.block(ByteArray(16) { (message[it].toInt() xor k1[it]).toByte() }, key)
        }.reduce(ByteArray::plus)
    }
}

/**
 * XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): HChaCha20 turns the key and the first 16 nonce bytes into a key of
 * its own for ChaCha20-Poly1305.
 */
internal object XChaCha20Poly1305 {
    private const val TAG_BYTES = 16

    /** Ciphertext followed by the tag. */
    fun seal(plain: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray =
        run(true, plain, key, nonce, aad)

    fun open(sealed: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray {
        if (sealed.size < TAG_BYTES) throw CryptoError.malformed()
        return try {
            run(false, sealed, key, nonce, aad)
        } catch (_: InvalidCipherTextException) {
            throw CryptoError.wrongKey()
        }
    }

    private fun run(seal: Boolean, input: ByteArray, key: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray {
        if (key.size != 32 || nonce.size != CoseAlgorithm.NONCE_BYTES) throw CryptoError.malformed()
        val cipher = org.bouncycastle.crypto.modes.ChaCha20Poly1305()
        val subkey = KeyParameter(hChaCha20(key, nonce.copyOf(16)))
        cipher.init(seal, AEADParameters(subkey, 8 * TAG_BYTES, ByteArray(4) + nonce.from(16), aad))
        val output = ByteArray(cipher.getOutputSize(input.size))
        val written = cipher.processBytes(input, 0, input.size, output, 0)
        cipher.doFinal(output, written)
        return output
    }

    private fun hChaCha20(key: ByteArray, nonce: ByteArray): ByteArray {
        val s = IntArray(16)
        intArrayOf(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574).copyInto(s)
        (key + nonce).forEachIndexed { i, byte ->
            s[4 + i / 4] = s[4 + i / 4] or ((byte.toInt() and 0xff) shl (8 * (i % 4)))
        }
        fun quarter(a: Int, b: Int, c: Int, d: Int) {
            s[a] += s[b]; s[d] = (s[d] xor s[a]).rotateLeft(16)
            s[c] += s[d]; s[b] = (s[b] xor s[c]).rotateLeft(12)
            s[a] += s[b]; s[d] = (s[d] xor s[a]).rotateLeft(8)
            s[c] += s[d]; s[b] = (s[b] xor s[c]).rotateLeft(7)
        }
        repeat(10) {
            quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15)
            quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14)
        }
        val words = s.sliceArray(0..3) + s.sliceArray(12..15)
        return ByteArray(32) { (words[it / 4] ushr (8 * (it % 4))).toByte() }
    }
}
