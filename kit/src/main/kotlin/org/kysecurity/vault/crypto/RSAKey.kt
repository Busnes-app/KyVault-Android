package org.kysecurity.vault.crypto

import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/** The account's private key. It opens the keys of organisations that share items with the person. */
internal class RSAKey(pkcs8: ByteArray) {
    private val key: PrivateKey = try {
        KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    } catch (_: GeneralSecurityException) {
        throw CryptoError.malformed()
    }

    /** `4.data`, or the older `6.data|mac`: RSA-OAEP with SHA-1, what every compatible server uses. */
    fun open(sealed: String): ByteArray {
        val type = sealed.substringBefore('.', "")
        val body = sealed.substringAfter('.').substringBefore('|').fromBase64()
        if ((type != "4" && type != "6") || body == null || body.isEmpty()) throw CryptoError.unsupported()
        return try {
            Cipher.getInstance("RSA/ECB/OAEPPadding").run {
                init(Cipher.DECRYPT_MODE, key, OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT))
                doFinal(body)
            }
        } catch (_: GeneralSecurityException) {
            throw CryptoError.wrongKey()
        } catch (_: RuntimeException) {
            // Some providers report a value of the wrong length this way.
            throw CryptoError.wrongKey()
        }
    }
}
