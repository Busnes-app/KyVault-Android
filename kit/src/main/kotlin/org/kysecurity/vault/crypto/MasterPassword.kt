package org.kysecurity.vault.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.KeyParameter

/** How a server account stretches its master password. */
sealed interface KDF {
    data class PBKDF2(val iterations: Int) : KDF
    data class Argon2id(val iterations: Int, val memoryMiB: Int, val parallelism: Int) : KDF

    /**
     * A server that names weaker settings than any real account has could be collecting password hashes to guess.
     * The upper limits keep it from exhausting the phone.
     */
    val isAcceptable: Boolean get() = when (this) {
        is PBKDF2 -> iterations in 100_000..10_000_000
        is Argon2id -> iterations in 2..20 && memoryMiB in 15..1024 && parallelism in 1..16
    }

    /** Whether passwords are at least as hard to guess as with [old]. Both have to be acceptable. */
    fun isAsStrong(old: KDF): Boolean = when (this) {
        is PBKDF2 -> old is PBKDF2 && iterations >= old.iterations
        is Argon2id -> when (old) {
            is Argon2id -> memoryMiB >= old.memoryMiB && iterations >= old.iterations ||
                memoryMiB * iterations >= old.memoryMiB * old.iterations && memoryMiB >= 32
            // Both usual settings, 3 × 64 MiB and 6 × 32 MiB, cost a guesser more than PBKDF2 does.
            is PBKDF2 -> iterations * memoryMiB >= 192 && memoryMiB >= 32
        }
    }
}

internal fun KDF.derive(password: ByteArray, salt: ByteArray): ByteArray {
    if (!isAcceptable) throw CryptoError.unsupported()
    return when (this) {
        is KDF.PBKDF2 -> pbkdf2(password, salt, iterations)
        is KDF.Argon2id -> try {
            val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13).withIterations(iterations)
                .withMemoryAsKB(memoryMiB * 1024).withParallelism(parallelism).withSalt(sha256(salt)).build()
            ByteArray(32).also { Argon2BytesGenerator().apply { init(parameters) }.generateBytes(password, it) }
        } catch (_: OutOfMemoryError) {
            // The account asks for more memory than this phone gives an app.
            throw CryptoError.unsupported()
        }
    }
}

internal fun pbkdf2(password: ByteArray, salt: ByteArray, iterations: Int): ByteArray {
    val generator = PKCS5S2ParametersGenerator(SHA256Digest())
    generator.init(password, salt, iterations)
    return (generator.generateDerivedMacParameters(256) as KeyParameter).key
}

/** The key that comes from a master password. It never leaves the phone; the server gets [loginHash]. */
internal class MasterKey(password: String, salt: String, kdf: KDF) {
    private val password = password.utf8
    private val key = kdf.derive(this.password, salt.trim().lowercase().utf8)

    fun loginHash(): String = pbkdf2(key, password, 1).base64

    /** Opens the account's user key. */
    fun openUserKey(sealed: String): VaultKey {
        val stretched = VaultKey.AesHmac(HKDF.expand(key, "enc".utf8), HKDF.expand(key, "mac".utf8))
        return VaultKey.decode(EncString.decrypt(sealed, stretched))
    }
}
