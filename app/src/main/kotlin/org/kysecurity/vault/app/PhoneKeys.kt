package org.kysecurity.vault.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.kysecurity.vault.account.PhoneSecrets
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.StoredKey
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.account.replaceFile
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.model.JSON

/**
 * The tokens and the user key, each sealed by a key that never leaves the phone's Keystore. The one for the user key
 * works once for every time the person shows a fingerprint, face or the phone's PIN, for sealing as well as opening.
 *
 * A Keystore that fails is reported and asked again later: nothing here is ever erased because of a failure.
 */
class PhoneKeys(private val context: Context) : PhoneSecrets {
    private val folder = File(context.noBackupFilesDir, "keys")
    private val sessionFile = File(folder, "session.sealed")

    /** User keys sealed after the question, waiting for [addUserKey]. */
    private val prepared = ConcurrentHashMap<UUID, ByteArray>()

    /** Null when nobody is signed in. */
    fun session(): Session? = guarded {
        if (!sessionFile.exists()) return@guarded null
        val key = store().getKey(SESSION, null) as? SecretKey ?: throw VaultError.KeyStorage
        val data = sessionFile.readBytes()
        if (data.size <= HEAD) throw VaultError.KeyStorage
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 1, IV_BYTES))
        cipher.updateAAD(label("session"))
        Session.decode(cipher.doFinal(data, HEAD, data.size - HEAD)) ?: throw VaultError.KeyStorage
    }

    override fun saveSession(session: Session) = guarded {
        val key = store().getKey(SESSION, null) as? SecretKey ?: newKey(SESSION, isStrong = false) {}
        val cipher = Cipher.getInstance(AES_GCM).apply { init(Cipher.ENCRYPT_MODE, key) }
        cipher.updateAAD(label("session"))
        write(sessionFile, cipher, session.encode())
    }

    /** Seals [key] for [owner], which asks the person. [addUserKey] then writes it. */
    suspend fun prepare(presence: Presence, key: StoredKey, owner: Session) {
        val cipher = withContext(Dispatchers.IO) {
            guarded { Cipher.getInstance(AES_GCM).apply { init(Cipher.ENCRYPT_MODE, newUserKey(alias(key.id))) } }
        }
        try {
            val allowed = presence.check("Protect your vault", cipher)
            prepared[key.id] = withContext(Dispatchers.IO) {
                guarded {
                    allowed.updateAAD(label("user-key", owner.server.origin, owner.userID.orEmpty(), key.id.toString()))
                    byteArrayOf(VERSION) + allowed.iv + allowed.doFinal(key.key.encoded)
                }
            }
        } catch (error: Exception) {
            removeUserKey(key.id)
            throw error
        }
    }

    override fun addUserKey(key: StoredKey) = guarded {
        folder.mkdirs()
        replaceFile(file(key.id), prepared.remove(key.id) ?: throw VaultError.KeyStorage)
    }

    /** Asks the person for the user key. Null when this phone no longer has it, as after its screen lock was removed. */
    suspend fun userKey(presence: Presence, id: UUID, owner: Session): StoredKey? {
        val file = file(id)
        val cipher = withContext(Dispatchers.IO) {
            guarded {
                if (!file.exists()) return@guarded null
                val key = try {
                    store().getKey(alias(id), null) as? SecretKey
                } catch (error: GeneralSecurityException) {
                    if (error.cause is KeyPermanentlyInvalidatedException) null else throw error
                } ?: return@guarded null
                val iv = file.inputStream().use { input -> ByteArray(HEAD).also { if (input.read(it) != HEAD) throw VaultError.KeyStorage } }
                try {
                    Cipher.getInstance(AES_GCM).apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv, 1, IV_BYTES)) }
                } catch (_: KeyPermanentlyInvalidatedException) {
                    null
                }
            }
        } ?: return null
        val allowed = presence.check("Unlock your vault", cipher)
        return withContext(Dispatchers.IO) {
            guarded {
                val data = file.readBytes()
                if (data[0] != VERSION) throw VaultError.KeyStorage
                allowed.updateAAD(label("user-key", owner.server.origin, owner.userID.orEmpty(), id.toString()))
                StoredKey(VaultKey.decode(allowed.doFinal(data, HEAD, data.size - HEAD)), id)
            }
        }
    }

    /** The user key's name when there is no offline copy that says it. */
    fun userKeyID(): UUID? = userKeyIDs().firstOrNull()

    /** The newest first. There is more than one only while an unsaved edit still needs an older one. */
    fun userKeyIDs(): List<UUID> = folder.listFiles().orEmpty().filter { it.name.endsWith(USER_KEY) }
        .sortedByDescending { it.lastModified() }.map { it.name }
        .mapNotNull { name -> runCatching { UUID.fromString(name.removeSuffix(USER_KEY)) }.getOrNull() }

    override fun removeUserKey(id: UUID) {
        prepared.remove(id)
        file(id).delete()
        runCatching { store().deleteEntry(alias(id)) }
    }

    override fun removeOtherUserKeys(id: UUID) = userKeyIDs().filter { it != id }.forEach(::removeUserKey)

    override fun erase() {
        prepared.clear()
        folder.deleteRecursively()
        runCatching {
            val store = store()
            store.aliases().toList().filter { it == SESSION || it.startsWith(USER_KEY_ALIAS) }.forEach(store::deleteEntry)
        }
    }

    private fun write(file: File, cipher: Cipher, plain: ByteArray) {
        folder.mkdirs()
        replaceFile(file, byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(plain))
    }

    private fun newUserKey(alias: String): SecretKey {
        val question: KeyGenParameterSpec.Builder.() -> Unit = {
            setUserAuthenticationRequired(true)
            setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        }
        return try { newKey(alias, isStrong = true, question) } catch (_: StrongBoxUnavailableException) {
            newKey(alias, isStrong = false, question)
        }
    }

    private fun newKey(alias: String, isStrong: Boolean, more: KeyGenParameterSpec.Builder.() -> Unit): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).setIsStrongBoxBacked(isStrong).apply(more).build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run { init(spec); generateKey() }
    }

    private fun store(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    private fun alias(id: UUID) = USER_KEY_ALIAS + id
    private fun file(id: UUID) = File(folder, id.toString() + USER_KEY)

    /** What a sealed file is for, so that one can't be put in another's place. */
    private fun label(vararg parts: String): ByteArray =
        JSON.Arr((listOf("krotri-vault/phone/v1", context.packageName) + parts).map { JSON.Text(it) }).data

    private inline fun <T> guarded(work: () -> T): T = try {
        work()
    } catch (error: Exception) {
        throw when (error) {
            is VaultError -> error
            is GeneralSecurityException, is ProviderException, is IllegalStateException, is IOException -> VaultError.KeyStorage
            else -> error
        }
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val AES_GCM = "AES/GCM/NoPadding"
        const val SESSION = "session"
        const val USER_KEY_ALIAS = "user-key-"
        const val USER_KEY = ".key"
        const val VERSION: Byte = 1
        const val IV_BYTES = 12
        const val HEAD = 1 + IV_BYTES
    }
}
