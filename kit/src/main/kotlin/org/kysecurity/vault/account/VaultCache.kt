package org.kysecurity.vault.account

import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.util.UUID
import org.kysecurity.vault.crypto.AES
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.HKDF
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.from
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.crypto.utf8

/** The key that opens the vault, and the name under which this phone keeps it. */
class StoredKey(val key: VaultKey, val id: UUID = UUID.randomUUID())

/** Takes the place of what [file] held in one step, so there is always a whole one. */
fun replaceFile(file: File, data: ByteArray) {
    val next = File(file.path + ".next")
    try {
        FileOutputStream(next).use { it.write(data); it.fd.sync() }
        Files.move(next.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
    } catch (_: IOException) {
        next.delete()
        throw VaultError.Storage
    }
}

/**
 * The copy of the vault for use without a connection: the server's answer as it came, where every item is already
 * encrypted, sealed again as a whole because it also names folders, organisations and dates.
 * In front stands the name of the key that opens it.
 */
class VaultCache(directory: File) {
    class Content(val sync: ByteArray, val revision: Long, val date: Instant = Instant.now())

    private val file = File(directory, "vault.sealed")

    fun save(content: Content, key: StoredKey) {
        val id = bytes(key.id)
        val plain = ByteBuffer.allocate(16 + content.sync.size)
            .putLong(content.revision).putLong(content.date.toEpochMilli()).put(content.sync).array()
        val nonce = randomBytes(NONCE_BYTES)
        replaceFile(file, id + nonce + AES.sealGCM(plain, key(key.key), nonce, LABEL + id))
    }

    /** Which key opens the copy. Null when there is none; throws when the phone can't say. */
    fun keyID(): UUID? = try {
        file.inputStream().use { input ->
            val id = ByteArray(ID_BYTES)
            if (input.read(id) != ID_BYTES) null else ByteBuffer.wrap(id).run { UUID(long, long) }
        }
    } catch (_: FileNotFoundException) {
        if (file.exists()) throw VaultError.Storage else null
    } catch (_: IOException) {
        throw VaultError.Storage
    }

    /** Null when there is none, or it belongs to another key. */
    fun load(key: StoredKey): Content? = try {
        val data = file.readBytes()
        val id = bytes(key.id)
        if (data.size < ID_BYTES + NONCE_BYTES || !data.copyOf(ID_BYTES).contentEquals(id)) null else {
            val nonce = data.copyOfRange(ID_BYTES, ID_BYTES + NONCE_BYTES)
            val plain = AES.openGCM(data.from(ID_BYTES + NONCE_BYTES), key(key.key), nonce, LABEL + id)
            ByteBuffer.wrap(plain).run { Content(plain.from(16), long, Instant.ofEpochMilli(long)) }
        }
    } catch (_: IOException) {
        null
    } catch (_: CryptoError) {
        null
    }

    fun erase() {
        file.delete()
        File(file.path + ".next").delete()
    }

    private fun bytes(id: UUID) =
        ByteBuffer.allocate(ID_BYTES).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()

    private fun key(userKey: VaultKey) = HKDF.derive(userKey.encoded, ByteArray(0), LABEL)

    private companion object {
        val LABEL = "krotri-vault/cache/v1".utf8
        const val ID_BYTES = 16
        const val NONCE_BYTES = 12
    }
}
