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
import org.kysecurity.vault.model.Draft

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
 *
 * Beside it lies what the person has begun to write and not saved yet, sealed for the same user key. Every user key has
 * a file of its own for that, so nothing written later takes the place of a draft that could not be opened.
 */
class VaultCache(private val directory: File) {
    class Content(val sync: ByteArray, val revision: Long, val date: Instant = Instant.now())

    private val file = File(directory, "vault.sealed")
    private val stretching = File(directory, "stretching")
    private val erasing = File(directory, "erasing")

    fun save(content: Content, key: StoredKey) {
        val id = bytes(key.id)
        val plain = ByteBuffer.allocate(16 + content.sync.size)
            .putLong(content.revision).putLong(content.date.toEpochMilli()).put(content.sync).array()
        val nonce = randomBytes(NONCE_BYTES)
        replaceFile(file, id + nonce + AES.sealGCM(plain, key(key.key, LABEL), nonce, LABEL + id))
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
            val plain = AES.openGCM(data.from(ID_BYTES + NONCE_BYTES), key(key.key, LABEL), nonce, LABEL + id)
            ByteBuffer.wrap(plain).run { Content(plain.from(16), long, Instant.ofEpochMilli(long)) }
        }
    } catch (_: IOException) {
        null
    } catch (_: CryptoError) {
        null
    }

    /** Null takes it away. It is bound to the user key itself, which a repeated sign-in brings back under a new name. */
    fun saveDraft(content: Draft?, key: StoredKey) {
        val file = draftFile(key)
        if (content == null) {
            file.delete()
            File(file.path + ".next").delete()
            return
        }
        val nonce = randomBytes(NONCE_BYTES)
        replaceFile(file, nonce + AES.sealGCM(content.encode(), key(key.key, DRAFT), nonce, DRAFT))
    }

    /** Null when there is none this key opens. What can't be opened is left where it is. */
    fun loadDraft(key: StoredKey): Draft? = try {
        val data = draftFile(key).readBytes()
        if (data.size < NONCE_BYTES) null
        else Draft.decode(AES.openGCM(data.from(NONCE_BYTES), key(key.key, DRAFT), data.copyOf(NONCE_BYTES), DRAFT))
    } catch (_: IOException) {
        null
    } catch (_: CryptoError) {
        null
    }

    fun hasDraft(key: StoredKey): Boolean = draftFile(key).exists()

    /** Whether two keys, whatever their names, share one draft. */
    fun haveSameDraft(one: StoredKey, other: StoredKey): Boolean = draftFile(one) == draftFile(other)

    /** Whether something is still sealed for a user key other than this one. When the phone can't say, there may be. */
    fun hasOtherDrafts(key: StoredKey): Boolean {
        val own = draftFile(key).name
        return directory.list()?.any { it != own && isDraft(it) } ?: true
    }

    /** Whether a draft for another user key was written after the one for [key], or there is none for [key]. */
    fun hasNewerDraft(key: StoredKey): Boolean {
        val own = draftFile(key)
        val written = own.lastModified()
        return directory.listFiles().orEmpty().any { it != own && isDraft(it.name) && it.lastModified() > written }
    }

    /** Whether the draft for [key] was written after the one for [other]. */
    fun isNewerDraft(key: StoredKey, other: StoredKey): Boolean = draftFile(key).lastModified() > draftFile(other).lastModified()

    private fun draftFile(key: StoredKey) = File(directory, "draft-${key(key.key, DRAFT_NAME).copyOf(8).toHexString()}.sealed")

    private fun isDraft(name: String) = name.startsWith("draft-") && name.endsWith(".sealed")

    fun saveStretching(known: KnownStretching) = replaceFile(stretching, known.encode())

    /** Null when no master password was ever used here. Throws when there is something that can't be read. */
    fun knownStretching(): KnownStretching? {
        if (!stretching.exists()) return null
        val data = try { stretching.readBytes() } catch (_: IOException) { throw VaultError.KeyStorage }
        return KnownStretching.decode(data) ?: throw VaultError.KeyStorage
    }

    /** The person's sign-out has begun. Should the app end before it is done, the next start finishes it. */
    val isErasing: Boolean get() = erasing.exists()

    /** Said before anything is erased. That it can't be written is no reason not to erase. */
    fun beginErasing() { try { erasing.createNewFile() } catch (_: IOException) {} }

    fun erase() {
        for (file in listOf(file, stretching)) {
            file.delete()
            File(file.path + ".next").delete()
        }
        directory.listFiles().orEmpty().filter { it.name.startsWith("draft-") }.forEach(File::delete)
        erasing.delete()
    }

    private fun bytes(id: UUID) =
        ByteBuffer.allocate(ID_BYTES).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()

    private fun key(userKey: VaultKey, label: ByteArray) = HKDF.derive(userKey.encoded, ByteArray(0), label)

    private companion object {
        val LABEL = "krotri-vault/cache/v1".utf8
        val DRAFT = "krotri-vault/draft/v1".utf8
        val DRAFT_NAME = "krotri-vault/draft-name/v1".utf8
        const val ID_BYTES = 16
        const val NONCE_BYTES = 12
    }
}
