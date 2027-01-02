package org.kysecurity.vault.model

import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.text.Collator
import java.text.Normalizer
import java.time.Instant
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.EncString
import org.kysecurity.vault.crypto.RSAKey
import org.kysecurity.vault.crypto.SealedContent
import org.kysecurity.vault.crypto.SealedFile
import org.kysecurity.vault.crypto.SealedItem
import org.kysecurity.vault.crypto.VaultKey

class VaultItem internal constructor(
    val id: String,
    val kind: ItemKind,
    /** Null when this phone holds no key for it or does not know its format. */
    val content: ItemContent?,
    val organizationID: String?,
    val folderID: String?,
    val isFavorite: Boolean,
    /** The person asked to be checked again before its secrets are shown. */
    val needsCheck: Boolean,
    val isDeleted: Boolean,
    val isArchived: Boolean,
    val canEdit: Boolean,
    val canSeeSecrets: Boolean,
    val canDelete: Boolean,
    val files: List<VaultAttachment>,
    val created: Instant?,
    val changed: Instant?,
    /** The server's own words for [changed], which a save has to repeat exactly. */
    internal val revision: String?,
) {
    val name: String get() = when {
        content == null -> "Can't be read"
        content.name.isEmpty() -> "No name"
        else -> content.name
    }

    val subtitle: String get() {
        val content = content ?: return "Open it in the web vault"
        return when (kind) {
            ItemKind.LOGIN -> content.username
            ItemKind.CARD -> {
                val last = content["number"].filter(Char::isDigit).takeLast(4)
                listOf(content["brand"], if (last.length == 4) "•••• $last" else "").filter(String::isNotEmpty).joinToString(" ")
            }
            ItemKind.IDENTITY -> listOf(content["firstName"], content["lastName"]).filter(String::isNotEmpty).joinToString(" ")
            ItemKind.BANK_ACCOUNT -> content["bankName"]
            ItemKind.SSH_KEY -> content["fingerprint"]
            ItemKind.SECURE_NOTE -> "Secure note"
            ItemKind.DRIVERS_LICENSE, ItemKind.PASSPORT -> content["issuingCountry"]
        }
    }

    private val searchable: List<String> by lazy {
        content?.let { listOf(it.name, subtitle, it.notes) + it.uris.map(LoginURI::uri) }.orEmpty().map(::folded)
    }

    fun matches(search: String): Boolean = folded(search).let { wanted -> searchable.any { wanted in it } }

    /** This item as somebody saw it who began to edit it at [revision]. */
    internal fun at(revision: String?) = if (revision == this.revision) this else VaultItem(
        id, kind, content, organizationID, folderID, isFavorite, needsCheck, isDeleted, isArchived, canEdit, canSeeSecrets,
        canDelete, files, created, changed, revision,
    )

    override fun toString() = "VaultItem"
}

private val marks = Regex("\\p{Mn}+")

/** Without case and accents, so that `Muller` finds `Müller`. */
private fun folded(text: String): String = Normalizer.normalize(text, Normalizer.Form.NFKD).replace(marks, "").lowercase()

/** A file attached to an item. [name] is null when this app can't open it. [size] is what the server keeps, a little more than the file. */
data class VaultAttachment(val id: String, val name: String?, val size: Long?) {
    override fun toString() = "VaultAttachment"

    companion object {
        /** A file is held in memory once, still encrypted. */
        const val SIZE_LIMIT = 50L * 1024 * 1024
    }
}

data class VaultFolder(val id: String, val name: String)

data class VaultOrganization(val id: String, val name: String)

/** The opened vault: a server's answer to `/api/sync` and the keys that read it. Lives in memory only. */
class Vault private constructor(
    val userID: String,
    val email: String,
    val items: List<VaultItem>,
    val folders: List<VaultFolder>,
    val organizations: List<VaultOrganization>,
    private val raw: Map<String, JSON>,
    private val keys: Keys,
) {
    /** Takes over the server's answer to a change, without a full sync. */
    fun replacing(answer: ByteArray): Pair<Vault, VaultItem> {
        val cipher = JSON.parse(answer)
        val item = keys.read(cipher) ?: throw CryptoError.malformed()
        val items = sorted(items.filter { it.id != item.id } + item, VaultItem::name)
        return Vault(userID, email, items, folders, organizations, raw + (item.id to cipher), keys) to item
    }

    /** Writes the contents of a file of [item] to [to], from what the server keeps. Nothing is written unless it is whole. */
    fun open(file: VaultAttachment, item: VaultItem, sealed: ByteArray, to: OutputStream) {
        val cipher = raw[item.id] ?: throw CryptoError.malformed()
        val entry = cipher["attachments"]?.array?.firstOrNull { it["id"]?.string == file.id } ?: throw CryptoError.malformed()
        SealedFile.open(sealed, keys.file(cipher, entry), to)
    }

    /**
     * Encrypts [from] into [to] with a fresh file key and returns the JSON request that announces the file to the server.
     * Refuses files larger than [VaultAttachment.SIZE_LIMIT] or items this person can't edit.
     */
    fun sealAttachment(item: VaultItem, name: String, from: InputStream, to: File, limit: Long = VaultAttachment.SIZE_LIMIT): ByteArray {
        val cipher = raw[item.id] ?: throw CryptoError.malformed()
        if (!item.canEdit || item.isDeleted) throw CryptoError.unsupported()
        val fileKey = VaultKey.newItemKey()
        val sealedSize = SealedFile.seal(from, fileKey, to, limit)
        return attachmentRequest(cipher, name, sealedSize, fileKey)
    }

    /** In-memory form for small files and tests: returns `(metadata, sealedBytes)`. */
    fun sealAttachment(item: VaultItem, name: String, plain: ByteArray, limit: Long = VaultAttachment.SIZE_LIMIT): Pair<ByteArray, ByteArray> {
        val cipher = raw[item.id] ?: throw CryptoError.malformed()
        if (!item.canEdit || item.isDeleted) throw CryptoError.unsupported()
        val fileKey = VaultKey.newItemKey()
        val sealed = SealedFile.seal(plain, fileKey)
        if (sealed.size > limit) throw VaultError.Refused("This file is too large for the app.")
        return attachmentRequest(cipher, name, sealed.size.toLong(), fileKey) to sealed
    }

    private fun attachmentRequest(cipher: JSON, name: String, sealedSize: Long, fileKey: VaultKey.AesHmac): ByteArray {
        val itemKey = keys.item(cipher)
        val cleanName = name.trim().ifEmpty { "file" }
        return JSON.of(
            "key" to JSON.Text(EncString.encrypt(fileKey.encoded, SealedContent.BYTES, itemKey)),
            "fileName" to JSON.Text(EncString.encrypt(cleanName, itemKey)),
            "fileSize" to JSON.Num(sealedSize),
            "adminRequest" to JSON.Bool(false),
        ).data
    }

    /** What [draft] was begun on, so that a save still notices changes made since. Null for a new item, or when it is gone. */
    fun base(draft: Draft): VaultItem? = items.firstOrNull { it.id == draft.itemID }?.at(draft.revision)

    /**
     * The body that saves a new personal item ([base] null) or a change to [base], the item as it was when the person
     * began to edit it.
     */
    fun saveRequest(
        edited: ItemContent, base: VaultItem?, folderID: String?, favorite: Boolean, needsCheck: Boolean,
        now: Instant = Instant.now(),
    ): ByteArray {
        var body = if (base == null) newItem(edited, now) else change(edited, base, now)
        body = body.with("folderId", JSON.optional(folderID)).with("favorite", JSON.Bool(favorite))
            .with("reprompt", JSON.Num(if (needsCheck) 1 else 0)).with("encryptedFor", JSON.Text(userID))
        val keyID = keys.user.id
        if (body["organizationId"]?.string == null && keyID != null) body = body.with("encryptedByKeyId", JSON.Text(keyID))
        return body.data
    }

    private fun change(edited: ItemContent, base: VaultItem, now: Instant): JSON {
        val cipher = raw[base.id]
        val item = items.firstOrNull { it.id == base.id }
        val old = item?.content
        if (cipher == null || old == null || !item.canEdit || item.kind != edited.kind) throw CryptoError.unsupported()
        val revision = item.revision
        if (revision == null || revision != base.revision) throw VaultError.ChangedElsewhere
        val content = edited.rememberingPassword(old, now)
        val kept = KEPT + item.kind.field
        // A save replaces the whole item, so what this app does not know goes back too.
        val unknown = (cipher as JSON.Obj).fields.filter { (name, value) ->
            value != JSON.Null && name.replaceFirstChar(Char::lowercaseChar).let { it !in kept && it !in LEFT_OUT }
        }
        val body = JSON.Obj(kept.mapNotNull { name -> cipher[name]?.let { name to it } }.toMap() + unknown)
            .with("lastKnownRevisionDate", JSON.Text(revision))
        val key = keys.item(cipher)
        val data = SealedItem.text(cipher, item.kind)
            ?: return content.writeFields(body.with("data", null), old, now) { JSON.Text(EncString.encrypt(it, key)) }
        val document = content.writeDocument(SealedItem.open(data, key), old, now)
        return body.with("data", JSON.Text(SealedItem.seal(document, key)))
    }

    private fun newItem(edited: ItemContent, now: Instant): JSON {
        val old = ItemContent(edited.kind)
        val content = edited.plain()
        val body = JSON.of("type" to JSON.Num(edited.kind.number.toLong()), "organizationId" to JSON.Null)
        if (keys.user !is VaultKey.Cose) return content.writeFields(body, old, now) { JSON.Text(EncString.encrypt(it, keys.user)) }
        val key = VaultKey.newItemKey()
        val document = content.writeDocument(emptyDocument(edited.kind), old, now)
        return body.with("name", JSON.Null)
            .with("key", JSON.Text(EncString.encrypt(key.encoded, SealedContent.LEGACY_KEY, keys.user)))
            .with("data", JSON.Text(SealedItem.seal(document, key)))
    }

    /**
     * Whether a passkey may be put into this login. How the newest format writes passkeys is not documented, so there a
     * passkey gets a login of its own: should another app stumble over it, no password is behind it.
     */
    fun canTake(passkey: Passkey, item: VaultItem): Boolean =
        item.canTake(passkey) && raw[item.id]?.let { SealedItem.text(it, item.kind) == null } == true

    /** [content] as the new items it takes: see [canTake] for why that can be more than one. */
    fun parts(content: ItemContent): List<ItemContent> =
        if (keys.user !is VaultKey.Cose || content.passkeys.isEmpty()) listOf(content)
        else listOf(content.copy(passkeys = emptyList(), hasPasskey = false)) + content.passkeys.map {
            ItemContent(ItemKind.LOGIN, content.name, values = mapOf("username" to it.userName), uris = content.uris).adding(it)
        }

    fun folderRequest(name: String): ByteArray = JSON.of("name" to JSON.Text(EncString.encrypt(name, keys.user))).data

    /**
     * Reads an import file: plain JSON, CSV, password-protected encrypted JSON, or an account-restricted encrypted JSON
     * encrypted for this account.
     */
    fun readFile(file: ByteArray): VaultFile.Opened {
        val text = VaultFile.decode(file)
        if (text.trimStart().startsWith("{")) {
            val json = VaultFile.parseJSON(text)
            if (json["encrypted"]?.bool == true) {
                if (json["passwordProtected"]?.bool == true) return VaultFile.Opened.NeedsPassword(VaultFile.parseLocked(json))
                return VaultFile.Opened.Ready(openAccountEncrypted(json))
            }
        }
        return VaultFile.inspect(file)
    }

    private fun openAccountEncrypted(file: JSON): VaultFile {
        val otherAccount = VaultError.Refused(
            "This file was encrypted for another account and can't be opened here. Export it with a password instead.",
        )
        file["encKeyValidation_DO_NOT_EDIT"]?.string?.takeIf(String::isNotEmpty)?.let { validation ->
            try { EncString.decryptText(validation, keys.user) } catch (error: CryptoError) {
                if (error.reason == CryptoError.Reason.WRONG_KEY) throw otherAccount
                throw VaultError.Refused("This encrypted file can't be read.")
            }
        }
        val items = file["items"]?.array ?: throw VaultFile.unknown()
        val folders = file["folders"]?.array.orEmpty().mapNotNull { folder ->
            val id = folder["id"]?.string ?: return@mapNotNull null
            val sealed = folder["name"]?.string ?: return@mapNotNull null
            runCatching { EncString.decryptText(sealed, keys.user) }.getOrNull()?.let { id to it }
        }.toMap()
        var wrongKey = 0
        val entries = items.mapNotNull { item ->
            val kind = ItemKind.of(item["type"]?.int) ?: return@mapNotNull null
            val content = try {
                val key = keys.item(item)
                val data = SealedItem.text(item, kind)
                if (data == null) {
                    if (item[kind.field] !is JSON.Obj) return@mapNotNull null
                    readFields(item, kind) { EncString.decryptText(it, key) }
                } else {
                    readDocument(SealedItem.open(data, key), kind)
                }
            } catch (error: CryptoError) {
                if (error.reason == CryptoError.Reason.WRONG_KEY) wrongKey += 1
                return@mapNotNull null
            }
            VaultFile.Entry(
                content.plain(), item["folderId"]?.string?.let(folders::get)?.ifBlank { null }, item["favorite"]?.bool == true,
                item["reprompt"]?.int == 1, item["archivedDate"]?.string != null,
            )
        }
        if (entries.isEmpty() && wrongKey > 0) throw otherAccount
        if (entries.isEmpty() && items.isEmpty()) throw VaultError.Refused("There is nothing in this file.")
        return VaultFile(entries, items.size - entries.size)
    }

    override fun toString() = "Vault"

    /** The keys that read the items: the person's own and those of their organisations. */
    private class Keys(val user: VaultKey, val organizations: Map<String, VaultKey>) {
        fun owner(cipher: JSON): VaultKey? {
            val id = cipher["organizationId"]?.string ?: return user
            return organizations[id]
        }

        fun item(cipher: JSON): VaultKey {
            val owner = owner(cipher) ?: throw CryptoError.wrongKey()
            val sealed = cipher["key"]?.string
            return if (sealed.isNullOrEmpty()) owner else VaultKey.decode(EncString.decrypt(sealed, owner))
        }

        fun read(cipher: JSON): VaultItem? {
            val id = cipher["id"]?.string ?: return null
            val kind = ItemKind.of(cipher["type"]?.int) ?: return null
            val content = runCatching {
                val key = item(cipher)
                val data = SealedItem.text(cipher, kind)
                if (data == null) readFields(cipher, kind) { EncString.decryptText(it, key) } else readDocument(SealedItem.open(data, key), kind)
            }.getOrNull()
            val canEdit = cipher["edit"]?.bool ?: true
            return VaultItem(
                id = id, kind = kind, content = content, organizationID = cipher["organizationId"]?.string,
                folderID = cipher["folderId"]?.string, isFavorite = cipher["favorite"]?.bool ?: false,
                needsCheck = cipher["reprompt"]?.int == 1, isDeleted = cipher["deletedDate"]?.string != null,
                isArchived = cipher["archivedDate"]?.string != null, canEdit = canEdit,
                canSeeSecrets = cipher["viewPassword"]?.bool ?: true,
                canDelete = cipher["permissions"]?.get("delete")?.bool ?: canEdit,
                files = files(cipher),
                created = cipher["creationDate"]?.string?.let(::vaultDate),
                changed = cipher["revisionDate"]?.string?.let(::vaultDate),
                revision = cipher["revisionDate"]?.string,
            )
        }

        /** What the older ones have no key of their own for, this app does not open. */
        fun file(cipher: JSON, file: JSON): VaultKey {
            val sealed = file["key"]?.string?.takeIf(String::isNotEmpty) ?: throw CryptoError.unsupported()
            return VaultKey.decode(EncString.decrypt(sealed, item(cipher)))
        }

        private fun files(cipher: JSON): List<VaultAttachment> = cipher["attachments"]?.array.orEmpty().mapNotNull { file ->
            val id = file["id"]?.string ?: return@mapNotNull null
            val name = runCatching { EncString.decryptText(file["fileName"]!!.string!!, item(cipher)) }.getOrNull()
            val size = file["size"].let { (it as? JSON.Num)?.value ?: it?.string?.toLongOrNull() }
            VaultAttachment(id, name?.takeIf { runCatching { file(cipher, file) }.isSuccess }, size)
        }

        /**
         * Asks the outermost value of each entry, so an item format this app does not know says nothing about the key.
         * Single damaged entries are no reason to refuse the rest, nor is an organisation that can't be opened beside
         * own entries. Without own items and folders, the private key and the organisations' items decide.
         */
        fun fit(privateKey: String?, ciphers: List<JSON>, folders: List<JSON>): Boolean {
            /** Null when the encryption itself is unknown here, which tells nothing either way. */
            fun opens(text: String, key: VaultKey?, isKey: Boolean = false): Boolean? {
                if (key == null) return false
                return try {
                    EncString.decrypt(text, key).also { if (isKey) VaultKey.decode(it) }
                    true
                } catch (error: CryptoError) {
                    if (error.reason == CryptoError.Reason.UNSUPPORTED) null else false
                }
            }
            fun opens(cipher: JSON): Boolean? {
                cipher["key"]?.string?.takeIf(String::isNotEmpty)?.let { return opens(it, owner(cipher), isKey = true) }
                return cipher["name"]?.string?.takeIf(String::isNotEmpty)?.let { opens(it, owner(cipher)) }
            }
            fun most(answers: List<Boolean>) = answers.count { it } * 2 >= answers.size

            val names = folders.mapNotNull { it["name"]?.string?.takeIf(String::isNotEmpty) }
            val (shared, personal) = ciphers.partition { it["organizationId"]?.string != null }
            val own = personal.mapNotNull(::opens) + names.mapNotNull { opens(it, user) }
            if (own.isNotEmpty()) return most(own)
            val account = privateKey?.takeIf(String::isNotEmpty)?.let { listOf(opens(it, user)) }.orEmpty()
            if (ciphers.isEmpty() && names.isEmpty()) return account.all { it == true }
            val others = shared.mapNotNull(::opens)
            return most(account.filterNotNull()) && most(others) && true in others
        }
    }

    companion object {
        /** What a save repeats from the server's answer, beside the part named after the kind of item. */
        private val KEPT = listOf("type", "key", "organizationId", "name", "notes", "fields", "passwordHistory", "data", "archivedDate")

        /** What only the server says about an item, or [saveRequest] says anew. */
        internal val LEFT_OUT = setOf(
            "id", "object", "revisionDate", "creationDate", "deletedDate", "edit", "viewPassword", "permissions",
            "organizationUseTotp", "collectionIds", "attachments", "folderId", "favorite", "reprompt", "encryptedFor",
            "encryptedByKeyId", "lastKnownRevisionDate",
        ) + ItemKind.entries.map { it.field }

        /** Names in the server's answer about an item that this app has no idea of. */
        internal fun unknownNames(cipher: JSON): Set<String> =
            (cipher as? JSON.Obj)?.fields?.keys.orEmpty().map { it.replaceFirstChar(Char::lowercaseChar) }.toSet() - KEPT.toSet() - LEFT_OUT

        /** The answer to a sync, with the answer to a later change of one item in it. */
        fun putting(answer: ByteArray, into: ByteArray): ByteArray {
            val cipher = JSON.parse(answer)
            val id = cipher["id"]?.string ?: throw CryptoError.malformed()
            return changing(into) { ciphers ->
                if (ciphers.none { it["id"]?.string == id }) ciphers + cipher
                else ciphers.map { if (it["id"]?.string == id) cipher else it }
            }
        }

        fun removing(id: String, from: ByteArray): ByteArray = changing(from) { ciphers -> ciphers.filter { it["id"]?.string != id } }

        private fun changing(sync: ByteArray, edit: (List<JSON>) -> List<JSON>): ByteArray {
            val all = JSON.parse(sync)
            val ciphers = all["ciphers"]?.array ?: throw CryptoError.malformed()
            return all.with("Ciphers", null).with("ciphers", JSON.Arr(edit(ciphers))).data
        }

        /**
         * [isNew]: this comes from the server and is about to replace the copy on this phone. It is refused when most
         * of it is encrypted with another key, so that a readable copy never gives way to one nobody can read here.
         */
        fun open(sync: ByteArray, userKey: VaultKey, isNew: Boolean = false): Vault {
            val answer = JSON.parse(sync)
            val profile = answer["profile"]
            val userID = profile?.get("id")?.string
            val ciphers = answer["ciphers"]?.array
            if (userID == null || ciphers == null) throw CryptoError.malformed()

            val memberships = profile["organizations"]?.array.orEmpty()
            val wrapped = profile["accountKeys"]?.get("publicKeyEncryptionKeyPair")?.get("wrappedPrivateKey")?.string
                ?: profile["privateKey"]?.string
            val rsa = if (memberships.isEmpty() || wrapped == null) null
                else runCatching { RSAKey(EncString.decrypt(wrapped, userKey)) }.getOrNull()
            val organizationKeys = LinkedHashMap<String, VaultKey>()
            val organizations = memberships.mapNotNull { organization ->
                val id = organization["id"]?.string
                val sealed = organization["key"]?.string
                if (rsa == null || id == null || sealed == null) return@mapNotNull null
                organizationKeys[id] = runCatching { VaultKey.decode(rsa.open(sealed)) }.getOrNull() ?: return@mapNotNull null
                VaultOrganization(id, organization["name"]?.string ?: "Organisation")
            }
            val keys = Keys(userKey, organizationKeys)
            val folders = answer["folders"]?.array.orEmpty()
            if (isNew && !keys.fit(wrapped, ciphers, folders)) throw VaultError.OtherKey

            val items = ciphers.mapNotNull { cipher -> keys.read(cipher)?.let { it to cipher } }
            return Vault(
                userID, profile["email"]?.string.orEmpty(),
                sorted(items.map { it.first }, VaultItem::name),
                sorted(folders.mapNotNull { folder ->
                    val id = folder["id"]?.string
                    val sealed = folder["name"]?.string
                    if (id == null || sealed == null) null
                    else VaultFolder(id, runCatching { EncString.decryptText(sealed, userKey) }.getOrDefault("Can't be read"))
                }, VaultFolder::name),
                organizations, items.associate { it.first.id to it.second }, keys,
            )
        }

        private fun <T> sorted(list: List<T>, name: (T) -> String): List<T> {
            val collator = Collator.getInstance().apply { strength = Collator.SECONDARY }
            return list.map { collator.getCollationKey(name(it)) to it }.sortedBy { it.first }.map { it.second }
        }
    }
}
