package org.kysecurity.vault.model

import java.net.URI
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.EncString
import org.kysecurity.vault.crypto.HKDF
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.derive
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.crypto.utf8Text

/**
 * Items in a file, to bring them here from another password manager or browser. Plain and encrypted JSON files follow the
 * form described at https://bitwarden.com/help/condition-bitwarden-import/ and https://bitwarden.com/help/encrypted-export/.
 * Tables (CSV) are read by the column names of the common browsers and password managers. The app reads such files and never
 * writes one.
 */
class VaultFile(
    val entries: List<Entry>,
    /** How many could not be taken along. */
    val left: Int,
) {
    class Entry(
        val content: ItemContent, val folder: String? = null, val favorite: Boolean = false,
        val needsCheck: Boolean = false, val isArchived: Boolean = false,
    ) {
        override fun toString() = "Entry"
    }

    /** Result of inspecting a chosen import file before adding its items. */
    sealed interface Opened {
        class Ready(val file: VaultFile) : Opened {
            override fun toString() = "Ready"
        }

        class NeedsPassword(val locked: LockedVaultFile) : Opened {
            override fun toString() = "NeedsPassword"
        }
    }

    override fun toString() = "VaultFile"

    companion object {
        const val SIZE_LIMIT = 20 * 1024 * 1024

        /** Reads an unencrypted JSON or CSV file. Refuses encrypted files. */
        fun read(file: ByteArray): VaultFile {
            val text = decode(file)
            val read = if (text.trimStart().startsWith("{")) readJSON(parseJSON(text)) else readTable(text)
            if (read.entries.isEmpty() && read.left == 0) throw VaultError.Refused("There is nothing in this file.")
            return read
        }

        /**
         * Reads a plain JSON/CSV file or recognizes a password-protected encrypted JSON file. Account-restricted encrypted
         * files need [Vault.readFile].
         */
        fun inspect(file: ByteArray): Opened {
            val text = decode(file)
            if (text.trimStart().startsWith("{")) {
                val json = parseJSON(text)
                if (json["encrypted"]?.bool == true) {
                    if (json["passwordProtected"]?.bool == true) return Opened.NeedsPassword(parseLocked(json))
                    throw VaultError.Refused("This file was encrypted for a specific account and can't be opened here.")
                }
                val read = readJSON(json)
                if (read.entries.isEmpty() && read.left == 0) throw VaultError.Refused("There is nothing in this file.")
                return Opened.Ready(read)
            }
            val read = readTable(text)
            if (read.entries.isEmpty() && read.left == 0) throw VaultError.Refused("There is nothing in this file.")
            return Opened.Ready(read)
        }

        internal fun decode(file: ByteArray): String =
            try { file.utf8Text() } catch (_: CryptoError) { throw unknown() }.removePrefix("\uFEFF")

        internal fun parseJSON(text: String): JSON = try { JSON.parse(text) } catch (_: CryptoError) { throw unknown() }

        internal fun unknown() = VaultError.Refused(
            "This file can't be read. Choose a JSON or CSV file with passwords.",
        )

        internal fun parseLocked(file: JSON): LockedVaultFile {
            val salt = file["salt"]?.string?.takeIf(String::isNotEmpty) ?: throw unknown()
            val data = file["data"]?.string?.takeIf(String::isNotEmpty) ?: throw unknown()
            val validation = file["encKeyValidation_DO_NOT_EDIT"]?.string?.takeIf(String::isNotEmpty)
            val iterations = file["kdfIterations"]?.int ?: throw unknown()
            val kdf = when (file["kdfType"]?.int) {
                0 -> KDF.PBKDF2(iterations)
                1 -> KDF.Argon2id(
                    iterations,
                    file["kdfMemory"]?.int ?: throw unknown(),
                    file["kdfParallelism"]?.int ?: throw unknown(),
                )
                else -> throw VaultError.Refused("This encrypted file uses settings this app does not know.")
            }
            if (!kdf.isAcceptable) throw VaultError.Refused("This encrypted file uses settings this app does not accept.")
            return LockedVaultFile(salt, kdf, validation, data)
        }

        internal fun readUnencryptedJSON(text: String): VaultFile {
            val file = parseJSON(text.removePrefix("\uFEFF"))
            if (file["encrypted"]?.bool == true) throw unknown()
            return readJSON(file)
        }

        private fun readJSON(file: JSON): VaultFile {
            val items = file["items"]?.array ?: throw unknown()
            if (file["encrypted"]?.bool == true) throw unknown()
            val folders = file["folders"]?.array.orEmpty().associate { it["id"]?.string to it["name"]?.string }
            val entries = items.mapNotNull { item ->
                val kind = ItemKind.of(item["type"]?.int) ?: return@mapNotNull null
                if (item[kind.field] !is JSON.Obj) return@mapNotNull null
                val content = runCatching { readFields(item, kind) { it } }.getOrNull() ?: return@mapNotNull null
                Entry(
                    content.plain(), item["folderId"]?.string?.let(folders::get)?.ifBlank { null }, item["favorite"]?.bool == true,
                    item["reprompt"]?.int == 1, item["archivedDate"]?.string != null,
                )
            }
            return VaultFile(entries, items.size - entries.size)
        }

        private val names = listOf("name", "title")
        private val addresses = listOf("login_uri", "url", "website")
        private val usernames = listOf("login_username", "username", "email")
        private val passwords = listOf("login_password", "password")
        private val codes = listOf("login_totp", "otpauth", "totp")
        private val notes = listOf("notes", "note", "extra")

        private fun readTable(text: String): VaultFile {
            val rows = rows(text)
            val header = rows.firstOrNull().orEmpty().map { it.trim().lowercase() }
            if (header.none { it in passwords } || header.none { it in names || it in addresses }) throw unknown()
            var left = 0
            val entries = rows.drop(1).filter { row -> row.any(String::isNotBlank) }.mapNotNull { row ->
                fun value(columns: List<String>): String =
                    columns.firstNotNullOfOrNull { column -> row.getOrNull(header.indexOf(column))?.takeIf(String::isNotEmpty) }.orEmpty()
                // A row of another length has lost its commas or quotes, and then a password could end up as a name.
                if (row.size != header.size) { left += 1; return@mapNotNull null }
                val address = value(addresses)
                // LastPass marks its notes with this address.
                val isNote = value(listOf("type")) == "note" || address == "http://sn"
                val login = mapOf("username" to value(usernames), "password" to value(passwords), "totp" to value(codes))
                val name = value(names).ifBlank { runCatching { URI(address).host }.getOrNull() ?: address }
                if (name.isBlank() && login.values.all(String::isEmpty) && value(notes).isEmpty()) { left += 1; return@mapNotNull null }
                Entry(
                    ItemContent(
                        if (isNote) ItemKind.SECURE_NOTE else ItemKind.LOGIN, name, value(notes),
                        if (isNote) emptyMap() else login.filterValues(String::isNotEmpty),
                        if (isNote) emptyList() else split(address).map { LoginURI(it) },
                        value(listOf("fields")).lines().filter(String::isNotBlank).map {
                            CustomField(it.substringBefore(": "), it.substringAfter(": ", ""))
                        },
                    ),
                    value(listOf("folder", "grouping")).ifBlank { null }, value(listOf("favorite", "fav")) == "1",
                    value(listOf("reprompt")) == "1",
                )
            }
            return VaultFile(entries, left)
        }

        /** Several addresses share one column. A comma can also be part of an address, so each piece has to look like one. */
        private fun split(address: String): List<String> {
            if (address.isBlank()) return emptyList()
            val pieces = address.split(',').map(String::trim)
            return if (pieces.all { "://" in it }) pieces else listOf(address.trim())
        }

        /** RFC 4180: values in quotes may hold commas, line breaks and doubled quotes. */
        private fun rows(text: String): List<List<String>> {
            val rows = ArrayList<List<String>>()
            var row = ArrayList<String>()
            val value = StringBuilder()
            var isQuoted = false
            var at = 0
            fun endValue() { row.add(value.toString()); value.clear() }
            fun endRow() { endValue(); rows.add(row); row = ArrayList() }
            while (at < text.length) {
                val char = text[at++]
                when {
                    isQuoted && char == '"' && text.getOrNull(at) == '"' -> { value.append('"'); at += 1 }
                    isQuoted && char == '"' -> isQuoted = false
                    isQuoted -> value.append(char)
                    char == '"' && value.isEmpty() -> isQuoted = true
                    char == ',' -> endValue()
                    char == '\n' -> endRow()
                    char == '\r' && text.getOrNull(at) == '\n' -> {}
                    else -> value.append(char)
                }
            }
            if (isQuoted) throw unknown()
            if (value.isNotEmpty() || row.isNotEmpty()) endRow()
            return rows
        }
    }
}

/** A password-protected encrypted JSON export waiting for its password. */
class LockedVaultFile internal constructor(
    private val salt: String,
    private val kdf: KDF,
    private val validation: String?,
    private val data: String,
) {
    /** Opens the file with [password], or throws [VaultError.WrongFilePassword] when it does not fit. */
    fun open(password: String): VaultFile {
        val master = try { kdf.derive(password.utf8, salt.utf8) } catch (_: CryptoError) {
            throw VaultError.Refused("This encrypted file uses settings this app does not accept.")
        }
        val key = VaultKey.AesHmac(HKDF.expand(master, "enc".utf8), HKDF.expand(master, "mac".utf8))
        if (validation != null) {
            try { EncString.decryptText(validation, key) } catch (error: CryptoError) {
                if (error.reason == CryptoError.Reason.WRONG_KEY) throw VaultError.WrongFilePassword
                throw VaultError.Refused("This encrypted file can't be read.")
            }
        }
        val plain = try { EncString.decryptText(data, key) } catch (error: CryptoError) {
            if (error.reason == CryptoError.Reason.WRONG_KEY) throw VaultError.WrongFilePassword
            throw VaultError.Refused("This encrypted file can't be read.")
        }
        val read = VaultFile.readUnencryptedJSON(plain)
        if (read.entries.isEmpty() && read.left == 0) throw VaultError.Refused("There is nothing in this file.")
        return read
    }

    override fun toString() = "LockedVaultFile"
}

/** By itself: without its place in the item it was read from, and without what was there before. */
fun ItemContent.plain(): ItemContent = copy(
    values = values.filterValues(String::isNotEmpty), uris = uris.map { it.copy(source = null) }, fields = fields.map { it.copy(source = null) },
    history = history.map { it.copy(source = null) }, passkeys = passkeys.map { it.copy(source = null) }, hasPasskey = passkeys.isNotEmpty(),
)
