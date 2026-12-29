package org.kysecurity.vault.model

import java.net.URI
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.utf8Text

/**
 * Items in a file nobody has encrypted, to bring them here from another password manager. The JSON form is the one described
 * at https://bitwarden.com/help/condition-bitwarden-import/, which many of them write. Tables (CSV) are read by the column
 * names of the common browsers and password managers. The app reads such files and never writes one.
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

    override fun toString() = "VaultFile"

    companion object {
        const val SIZE_LIMIT = 20 * 1024 * 1024

        fun read(file: ByteArray): VaultFile {
            val text = try { file.utf8Text() } catch (_: CryptoError) { throw unknown() }.removePrefix("\uFEFF")
            val read = if (text.trimStart().startsWith("{")) readJSON(text) else readTable(text)
            if (read.entries.isEmpty() && read.left == 0) throw VaultError.Refused("There is nothing in this file.")
            return read
        }

        private fun unknown() = VaultError.Refused(
            "This file can't be read. Choose a JSON or CSV file with passwords that is not encrypted.",
        )

        private fun readJSON(text: String): VaultFile {
            val file = try { JSON.parse(text) } catch (_: CryptoError) { throw unknown() }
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

/** By itself: without its place in the item it was read from, and without what was there before. */
fun ItemContent.plain(): ItemContent = copy(
    values = values.filterValues(String::isNotEmpty), uris = uris.map { it.copy(source = null) }, fields = fields.map { it.copy(source = null) },
    history = history.map { it.copy(source = null) }, passkeys = passkeys.map { it.copy(source = null) }, hasPasskey = passkeys.isNotEmpty(),
)
