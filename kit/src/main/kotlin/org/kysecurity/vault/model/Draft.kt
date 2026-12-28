package org.kysecurity.vault.model

import org.kysecurity.vault.crypto.CryptoError

/**
 * What a person has begun to write and not saved yet. It has every place an entry was read from, so that saving it later
 * keeps the same unknown fields as saving it at once.
 */
data class Draft(
    /** Null for a new item. */
    val itemID: String?,
    internal val revision: String?,
    val content: ItemContent,
    val folderID: String?,
    val favorite: Boolean,
    val needsCheck: Boolean,
) {
    constructor(base: VaultItem?, content: ItemContent, folderID: String?, favorite: Boolean, needsCheck: Boolean) :
        this(base?.id, base?.revision, content, folderID, favorite, needsCheck)

    override fun toString() = "Draft"

    internal fun encode(): ByteArray = JSON.of(
        "item" to JSON.optional(itemID), "revision" to JSON.optional(revision), "folder" to JSON.optional(folderID),
        "favorite" to JSON.Bool(favorite), "needsCheck" to JSON.Bool(needsCheck),
        "kind" to number(content.kind.number), "name" to JSON.Text(content.name), "notes" to JSON.Text(content.notes),
        "values" to JSON.Obj(content.values.mapValues { JSON.Text(it.value) }),
        "uris" to list(content.uris) { JSON.of("uri" to JSON.Text(it.uri), "match" to number(it.match), SOURCE to number(it.source)) },
        "fields" to list(content.fields) {
            JSON.of(
                "name" to JSON.Text(it.name), "value" to JSON.Text(it.value), "kind" to JSON.Text(it.kind.name),
                "linked" to number(it.linkedID), SOURCE to number(it.source),
            )
        },
        "history" to list(content.history) {
            JSON.of("password" to JSON.Text(it.password), "lastUsed" to JSON.Text(it.lastUsed), SOURCE to number(it.source))
        },
        "hasPasskey" to JSON.Bool(content.hasPasskey),
        "passkeys" to list(content.passkeys) { it.toJSON(JSON::Text).with(SOURCE, number(it.source)) },
    ).data

    internal companion object {
        private const val SOURCE = "source"

        private fun number(value: Int?): JSON = value?.let { JSON.Num(it.toLong()) } ?: JSON.Null
        private fun <T> list(values: List<T>, write: (T) -> JSON): JSON = JSON.Arr(values.map(write))

        /** Refuses what it can't read whole: half a draft would delete the other half when it is saved. */
        fun decode(data: ByteArray): Draft {
            fun bad(): Nothing = throw CryptoError.malformed()
            val all = JSON.parse(data)
            fun JSON.text(name: String): String = this[name]?.string ?: bad()
            fun JSON.yes(name: String): Boolean = this[name]?.bool ?: bad()
            fun <T> read(name: String, one: (JSON) -> T): List<T> = (all[name]?.array ?: bad()).map(one)
            val content = ItemContent(
                kind = ItemKind.of(all["kind"]?.int) ?: bad(), name = all.text("name"), notes = all.text("notes"),
                values = (all["values"] as? JSON.Obj ?: bad()).fields.mapValues { it.value.string ?: bad() },
                uris = read("uris") { LoginURI(it.text("uri"), it["match"]?.int, it[SOURCE]?.int) },
                fields = read("fields") { field ->
                    val kind = CustomField.Kind.entries.firstOrNull { it.name == field.text("kind") } ?: bad()
                    CustomField(field.text("name"), field.text("value"), kind, field["linked"]?.int, field[SOURCE]?.int)
                },
                history = read("history") { OldPassword(it.text("password"), it.text("lastUsed"), it[SOURCE]?.int) },
                hasPasskey = all.yes("hasPasskey"),
                passkeys = read("passkeys") { one ->
                    (Passkey.read(0) { one[it]?.string } ?: bad()).copy(source = one[SOURCE]?.int)
                },
            )
            return Draft(all["item"]?.string, all["revision"]?.string, content, all["folder"]?.string, all.yes("favorite"), all.yes("needsCheck"))
        }
    }
}
