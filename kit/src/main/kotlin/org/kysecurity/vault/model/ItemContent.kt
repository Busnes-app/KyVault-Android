package org.kysecurity.vault.model

import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import org.kysecurity.vault.crypto.CBOR
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.EncString
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.base64
import org.kysecurity.vault.crypto.sha256
import org.kysecurity.vault.crypto.utf8

/**
 * One address of a login. [match] is how it is compared with a website; null is the usual way (`SiteMatch`).
 * [source] is its place in the list it was read from: what else that entry holds is kept when it is saved.
 */
data class LoginURI(val uri: String = "", val match: Int? = null, val source: Int? = null) {
    override fun toString() = "LoginURI"
}

/** [source] is as in [LoginURI]. */
data class CustomField(
    val name: String = "", val value: String = "", val kind: Kind = Kind.TEXT, val linkedID: Int? = null,
    val source: Int? = null,
) {
    enum class Kind { TEXT, HIDDEN, BOOLEAN, LINKED }

    override fun toString() = "CustomField"
}

data class OldPassword(val password: String, val lastUsed: String, val source: Int? = null) {
    val date: Instant? get() = vaultDate(lastUsed)
    override fun toString() = "OldPassword"
}

/** What a person sees and edits. The values of a kind keep the names the formats give them ([ItemKind.fields]). */
data class ItemContent(
    val kind: ItemKind,
    val name: String = "",
    val notes: String = "",
    val values: Map<String, String> = emptyMap(),
    val uris: List<LoginURI> = emptyList(),
    val fields: List<CustomField> = emptyList(),
    val history: List<OldPassword> = emptyList(),
    /** Also true for a passkey this app can't read. */
    val hasPasskey: Boolean = false,
    val passkeys: List<Passkey> = emptyList(),
) {
    operator fun get(field: String): String = values[field].orEmpty()

    fun with(field: String, value: String): ItemContent =
        copy(values = if (value.isEmpty()) values - field else values + (field to value))

    val username: String get() = this["username"]
    val password: String get() = this["password"]
    val totp: String get() = this["totp"]

    /** Contents never reach a log. */
    override fun toString() = "ItemContent"

    /** A changed password joins the history, so a mistake can be undone. */
    internal fun rememberingPassword(old: ItemContent, now: Instant): ItemContent = copy(
        history = if (kind != ItemKind.LOGIN || old.password.isEmpty() || old.password == password) old.history
        else (listOf(OldPassword(old.password, now.vaultText)) + old.history).take(HISTORY_LIMIT)
    )

    internal companion object {
        const val HISTORY_LIMIT = 5
    }
}

private val vaultFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC)

internal val Instant.vaultText: String get() = vaultFormat.format(this)

internal fun vaultDate(text: String): Instant? =
    if (text.length < 19) null else runCatching { Instant.parse(text.take(19) + "Z") }.getOrNull()

/** Entries of a list this app could not show. They stay when the list is saved. */
private fun <T> List<T>.unread(shown: List<Int?>): List<T> = filterIndexed { index, _ -> index !in shown }

/** The entry [source] names in what was read, with what it was read from. */
private fun <T> List<T>.before(source: Int?, sourceOf: (T) -> Int?): T? =
    if (source == null) null else firstOrNull { sourceOf(it) == source }

// The older format: each value encrypted by itself

/** One name differs between the formats. */
private fun wireName(field: String, part: JSON): String =
    if (field == "fingerprint" && part["fingerprint"] == null) "keyFingerprint" else field

internal fun readFields(raw: JSON, kind: ItemKind, key: VaultKey): ItemContent {
    fun open(value: JSON?): String? = value?.string?.takeIf { it.isNotEmpty() }?.let { EncString.decryptText(it, key) }
    val part = raw[kind.field] ?: JSON.Null
    return ItemContent(
        kind = kind,
        name = open(raw["name"]).orEmpty(),
        notes = open(raw["notes"]).orEmpty(),
        values = kind.fields.mapNotNull { field -> open(part[wireName(field.id, part)])?.let { field.id to it } }.toMap(),
        uris = part["uris"]?.array.orEmpty().mapIndexedNotNull { index, entry ->
            open(entry["uri"])?.let { LoginURI(it, entry["match"]?.int, index) }
        },
        fields = raw["fields"]?.array.orEmpty().mapIndexed { index, entry ->
            CustomField(
                open(entry["name"]).orEmpty(), open(entry["value"]).orEmpty(),
                entry["type"]?.int?.let(CustomField.Kind.entries::getOrNull) ?: CustomField.Kind.HIDDEN,
                entry["linkedId"]?.int, index,
            )
        },
        history = raw["passwordHistory"]?.array.orEmpty().mapIndexedNotNull { index, entry ->
            open(entry["password"])?.let { OldPassword(it, entry["lastUsedDate"]?.string.orEmpty(), index) }
        },
        hasPasskey = part["fido2Credentials"]?.array?.isNotEmpty() == true,
        // A damaged one does not hide the rest of the item.
        passkeys = part["fido2Credentials"]?.array.orEmpty().mapIndexedNotNull { index, entry ->
            runCatching {
                Passkey.read(index) { name -> if (name == "creationDate") entry[name]?.string else open(entry[name]) }
            }.getOrNull()
        },
    )
}

/** [raw] with what differs from [old] encrypted again. Everything else keeps its bytes. */
internal fun ItemContent.writeFields(raw: JSON, old: ItemContent, key: VaultKey, now: Instant): JSON {
    fun seal(value: String): JSON = if (value.isEmpty()) JSON.Null else JSON.Text(EncString.encrypt(value, key))
    fun number(value: Int?): JSON = value?.let { JSON.Num(it.toLong()) } ?: JSON.Null
    val empty = JSON.of()
    var out = raw
    if (name != old.name) out = out.with("name", seal(name))
    if (notes != old.notes) out = out.with("notes", seal(notes))
    var part = raw[kind.field] as? JSON.Obj ?: empty
    for (field in kind.fields) {
        if (this[field.id] != old[field.id]) part = part.with(wireName(field.id, part), seal(this[field.id]))
    }
    if (kind == ItemKind.SECURE_NOTE && part["type"] == null) part = part.with("type", JSON.Num(0))
    if (kind == ItemKind.LOGIN && password != old.password && old.password.isNotEmpty()) {
        part = part.with("passwordRevisionDate", JSON.Text(now.vaultText))
    }
    if (uris != old.uris) {
        val list = part["uris"]?.array.orEmpty()
        val sealed = uris.map { entry ->
            val before = old.uris.before(entry.source, LoginURI::source)
            var json = before?.source?.let(list::get) ?: empty
            if (before == null || before.match != entry.match) json = json.with("match", number(entry.match))
            if (before?.uri != entry.uri) {
                json = json.with("uri", seal(entry.uri)).with("uriChecksum", seal(sha256(entry.uri.utf8).base64))
            }
            json
        } + list.unread(old.uris.map(LoginURI::source))
        part = part.with("uris", if (sealed.isEmpty()) JSON.Null else JSON.Arr(sealed))
    }
    if (passkeys != old.passkeys) {
        val list = part["fido2Credentials"]?.array.orEmpty()
        part = part.with("fido2Credentials", JSON.Arr(
            list.unread(old.passkeys.map(Passkey::source)) + passkeys.map { it.source?.let(list::get) ?: it.toJSON(::seal) },
        ))
    }
    // Servers add this copy of the first address for old clients.
    if (kind == ItemKind.LOGIN) part = part.with("uri", null)
    out = out.with(kind.field, part)
    if (fields != old.fields) {
        val list = raw["fields"]?.array.orEmpty()
        out = out.with("fields", if (fields.isEmpty()) JSON.Null else JSON.Arr(fields.map { field ->
            val before = old.fields.before(field.source, CustomField::source)
            var json = before?.source?.let(list::get) ?: empty
            if (before == null || before.name != field.name) json = json.with("name", seal(field.name))
            if (before == null || before.value != field.value) json = json.with("value", seal(field.value))
            if (before?.kind != field.kind) json = json.with("type", number(field.kind.ordinal))
            if (before == null || before.linkedID != field.linkedID) json = json.with("linkedId", number(field.linkedID))
            json
        }))
    }
    if (history != old.history) {
        val list = raw["passwordHistory"]?.array.orEmpty()
        out = out.with("passwordHistory", JSON.Arr(history.map {
            it.source?.let(list::get)
                ?: JSON.of("password" to seal(it.password), "lastUsedDate" to JSON.Text(it.lastUsed))
        } + list.unread(old.history.map(OldPassword::source))))
    }
    return out
}

// The newer format: one sealed document

internal fun readDocument(document: CBOR, kind: ItemKind): ItemContent {
    val content = document["content"]
    val part = content?.get("typeData")
    if (document["version"]?.text != "1" || part?.get("type")?.text != kind.field) throw CryptoError.unsupported()
    return ItemContent(
        kind = kind,
        name = content["name"]?.text.orEmpty(),
        notes = content["notes"]?.text.orEmpty(),
        values = kind.fields.mapNotNull { field ->
            part[field.id]?.text?.takeIf(String::isNotEmpty)?.let { field.id to it }
        }.toMap(),
        uris = part["uris"]?.array.orEmpty().mapIndexedNotNull { index, entry ->
            entry["uri"]?.text?.let { LoginURI(it, entry["match"]?.int?.toInt(), index) }
        },
        fields = content["fields"]?.array.orEmpty().mapIndexed { index, entry ->
            CustomField(
                entry["name"]?.text.orEmpty(), entry["value"]?.text.orEmpty(),
                entry["type"]?.int?.let { CustomField.Kind.entries.getOrNull(it.toInt()) } ?: CustomField.Kind.HIDDEN,
                entry["linkedId"]?.int?.toInt(), index,
            )
        },
        history = content["passwordHistory"]?.array.orEmpty().mapIndexedNotNull { index, entry ->
            entry["password"]?.text?.let { OldPassword(it, entry["lastUsedDate"]?.text.orEmpty(), index) }
        },
        hasPasskey = part["fido2Credentials"]?.array?.isNotEmpty() == true,
        passkeys = part["fido2Credentials"]?.array.orEmpty().mapIndexedNotNull { index, entry ->
            Passkey.read(index) { name -> entry[name]?.text?.ifEmpty { null } }
        },
    )
}

/** The document of a new item, with every value of its kind named and empty. */
internal fun emptyDocument(kind: ItemKind): CBOR {
    val part = listOf("type" to CBOR.Text(kind.field)) + kind.fields.map { it.id to CBOR.Null } + when (kind) {
        ItemKind.LOGIN -> listOf("passwordRevisionDate" to CBOR.Null, "autofillOnPageLoad" to CBOR.Null)
        ItemKind.SECURE_NOTE -> listOf("secureNoteType" to CBOR.Num(0))
        else -> emptyList()
    }
    return CBOR.named(
        "version" to CBOR.Text("1"),
        "content" to CBOR.named(
            "name" to CBOR.Text(""), "notes" to CBOR.Null, "typeData" to CBOR.named(*part.toTypedArray()),
        ),
    )
}

internal fun ItemContent.writeDocument(document: CBOR, old: ItemContent, now: Instant): CBOR {
    fun value(text: String): CBOR = if (text.isEmpty()) CBOR.Null else CBOR.Text(text)
    fun number(value: Int?): CBOR = value?.let { CBOR.Num(it.toLong()) } ?: CBOR.Null
    val empty = CBOR.named()
    var content = document["content"] ?: throw CryptoError.malformed()
    var part = content["typeData"] ?: throw CryptoError.malformed()
    if (name != old.name) content = content.with("name", CBOR.Text(name))
    if (notes != old.notes) content = content.with("notes", value(notes))
    for (field in kind.fields) if (this[field.id] != old[field.id]) part = part.with(field.id, value(this[field.id]))
    if (kind == ItemKind.LOGIN && password != old.password && old.password.isNotEmpty()) {
        part = part.with("passwordRevisionDate", CBOR.Text(now.vaultText))
    }
    if (uris != old.uris) {
        val list = part["uris"]?.array.orEmpty()
        part = part.with("uris", CBOR.Arr(uris.map { entry ->
            val before = old.uris.before(entry.source, LoginURI::source)
            var map = before?.source?.let(list::get) ?: empty
            if (before?.uri != entry.uri) map = map.with("uri", CBOR.Text(entry.uri))
            if (before == null || before.match != entry.match) map = map.with("match", number(entry.match))
            map
        } + list.unread(old.uris.map(LoginURI::source))))
    }
    if (passkeys != old.passkeys) {
        val list = part["fido2Credentials"]?.array.orEmpty()
        part = part.with("fido2Credentials", CBOR.Arr(
            list.unread(old.passkeys.map(Passkey::source)) + passkeys.map { it.source?.let(list::get) ?: it.toCBOR() },
        ))
    }
    content = content.with("typeData", part)
    if (fields != old.fields) {
        val list = content["fields"]?.array.orEmpty()
        content = content.with("fields", CBOR.Arr(fields.map { field ->
            val before = old.fields.before(field.source, CustomField::source)
            var map = before?.source?.let(list::get) ?: empty
            if (before == null || before.name != field.name) map = map.with("name", value(field.name))
            if (before == null || before.value != field.value) map = map.with("value", value(field.value))
            if (before?.kind != field.kind) map = map.with("type", number(field.kind.ordinal))
            if (before == null || before.linkedID != field.linkedID) map = map.with("linkedId", number(field.linkedID))
            map
        }))
    }
    if (history != old.history) {
        val list = content["passwordHistory"]?.array.orEmpty()
        content = content.with("passwordHistory", CBOR.Arr(history.map {
            it.source?.let(list::get)
                ?: CBOR.named("password" to CBOR.Text(it.password), "lastUsedDate" to CBOR.Text(it.lastUsed))
        } + list.unread(old.history.map(OldPassword::source))))
    }
    return document.with("content", content)
}
