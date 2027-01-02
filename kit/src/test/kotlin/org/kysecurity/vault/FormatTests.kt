package org.kysecurity.vault

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Path
import java.time.Instant
import java.util.Base64
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.CBOR
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.EncString
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.MasterKey
import org.kysecurity.vault.crypto.SealedContent
import org.kysecurity.vault.crypto.SealedFile
import org.kysecurity.vault.crypto.SealedItem
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.CustomField
import org.kysecurity.vault.model.Draft
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.OldPassword
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultAttachment
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.emptyDocument
import org.kysecurity.vault.model.readDocument
import org.kysecurity.vault.model.writeDocument

class FormatTests {
    @ParameterizedTest @ValueSource(strings = ["v1", "v2"])
    fun readsEveryItem(name: String) {
        val vectors = Vectors.load(name)
        val vault = Vectors.vault(name)
        assertEquals(listOf("Work"), vault.folders.map { it.name })
        val items = vectors["items"]!!.array!!
        assertEquals(items.size, vault.items.size)
        items.forEachIndexed { index, item ->
            val view = item["view"]!!
            val read = vault.item("item-$index")
            val content = read.content!!
            assertEquals(view["name"]?.string, content.name)
            assertEquals(view["notes"]?.string.orEmpty(), content.notes)
            for (field in read.kind.fields) {
                assertEquals(view[read.kind.field]?.get(field.id)?.string.orEmpty(), content[field.id], field.id)
            }
            assertEquals(view["login"]?.get("uris")?.array.orEmpty().map { it["uri"]?.string }, content.uris.map { it.uri })
            assertEquals(view["fields"]?.array.orEmpty().map { it["name"]?.string.orEmpty() }, content.fields.map { it.name })
            assertEquals(view["passwordHistory"]?.array.orEmpty().map { it["password"]?.string }, content.history.map { it.password })
        }
    }

    @Test fun masterPasswordOpensTheAccount() {
        val vectors = Vectors.load("v1")
        val email = vectors["email"]!!.string!!
        val kdfs = listOf(KDF.PBKDF2(600_000), KDF.Argon2id(3, 64, 4))
        kdfs.zip(vectors["masters"]!!.array!!).forEach { (kdf, master) ->
            val sealed = master["key"]!!.string!!
            assertEquals(Vectors.userKey(vectors), MasterKey(vectors["password"]!!.string!!, email, kdf).openUserKey(sealed))
            refuses(CryptoError.wrongKey()) { MasterKey("wrong", email, kdf).openUserKey(sealed) }
        }
    }

    @Test fun refusesWeakOrExhaustingKDFs() {
        for (kdf in listOf(KDF.PBKDF2(1), KDF.PBKDF2(4_999), KDF.PBKDF2(50_000_000), KDF.Argon2id(3, 1, 4), KDF.Argon2id(3, 100_000, 4))) {
            refuses(CryptoError.unsupported()) { MasterKey("a", "b", kdf) }
        }
    }

    @ParameterizedTest @ValueSource(strings = ["v1", "v2"])
    fun anEditKeepsTheRest(name: String) {
        val vault = Vectors.vault(name)
        val item = vault.item("item-0")
        val old = item.content!!
        val saved = save(old.with("password", "new one").copy(name = "Renamed"), item, vault)
        assertEquals("Renamed", saved.name)
        assertEquals("new one", saved.password)
        assertEquals(listOf(old.password, "old"), saved.history.map { it.password })
        assertEquals(old.uris, saved.uris)
        assertEquals(old.fields, saved.fields)
        assertEquals(old.totp, saved.totp)
        assertEquals(old.notes, saved.notes)
    }

    @ParameterizedTest @ValueSource(strings = ["v1", "v2"])
    fun savesNewItemsOfEveryKind(name: String) {
        for (kind in ItemKind.entries) {
            val content = ItemContent(
                kind, "New $kind", values = kind.fields.associate { it.id to "value of ${it.id}" },
                fields = listOf(CustomField("a", "b", CustomField.Kind.HIDDEN)),
                uris = if (kind == ItemKind.LOGIN) listOf(LoginURI("https://a.test", 3), LoginURI("b.test")) else emptyList(),
            )
            val saved = save(content, null, Vectors.vault(name))
            assertEquals(content, saved.copy(
                fields = saved.fields.map { it.copy(source = null) }, uris = saved.uris.map { it.copy(source = null) },
            ))
        }
    }

    @Test fun fieldsThisAppDoesNotKnowSurviveAnEdit() {
        for (name in listOf("v1", "v2")) {
            val vectors = Vectors.load(name)
            val key = Vectors.userKey(vectors)
            val vault = Vectors.vault(name)
            val old = Vectors.sync(vectors)["ciphers"]!!.array!![0]
            val item = vault.item("item-0")
            val body = vault.change(item.content!!.copy(notes = "changed"), item)
            // Only the notes differ, byte for byte, in the opened document or the encrypted fields.
            val before = document(old, key)
            val after = document(body, key)
            assertEquals(before == null, after == null)
            if (before != null && after != null) {
                val content = after["content"]!!
                assertEquals("changed", content["notes"]?.text)
                assertEquals(before, after.with("content", content.with("notes", before["content"]!!["notes"]!!)))
            } else {
                for (field in listOf("name", "login", "key")) assertEquals(old[field], body[field])
                assertNotEquals(old["notes"], body["notes"])
            }
        }
    }

    @Test fun unknownPartsOfListEntriesSurviveAnEdit() {
        val vectors = Vectors.load("v1")
        val key = Vectors.userKey(vectors)
        fun seal(text: String) = JSON.Text(EncString.encrypt(text, key))
        fun list(vararg entries: JSON) = JSON.Arr(entries.toList())
        fun later(value: Long) = "later" to JSON.Num(value)
        val before = listOf(
            JSON.of("uri" to seal("https://a.test"), "match" to JSON.Null, later(1)),
            JSON.of("uri" to seal("https://b.test"), "match" to JSON.Num(7), later(2)),
            JSON.of("uri" to seal("https://c.test"), "match" to JSON.Null, later(3)),
            JSON.of("app" to JSON.Text("another kind of entry")),
        )
        val sync = Vectors.sync(vectors)
        val cipher = sync["ciphers"]!!.array!![0].with("key", null)
            .with("login", JSON.of("username" to seal("me"), "password" to seal("p"), "uris" to JSON.Arr(before)))
            .with("name", seal("n")).with("notes", JSON.Null)
            .with("fields", list(JSON.of("name" to seal("f"), "value" to seal("v"), "type" to JSON.Num(9), later(4))))
            .with("passwordHistory", list(JSON.of("password" to seal("o"), "lastUsedDate" to JSON.Text("x"), later(5)), JSON.of(later(6))))
        val vault = Vault.open(sync.with("ciphers", list(cipher)).data, key)
        val item = vault.items[0]
        val content = item.content!!
        val edited = content.with("password", "new").copy(
            uris = listOf(content.uris[2], content.uris[1].copy(uri = "https://bb.test")),
            fields = listOf(content.fields[0].copy(value = "w")),
        )
        val body = vault.change(edited, item)
        val uris = body["login"]!!["uris"]!!.array!!
        assertEquals(3, uris.size)
        assertEquals(before[2], uris[0])
        assertEquals(before[3], uris[2])
        assertEquals(JSON.Num(2), uris[1]["later"])
        assertEquals(JSON.Num(7), uris[1]["match"])
        assertNotEquals(before[1]["uri"], uris[1]["uri"])
        assertEquals(JSON.Num(4), body["fields"]!!.array!![0]["later"])
        assertEquals(JSON.Num(9), body["fields"]!!.array!![0]["type"])
        assertEquals(listOf(JSON.Num(5), JSON.Num(6)), body["passwordHistory"]!!.array!!.drop(1).map { it["later"] })
        assertEquals(listOf(before[3]), vault.change(edited.copy(uris = emptyList()), item)["login"]!!["uris"]!!.array)
    }

    @Test fun unknownPartsOfSealedListEntriesSurviveAnEdit() {
        fun text(value: String) = CBOR.Text(value)
        fun later(value: Long) = "later" to CBOR.Num(value)
        val start = emptyDocument(ItemKind.LOGIN)
        val part = start["content"]!!["typeData"]!!.with("uris", CBOR.Arr(listOf(
            CBOR.named("uri" to text("a"), later(1)), CBOR.named("uri" to text("b"), later(2)), CBOR.named(later(4)),
        )))
        val document = start.with("content", start["content"]!!.with("typeData", part)
            .with("fields", CBOR.Arr(listOf(CBOR.named("name" to text("f"), "type" to CBOR.Num(9), later(3))))))
        val old = readDocument(document, ItemKind.LOGIN)
        val edited = old.copy(uris = listOf(old.uris[1].copy(match = 3)), fields = listOf(old.fields[0].copy(name = "g")))
        val after = edited.writeDocument(document, old, Instant.now())["content"]!!
        assertEquals(
            CBOR.Arr(listOf(CBOR.named("uri" to text("b"), later(2), "match" to CBOR.Num(3)), CBOR.named(later(4)))),
            after["typeData"]!!["uris"],
        )
        assertEquals(CBOR.Arr(listOf(CBOR.named("name" to text("g"), "type" to CBOR.Num(9), later(3)))), after["fields"])
    }

    /** A format from the future is neither shown as an older one nor written over. */
    @Test fun unknownFormatsAreLeftAlone() {
        for (name in listOf("v1", "v2")) {
            val vectors = Vectors.load(name)
            val sync = Vectors.sync(vectors)
            val cipher = sync["ciphers"]!!.array!![0]
            fun read(data: JSON?, bare: Boolean = false): ItemContent? {
                var changed = cipher.with("data", data)
                if (bare) changed = changed.with("name", null).with("login", null)
                return Vault.open(sync.with("ciphers", JSON.Arr(listOf(changed))).data, Vectors.userKey(vectors)).items[0].content
            }
            val future = JSON.of("format_version" to JSON.Num(2), "blob" to JSON.Text("x"))
            for (data in listOf(JSON.Text(future.encoded), future, JSON.Text("new"), JSON.Text(""), JSON.Num(1), JSON.Arr(emptyList()))) {
                assertNull(read(data), "$name ${data.encoded}")
            }
            assertNull(read(null, bare = true))
            assertNull(read(JSON.of("name" to JSON.Text("x")), bare = true))
        }
        // What some servers put beside the older format.
        val vectors = Vectors.load("v1")
        val sync = Vectors.sync(vectors)
        for (data in listOf(JSON.of("Name" to JSON.Text("x")), JSON.Text("{\"Name\":\"x\"}"), JSON.Null)) {
            val cipher = sync["ciphers"]!!.array!![0].with("data", data)
            val vault = Vault.open(sync.with("ciphers", JSON.Arr(listOf(cipher))).data, Vectors.userKey(vectors))
            val body = vault.change(vault.items[0].content!!, vault.items[0])
            assertNull(body["data"])
            assertEquals(cipher["name"], body["name"])
        }
    }

    /** The readable copy on the phone must not give way to one its key does not open. */
    @ParameterizedTest @ValueSource(strings = ["v1", "v2"])
    fun aVaultUnderAnotherKeyIsRefused(name: String) {
        val vectors = Vectors.load(name)
        val key = Vectors.userKey(vectors)
        val sync = Vectors.sync(vectors)
        val second = Vectors.load(if (name == "v1") "v2" else "v1")
        val other = Vectors.userKey(second)
        fun open(answer: JSON, key: VaultKey) = Vault.open(answer.data, key, isNew = true)
        fun refused(answer: JSON, key: VaultKey) = refuses(VaultError.OtherKey) { open(answer, key) }
        open(sync, key)
        refused(sync, other)
        refused(sync, randomKey())
        // One damaged item and one of an unknown format do not lock the person out of the rest.
        val ciphers = sync["ciphers"]!!.array!!.toMutableList()
        ciphers[0] = ciphers[0].with("key", JSON.Text("2.AAAA|AAAA|AAAA"))
        ciphers[1] = ciphers[1].with("data", JSON.of("format_version" to JSON.Num(2)))
        assertEquals(2, open(sync.with("ciphers", JSON.Arr(ciphers)), key).items.count { it.content == null })
        // An encryption this app does not know tells nothing, but something has to open.
        val own = ciphers.drop(2).first { it["organizationId"]?.string == null }
        val nothing = JSON.Arr(emptyList())
        fun sealed(key: String) = own.with("key", JSON.Text(key))
        fun copy(vararg items: JSON) = sync.with("ciphers", JSON.Arr(items.toList())).with("folders", nothing)
        open(copy(own, sealed("9.AAAA"), sealed("9.AAAA")), key)
        // An item key that opens and is no key reads nothing.
        val noKey = EncString.encrypt("no key", key)
        refused(copy(sealed("9.AAAA")), key)
        refused(copy(sealed(noKey)), key)
        refused(copy(own, sealed(noKey), sealed(noKey)), key)
        // Without own items and folders, the private key tells.
        val profile = sync["profile"]!!.with("privateKey", JSON.Text(EncString.encrypt("a private key", key)))
        val empty = copy().with("profile", profile)
        open(empty, key)
        refused(empty, other)
        // It does not make up for an item under another key.
        refused(empty.with("ciphers", JSON.Arr(listOf(Vectors.sync(second)["ciphers"]!!.array!![0]))), key)
        // An empty vault without one fits every key.
        open(empty.with("profile", profile.with("privateKey", null)), other)
    }

    /** With organisation items only, a copy that opens none of them is refused, whatever the reason. */
    @Test fun aSharedVaultNeedsItsOrganizationKey() {
        val vectors = Vectors.load("v1")
        val key = Vectors.userKey(vectors)
        val mixed = Vectors.sync(vectors)
        val shared = mixed["ciphers"]!!.array!!.filter { it["organizationId"]?.string != null }
        assertTrue(shared.isNotEmpty())
        val sync = mixed.with("ciphers", JSON.Arr(shared)).with("folders", JSON.Arr(emptyList()))
        assertTrue(Vault.open(sync.data, key, isNew = true).items.all { it.content != null })
        val profile = sync["profile"]!!
        val organization = profile["organizations"]!!.array!![0].with("key", JSON.Text("4.AAAA"))
        val otherKey = profile.with("organizations", JSON.Arr(listOf(organization)))
        for (broken in listOf(otherKey, profile.with("organizations", JSON.Arr(emptyList())), profile.with("privateKey", null))) {
            refuses(VaultError.OtherKey) { Vault.open(sync.with("profile", broken).data, key, isNew = true) }
        }
        // Beside own items, it holds up nothing.
        Vault.open(mixed.with("profile", otherKey).data, key, isNew = true)
    }

    @ParameterizedTest @ValueSource(strings = ["4.||", "4.", "4.|", "6.|x", ".", "", "4.AAAA"])
    fun aBrokenOrganizationKeyIsPassedOver(sealed: String) {
        val vectors = Vectors.load("v1")
        val sync = Vectors.sync(vectors)
        val organization = JSON.of("id" to JSON.Text("o"), "key" to JSON.Text(sealed), "name" to JSON.Text("Team"))
        val profile = sync["profile"]!!.with("organizations", JSON.Arr(listOf(organization)))
        assertTrue(Vault.open(sync.with("profile", profile).data, Vectors.userKey(vectors)).organizations.isEmpty())
    }

    @ParameterizedTest @ValueSource(strings = ["v1", "v2"])
    fun anEditOfAnotherVersionIsRefused(name: String) {
        val vault = Vectors.vault(name)
        val item = vault.item("item-0")
        val cipher = Vectors.sync(Vectors.load(name))["ciphers"]!!.array!![0]
        val (newer, _) = vault.replacing(cipher.with("revisionDate", JSON.Text("2026-12-01T10:00:00.123457Z")).data)
        refuses(VaultError.ChangedElsewhere) { newer.change(item.content!!, item) }
        val (undated, copy) = vault.replacing(cipher.with("revisionDate", null).data)
        refuses(VaultError.ChangedElsewhere) { undated.change(item.content!!, copy) }
    }

    @Test fun aChangedByteIsRefused() {
        val old = Vectors.userKey(Vectors.load("v1"))
        val new = Vectors.userKey(Vectors.load("v2"))
        for ((key, start) in listOf(old to "2.", new to "7.")) {
            val sealed = EncString.encrypt("secret", key)
            assertTrue(sealed.startsWith(start))
            assertEquals("secret", EncString.decryptText(sealed, key))
            val at = sealed.length - 9
            val changed = sealed.replaceRange(at, at + 1, if (sealed[at] == 'A') "B" else "A")
            assertThrows(CryptoError::class.java) { EncString.decrypt(changed, key) }
        }
        refuses(CryptoError.wrongKey()) { EncString.decrypt(EncString.encrypt("a", old), new) }
        refuses(CryptoError.unsupported()) { EncString.decrypt("0.AAAA|AAAA", old) }
    }

    @Test fun contentsHaveNoTextForm() {
        val vault = Vectors.vault("v1")
        val content = vault.item("item-0").content!!.copy(uris = listOf(LoginURI("secret")), fields = listOf(CustomField("secret", "secret")),
            history = listOf(OldPassword("secret", "")))
        for (thing in listOf(vault, vault.items[0], content, content.uris, content.fields, content.history, Vectors.userKey(Vectors.load("v1")))) {
            assertFalse("secret" in thing.toString() || "=" in thing.toString(), thing.toString())
        }
    }

    @Test fun searchIgnoresCaseAndAccents() {
        val (vault, item) = Vectors.vault("v1").let { vault ->
            val body = JSON.parse(vault.saveRequest(ItemContent(ItemKind.LOGIN, "Café Müller"), null, null, false, false))
            vault.replacing(body.with("id", JSON.Text("new")).data)
        }
        assertNotNull(vault.items.single { it.id == "new" })
        for (wanted in listOf("cafe", "MULLER", "é m")) assertTrue(item.matches(wanted), wanted)
        assertFalse(item.matches("bank"))
    }

    private fun Vault.item(id: String): VaultItem = items.first { it.id == id }

    private fun Vault.change(content: ItemContent, item: VaultItem): JSON =
        JSON.parse(saveRequest(content, item, folderID = null, favorite = false, needsCheck = false))

    /** The document of a sealed item; null for the older format. */
    private fun document(cipher: JSON, userKey: VaultKey): CBOR? = cipher["data"]?.string?.let {
        SealedItem.open(it, VaultKey.decode(EncString.decrypt(cipher["key"]!!.string!!, userKey)))
    }

    private fun save(content: ItemContent, item: VaultItem?, vault: Vault): ItemContent {
        val body = JSON.parse(vault.saveRequest(content, item, folderID = null, favorite = false, needsCheck = false))
            .with("id", JSON.Text(item?.id ?: "new")).with("revisionDate", JSON.Text("2026-12-02T10:00:00.5Z"))
        return vault.replacing(body.data).second.content!!
    }

    /** What a later server says beside the known parts of an item goes back with an edit, and its own remarks do not. */
    @Test fun anEditKeepsUnknownParts() {
        val vectors = Vectors.load("v1")
        val key = Vectors.userKey(vectors)
        val sync = Vectors.sync(vectors)
        val id = Vault.open(sync.data, key).items.first { it.content != null }.id
        val raw = sync["ciphers"]!!.array!!.single { it["id"]?.string == id }
        val later = raw.with("laterField", JSON.of("a" to JSON.Num(1))).with("LaterName", JSON.Text("x")).with("emptyField", JSON.Null)
            .with("Object", JSON.Text("cipher")).with("permissions", JSON.of("delete" to JSON.Bool(true)))
        assertEquals(setOf("laterField", "laterName", "emptyField"), Vault.unknownNames(later))
        val vault = Vault.open(Vault.putting(later.data, sync.data), key)
        val item = vault.item(id)
        val body = vault.change(item.content!!.copy(name = "New"), item)
        assertEquals(later["laterField"], body["laterField"])
        assertEquals("x", (body as JSON.Obj).fields["LaterName"]?.string)
        for (name in listOf("emptyField", "Object", "object", "permissions", "id", "edit", "revisionDate")) assertFalse(name in body.fields, name)
    }

    /** What the server answers to a change goes into the copy on the phone, without a new sync. */
    @Test fun aChangeGoesIntoASync() {
        val vectors = Vectors.load("v1")
        val key = Vectors.userKey(vectors)
        val sync = Vectors.sync(vectors)
        val vault = Vault.open(sync.data, key)
        val item = vault.items.first { it.content != null }
        val raw = sync["ciphers"]!!.array!!.single { it["id"]?.string == item.id }
        val changed = Vault.open(Vault.putting(raw.with("favorite", JSON.Bool(!item.isFavorite)).data, sync.data), key)
        assertEquals(vault.items.map { it.id }.toSet(), changed.items.map { it.id }.toSet())
        assertEquals(!item.isFavorite, changed.items.single { it.id == item.id }.isFavorite)
        val added = Vault.open(Vault.putting(raw.with("id", JSON.Text("new")).data, sync.data), key)
        assertEquals(vault.items.size + 1, added.items.size)
        val removed = Vault.open(Vault.removing(item.id, sync.data), key)
        assertEquals(vault.items.size - 1, removed.items.size)

        // A draft belongs to the version it was begun on, so it never overwrites a newer one.
        val draft = Draft(item, item.content!!.with("username", "new"), item.folderID, item.isFavorite, item.needsCheck)
        val later = Vault.open(Vault.putting(raw.with("revisionDate", JSON.Text("2026-12-02T10:00:00Z")).data, sync.data), key)
        val base = later.base(draft)!!
        fun Vault.request() = saveRequest(draft.content, base, draft.folderID, draft.favorite, draft.needsCheck)
        assertEquals(VaultError.ChangedElsewhere, assertThrows(VaultError::class.java) { later.request() })
        assertEquals(raw["revisionDate"], JSON.parse(vault.request())["lastKnownRevisionDate"])
        assertNull(removed.base(draft))
    }

    @Test fun files() {
        val vectors = Vectors.load("v1")
        val key = Vectors.userKey(vectors)
        val sync = Vectors.sync(vectors)
        val item = Vault.open(sync.data, key).items.first { it.content != null }
        val raw = sync["ciphers"]!!.array!!.single { it["id"]?.string == item.id }
        val itemKey = raw["key"]?.string?.takeIf(String::isNotEmpty)?.let { VaultKey.decode(EncString.decrypt(it, key)) } ?: key
        val fileKey = randomBytes(64)
        fun entry(id: String) = JSON.of(
            "id" to JSON.Text(id), "fileName" to JSON.Text(EncString.encrypt("Pass.pdf".utf8, SealedContent.TEXT, itemKey)),
            "size" to JSON.Text("1057"), "key" to JSON.Text(EncString.encrypt(fileKey, SealedContent.BYTES, itemKey)),
        )
        val list = JSON.Arr(listOf(entry("a"), entry("b").with("key", JSON.Null)))
        val vault = Vault.open(Vault.putting(raw.with("attachments", list).data, sync.data), key)
        val now = vault.items.single { it.id == item.id }
        assertEquals(listOf(VaultAttachment("a", "Pass.pdf", 1057), VaultAttachment("b", null, 1057)), now.files)
        for (size in listOf(0, 1, 16, 5000, 64 * 1024 - 1, 64 * 1024, 200_000)) {
            val content = randomBytes(size)
            val sealed = sealFile(content, VaultKey.decode(fileKey) as VaultKey.AesHmac)
            assertArrayEquals(content, vault.open(now.files[0], now, sealed))
            refuses(CryptoError.unsupported()) { vault.open(now.files[1], now, sealed) }
            for (place in listOf(1, 20, sealed.size - 1)) {
                val bad = sealed.copyOf().also { it[place] = (it[place] + 1).toByte() }
                val written = ByteArrayOutputStream()
                refuses(CryptoError.wrongKey()) { vault.open(now.files[0], now, bad, written) }
                assertEquals(0, written.size())
            }
            refuses(CryptoError.unsupported()) { vault.open(now.files[0], now, byteArrayOf(9) + sealed) }
            refuses(CryptoError.malformed()) { vault.open(now.files[0], now, sealed.copyOf(40)) }
        }
        refuses(CryptoError.malformed()) { vault.open(now.files[0], now, ByteArray(0)) }
    }

    /** What the web page of a test server made of a known file. See `attached/README.md`. */
    @Test fun aFileFromAWebVault() {
        fun data(name: String) = javaClass.getResourceAsStream("/attached/$name")!!.use { it.readBytes() }
        val said = JSON.parse(data("entry.json"))
        val userKey = VaultKey.decode(Base64.getDecoder().decode(said["userKey"]!!.string!!))
        assertEquals("a.bin", EncString.decrypt(said["fileName"]!!.string!!, userKey).decodeToString())
        val fileKey = VaultKey.decode(EncString.decrypt(said["key"]!!.string!!, userKey))
        val opened = ByteArrayOutputStream().also { SealedFile.open(data("a.bin.sealed"), fileKey, it) }.toByteArray()
        assertArrayEquals(ByteArray(1000) { (it % 251).toByte() }, opened)
    }

    @Test fun sealingAttachedFiles(@TempDir dir: Path) {
        for (format in listOf("v1", "v2")) {
            val vectors = Vectors.load(format)
            val key = Vectors.userKey(vectors)
            val sync = Vectors.sync(vectors)
            val vault = Vault.open(sync.data, key)
            val item = vault.items.first { it.content != null && it.canEdit }
            val raw = sync["ciphers"]!!.array!!.single { it["id"]?.string == item.id }
            val temp = dir.resolve("sealed-$format.bin").toFile()
            for (size in listOf(0, 1, 16, 5000, 64 * 1024 - 1, 64 * 1024, 200_000)) {
                val plain = randomBytes(size)
                val metadata = JSON.parse(vault.sealAttachment(item, "Ticket ä.pdf", ByteArrayInputStream(plain), temp))
                val sealed = temp.readBytes()
                assertEquals(sealed.size.toLong(), metadata["fileSize"]?.int?.toLong())
                assertEquals(false, metadata["adminRequest"]?.bool)
                val entry = JSON.of(
                    "id" to JSON.Text("att1"), "fileName" to metadata["fileName"]!!,
                    "size" to JSON.Text(sealed.size.toString()), "key" to metadata["key"]!!,
                )
                val updated = Vault.open(Vault.putting(raw.with("attachments", JSON.Arr(listOf(entry))).data, sync.data), key)
                val updatedItem = updated.items.single { it.id == item.id }
                assertEquals("Ticket ä.pdf", updatedItem.files.single().name)
                assertArrayEquals(plain, updated.open(updatedItem.files.single(), updatedItem, sealed))
            }
            refuses(VaultError.Refused("This file is too large for the app.")) {
                vault.sealAttachment(item, "big.bin", ByteArrayInputStream(randomBytes(200)), temp, limit = 100)
            }
            refuses(VaultError.Refused("This file is too large for the app.")) {
                vault.sealAttachment(item, "tiny.bin", ByteArrayInputStream(ByteArray(0)), temp, limit = 40)
            }
            val readOnly = Vault.open(Vault.putting(raw.with("edit", JSON.Bool(false)).data, sync.data), key)
            refuses(CryptoError.unsupported()) {
                readOnly.sealAttachment(readOnly.items.single { it.id == item.id }, "a.txt", "hi".utf8)
            }
            val trashed = Vault.open(Vault.putting(raw.with("deletedDate", JSON.Text("2026-12-01T10:00:00Z")).data, sync.data), key)
            refuses(CryptoError.unsupported()) {
                trashed.sealAttachment(trashed.items.single { it.id == item.id }, "a.txt", "hi".utf8)
            }
        }
    }
}
