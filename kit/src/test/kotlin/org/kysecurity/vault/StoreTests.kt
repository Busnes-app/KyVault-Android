package org.kysecurity.vault

import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.kysecurity.vault.account.PhoneSecrets
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.SignInStore
import org.kysecurity.vault.account.StoredKey
import org.kysecurity.vault.account.Stretching
import org.kysecurity.vault.account.VaultCache
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.CustomField
import org.kysecurity.vault.model.Draft
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.OldPassword
import org.kysecurity.vault.model.Passkey

/** Phone storage made of a map, which can refuse. */
private class FakeSecrets : PhoneSecrets {
    @Volatile var session: Session? = null
    @Volatile var refusesSession = false
    @Volatile var refusesKey = false
    /** Runs before each write, to look at what lies on the phone if the app ends there. */
    var beforeKey: () -> Unit = {}
    var beforeSession: () -> Unit = {}
    var beforeRemoving: () -> Unit = {}
    val keys = ConcurrentHashMap<UUID, VaultKey>()
    val token: String? get() = session?.accessToken

    override fun saveSession(session: Session) { beforeSession(); if (refusesSession) throw VaultError.Storage else this.session = session }
    override fun addUserKey(key: StoredKey) {
        beforeKey()
        if (refusesKey) throw VaultError.NoScreenLock else keys[key.id] = key.key
    }
    override fun removeUserKey(id: UUID) { keys.remove(id) }
    override fun removeOtherUserKeys(id: UUID) { beforeRemoving(); keys.keys.retainAll(setOf(id)) }
    override fun erase() { session = null; keys.clear() }
}

class StoreTests {
    @TempDir lateinit var directory: File
    private val secrets = FakeSecrets()
    private val cache by lazy { VaultCache(directory) }

    private fun key() = StoredKey(randomKey())
    private fun content(text: String) = VaultCache.Content(text.utf8, 1)
    private fun store() = SignInStore(secrets, cache, isStored = false)
    private fun signedIn(key: StoredKey) = store().also { it.activate(session(token = "one"), key, content("one"), null) }

    /** What unlocking finds. */
    private val opened: String? get() {
        val id = cache.keyID() ?: return null
        return cache.load(StoredKey(secrets.keys[id] ?: return null, id))?.sync?.decodeToString()
    }

    @Test fun aRepeatedSignInReplacesTheFirst() {
        val first = key()
        val second = key()
        val old = signedIn(first)
        assertEquals("one" to "one", opened to secrets.token)
        val new = store()
        new.save(session(token = "too early"))
        assertEquals("one", secrets.token)
        new.activate(session(token = "two"), second, content("two"), old)
        assertEquals(setOf(second.id), secrets.keys.keys.toSet())
        refuses(VaultError.SignInAgain) { old.save(session(token = "late")) }
        refuses(VaultError.Cancelled) { old.save(content("late"), first) }
        assertEquals("two" to "two", opened to secrets.token)
    }

    @ParameterizedTest @ValueSource(strings = ["key", "copy", "session"])
    fun aFailedRepeatKeepsTheVault(failing: String) {
        val first = key()
        val old = signedIn(first)
        val next = File(directory, "vault.sealed.next")
        when (failing) {
            "key" -> secrets.refusesKey = true
            "copy" -> { next.mkdir(); File(next, "in the way").createNewFile() }
            else -> secrets.refusesSession = true
        }
        assertThrows(VaultError::class.java) { store().activate(session(token = "two"), key(), content("two"), old) }
        // The newer session is fine too once it was written: it belongs to the same person.
        assertEquals("one" to (if (failing == "copy") "two" else "one"), opened to secrets.token)
        assertEquals(setOf(first.id), secrets.keys.keys.toSet())
        // The earlier sign-in goes on, with its own key.
        secrets.refusesKey = false
        secrets.refusesSession = false
        next.deleteRecursively()
        old.save(session(token = "three"))
        old.save(content("three"), first)
        assertEquals("three" to "three", opened to secrets.token)
    }

    @Test fun aFailedFirstSignInLeavesNothing() {
        secrets.refusesSession = true
        refuses(VaultError.Storage) { signedIn(key()) }
        nothingIsLeft()
    }

    /** No key and no copy may lie on the phone while the app doesn't know of an account: autofill would open them. */
    @Test fun aFirstSignInBeginsWithTheSession() {
        var seen: String? = null
        secrets.beforeKey = { seen = secrets.token }
        signedIn(key())
        assertEquals("one", seen)
    }

    @Test fun nothingIsWrittenAfterASignOut() = repeat(50) {
        val key = key()
        val store = signedIn(key)
        runBlocking(Dispatchers.Default) {
            repeat(4) {
                launch { runCatching { store.save(content("late"), key) } }
                launch { runCatching { store.save(session(token = "late")) } }
            }
            launch { store.erase() }
        }
        nothingIsLeft()
    }

    /** The app may end at any step. What lies on the phone then has to open with what else lies there. */
    @Test fun theKeyIsThereBeforeTheCopy() {
        val old = signedIn(key())
        secrets.beforeKey = { assertEquals("one", opened) }
        store().activate(session(token = "two"), key(), content("two"), old)
        assertEquals("two", opened)
    }

    private val written = ItemContent(
        ItemKind.LOGIN, "Bank", "Line one\nand two \ud800", values = mapOf("username" to "ada", "password" to "new-made", "totp" to ""),
        uris = listOf(LoginURI("https://bank.test", 3, 2), LoginURI("androidapp://test.bank")),
        fields = listOf(CustomField("PIN", "1", CustomField.Kind.HIDDEN, null, 4), CustomField("User", "", CustomField.Kind.LINKED, 100, 0)),
        history = listOf(OldPassword("older", "2026-01-01T00:00:00Z", 1)), hasPasskey = true,
        passkeys = listOf(Passkey("id", "key", "bank.test", "Bank", "handle", "ada", "Ada", created = "2026-12-28T10:00:00.000Z").copy(source = 3)),
    )

    @Test fun aDraftOutlivesTheAppAndANewSignIn() {
        val first = key()
        val old = signedIn(first)
        val draft = Draft("one", "2026-12-28T10:00:00Z", written, "folder", favorite = true, needsCheck = true)
        old.save(draft, first)
        assertEquals(draft, VaultCache(directory).loadDraft(first))
        assertFalse(draft.toString().contains("new-made"))
        assertNull(cache.loadDraft(key()))
        // Signing in again finds the same user key under a new number.
        val again = StoredKey(first.key)
        val new = store().also { it.activate(session(token = "two"), again, content("two"), old) }
        assertEquals(draft, cache.loadDraft(again))
        new.save(null as Draft?, again)
        assertNull(cache.loadDraft(again))
        new.save(draft, again)
        new.erase()
        nothingIsLeft()
    }

    private val drafts: Int get() = directory.list()!!.count { it.startsWith("draft") }

    /** After a change of the user key only the old one opens the draft on this phone. */
    @Test fun aDraftMovesToANewUserKey() {
        val first = key()
        val second = key()
        val old = signedIn(first)
        val draft = Draft(null, null, written, null, favorite = false, needsCheck = false)
        old.save(draft, first)
        // Whatever the last step before the copy is, the app may end there: the old key still finds its draft.
        secrets.beforeSession = {
            assertEquals("one", opened)
            assertEquals(draft, cache.loadDraft(first))
            assertEquals(draft, cache.loadDraft(second))
            assertEquals(setOf(first.id, second.id), secrets.keys.keys.toSet())
        }
        secrets.beforeRemoving = { assertEquals(draft, VaultCache(directory).loadDraft(second)) }
        val new = store().also { it.activate(session(token = "two"), second, content("two"), old, draft to first) }
        assertEquals("two", opened)
        assertEquals(setOf(second.id), secrets.keys.keys.toSet())
        assertNull(cache.loadDraft(first))
        assertEquals(1, drafts)
        new.save(null as Draft?, second)
        assertEquals(0, drafts)
    }

    @ParameterizedTest @ValueSource(strings = ["draft", "session", "copy"])
    fun aFailedMoveKeepsTheDraftAndItsKey(failing: String) {
        val first = key()
        val second = key()
        val old = signedIn(first)
        val draft = Draft(null, null, written, null, favorite = false, needsCheck = false)
        // Where the draft for the new key will lie.
        cache.saveDraft(draft, second)
        val next = directory.list()!!.single { it.startsWith("draft") } + ".next"
        cache.saveDraft(null, second)
        old.save(draft, first)
        if (failing == "session") secrets.refusesSession = true
        else File(directory, if (failing == "draft") next else "vault.sealed.next").let { it.mkdir(); File(it, "in the way").createNewFile() }
        refuses(VaultError.Storage) { store().activate(session(token = "two"), second, content("two"), old, draft to first) }
        assertEquals("one", opened)
        assertEquals(setOf(first.id), secrets.keys.keys.toSet())
        assertEquals(draft, cache.loadDraft(first))
        assertNull(cache.loadDraft(second))
    }

    /** The app may have ended in the middle of a move, and the person written on with the old key. */
    @Test fun theNewestDraftIsKnown() {
        val first = key()
        val second = key()
        fun draft(name: String) = Draft(null, null, written.copy(name = name), null, favorite = false, needsCheck = false)
        assertFalse(cache.hasNewerDraft(first))
        assertFalse(cache.hasOtherDrafts(first))
        cache.saveDraft(draft("two"), second)
        assertTrue(cache.hasNewerDraft(first))
        assertFalse(cache.hasNewerDraft(second))
        cache.saveDraft(draft("one"), first)
        val files = directory.listFiles()!!
        val own = files.single { isFor(it, first) }
        files.forEach { it.setLastModified(if (it == own) 2_000_000 else 1_000_000) }
        assertTrue(cache.isNewerDraft(first, second))
        assertFalse(cache.isNewerDraft(second, first))
        assertFalse(cache.hasNewerDraft(first))
        assertTrue(cache.hasNewerDraft(second))
        assertTrue(cache.hasOtherDrafts(first))
    }

    private fun isFor(file: File, key: StoredKey): Boolean {
        val away = File(file.path + ".away")
        file.renameTo(away)
        return (cache.loadDraft(key) == null).also { away.renameTo(file) }
    }

    /** A draft that nothing could open yet may still be opened later. Nothing written meanwhile takes its place. */
    @Test fun anUnreadDraftStaysWithItsKey() {
        val first = key()
        val second = key()
        val old = signedIn(first)
        val draft = Draft(null, null, written, null, favorite = false, needsCheck = false)
        old.save(draft, first)
        val new = store().also { it.activate(session(token = "two"), second, content("two"), old) }
        assertEquals("two", opened)
        assertEquals(setOf(first.id, second.id), secrets.keys.keys.toSet())
        // Another edit is begun and saved, and one more begun and carried along.
        val other = draft.copy(content = written.copy(name = "Other"))
        new.save(other, second)
        assertEquals(draft to other, cache.loadDraft(first) to cache.loadDraft(second))
        new.save(null as Draft?, second)
        new.save(other, second)
        val third = key()
        val next = store().also { it.activate(session(token = "three"), third, content("three"), new, other to second) }
        assertEquals(other, cache.loadDraft(third))
        assertNull(cache.loadDraft(second))
        assertEquals(draft, cache.loadDraft(first))
        assertTrue(secrets.keys.containsKey(first.id))
        next.save(null as Draft?, third)
        // The next sign-in finds the first with the key that stayed.
        val fourth = StoredKey(third.key)
        val last = store().also { it.activate(session(token = "four"), fourth, content("four"), next, draft to first) }
        assertEquals(setOf(fourth.id), secrets.keys.keys.toSet())
        assertEquals(draft, cache.loadDraft(fourth))
        assertEquals(1, drafts)
        last.erase()
        nothingIsLeft()
    }

    /** How the master password was protected is known without the session, until the person signs out. */
    @Test fun theProtectionIsRemembered() {
        val key = key()
        val strong = session(token = "one").copy(stretching = Stretching(KDF.PBKDF2(600_000), "salt"))
        val old = store().also { it.activate(strong, key, content("one"), null) }
        secrets.session = null
        fun allows(iterations: Int) = VaultCache(directory).knownStretching()!!
            .allows(strong.server, strong.email, Stretching(KDF.PBKDF2(iterations), "salt"))
        assertTrue(allows(600_000))
        assertFalse(allows(599_999))
        // A later sign-in without a master password says nothing about it, and a stronger one counts from then on.
        val krotri = store().also { it.activate(session(token = "two"), key(), content("two"), old) }
        assertFalse(allows(599_999))
        val last = store()
        last.activate(strong.copy(stretching = Stretching(KDF.PBKDF2(700_000), "salt")), key(), content("three"), krotri)
        assertFalse(allows(600_000))
        File(directory, "stretching").writeText("{}")
        refuses(VaultError.KeyStorage) { cache.knownStretching() }
        last.erase()
        assertNull(cache.knownStretching())
        nothingIsLeft()
    }

    @Test fun aChangeGoesIntoTheCopy() {
        val key = key()
        val store = signedIn(key)
        val before = cache.load(key)!!
        store.change(key) { it + "+".utf8 }
        val now = cache.load(key)!!
        assertEquals("one+", now.sync.decodeToString())
        // The next look at the server still fetches everything.
        assertEquals(before.revision to before.date, now.revision to now.date)
    }

    /** An app that ends while it signs out goes on with that, and with nothing else. */
    @Test fun aSignOutIsFinishedLater() {
        val store = signedIn(key())
        assertFalse(cache.isErasing)
        cache.beginErasing()
        assertTrue(VaultCache(directory).isErasing)
        store.erase()
        assertFalse(cache.isErasing)
        nothingIsLeft()
    }

    private fun nothingIsLeft() {
        assertTrue(secrets.keys.isEmpty())
        assertNull(secrets.token)
        assertEquals(emptyList<String>(), directory.list()!!.toList())
    }
}
