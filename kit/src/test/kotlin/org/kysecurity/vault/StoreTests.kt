package org.kysecurity.vault

import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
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
import org.kysecurity.vault.account.VaultCache
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.utf8

/** Phone storage made of a map, which can refuse. */
private class FakeSecrets : PhoneSecrets {
    @Volatile var session: Session? = null
    @Volatile var refusesSession = false
    @Volatile var refusesKey = false
    /** Runs before each write, to look at what lies on the phone if the app ends there. */
    var beforeKey: () -> Unit = {}
    val keys = ConcurrentHashMap<UUID, VaultKey>()
    val token: String? get() = session?.accessToken

    override fun saveSession(session: Session) { if (refusesSession) throw VaultError.Storage else this.session = session }
    override fun addUserKey(key: StoredKey) {
        beforeKey()
        if (refusesKey) throw VaultError.NoScreenLock else keys[key.id] = key.key
    }
    override fun removeUserKey(id: UUID) { keys.remove(id) }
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
        // The newer copy is fine too once it was written: it belongs to the same person.
        assertEquals((if (failing == "session") "two" else "one") to "one", opened to secrets.token)
        assertTrue(secrets.keys.containsKey(first.id))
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

    private fun nothingIsLeft() {
        assertTrue(secrets.keys.isEmpty())
        assertNull(secrets.token)
        assertEquals(emptyList<String>(), directory.list()!!.toList())
    }
}
