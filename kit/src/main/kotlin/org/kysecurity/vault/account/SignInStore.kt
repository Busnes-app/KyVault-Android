package org.kysecurity.vault.account

import java.util.UUID

/** Where the tokens and the user key lie. Tests put their own here. */
interface PhoneSecrets {
    fun saveSession(session: Session)
    fun addUserKey(key: StoredKey)
    fun removeUserKey(id: UUID)
    fun erase()
}

/**
 * Everything one sign-in writes on this phone. Writing, replacing and erasing wait for each other, so an answer that
 * arrives after "Sign out" can't bring anything back. [isStored]: this is already the phone's sign-in.
 */
class SignInStore(private val secrets: PhoneSecrets, private val cache: VaultCache, isStored: Boolean) {
    private enum class State { PENDING, ACTIVE, CLOSED }

    private var state = if (isStored) State.ACTIVE else State.PENDING

    @Synchronized
    fun save(session: Session) = when (state) {
        State.PENDING -> Unit
        State.ACTIVE -> secrets.saveSession(session)
        State.CLOSED -> throw VaultError.SignInAgain
    }

    @Synchronized
    fun save(content: VaultCache.Content, key: StoredKey) {
        if (state != State.ACTIVE) throw VaultError.Cancelled
        cache.save(content, key)
    }

    /** From here on this is the phone's sign-in. When it can't be saved, the one before ([old]) stays as it was. */
    fun activate(session: Session, key: StoredKey, content: VaultCache.Content, old: SignInStore?) {
        if (old == null) {
            try { take(session, key, content, isFirst = true) } catch (error: Exception) { erase(); throw error }
            return
        }
        synchronized(old) {
            if (old.state != State.ACTIVE) throw VaultError.Cancelled
            take(session, key, content, isFirst = false)
            old.state = State.CLOSED
        }
    }

    /**
     * The offline copy names the key that opens it. Replacing that one file therefore moves this phone from the old
     * key and copy to the new ones in a single step, and both keys exist until everything is saved.
     * A first sign-in begins with the session: should the app end here, no copy lies on the phone without an account,
     * and an account without a copy asks for a new sign-in.
     */
    @Synchronized
    private fun take(session: Session, key: StoredKey, content: VaultCache.Content, isFirst: Boolean) {
        if (state != State.PENDING) throw VaultError.Cancelled
        val previous = cache.keyID()
        if (isFirst) secrets.saveSession(session)
        secrets.addUserKey(key)
        try { cache.save(content, key) } catch (error: Exception) { secrets.removeUserKey(key.id); throw error }
        if (!isFirst) secrets.saveSession(session)
        previous?.let(secrets::removeUserKey)
        state = State.ACTIVE
    }

    @Synchronized
    fun erase() {
        state = State.CLOSED
        secrets.erase()
        cache.erase()
    }
}
