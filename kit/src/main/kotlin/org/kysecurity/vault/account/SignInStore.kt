package org.kysecurity.vault.account

import java.util.UUID
import org.kysecurity.vault.model.Draft

/** Where the tokens and the user key lie. Tests put their own here. */
interface PhoneSecrets {
    fun saveSession(session: Session)
    fun addUserKey(key: StoredKey)
    fun removeUserKey(id: UUID)
    /** Every user key but this one. */
    fun removeOtherUserKeys(id: UUID)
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

    /**
     * Puts one changed item into the copy. The copy keeps its old revision, so the next sync still fetches everything.
     * Null when there is no copy to put it into.
     */
    @Synchronized
    fun change(key: StoredKey, edit: (ByteArray) -> ByteArray): VaultCache.Content? {
        if (state != State.ACTIVE) throw VaultError.Cancelled
        val old = cache.load(key) ?: return null
        return VaultCache.Content(edit(old.sync), old.revision, old.date).also { cache.save(it, key) }
    }

    /** What the person is writing. Null when it is saved or given up. */
    @Synchronized
    fun save(draft: Draft?, key: StoredKey) {
        if (state != State.ACTIVE) throw VaultError.Cancelled
        cache.saveDraft(draft, key)
    }

    /**
     * From here on this is the phone's sign-in. When it can't be saved, the one before ([old]) stays as it was. What
     * becomes of [key] is decided here alone: a caller that removed it after a failure could take the only one.
     * [draft]: what the person was writing, which comes along, and the key it lies on this phone for.
     */
    fun activate(
        session: Session, key: StoredKey, content: VaultCache.Content, old: SignInStore?, draft: Pair<Draft, StoredKey>? = null,
    ) {
        if (old == null) {
            try { takeFirst(session, key, content) } catch (error: Exception) { erase(); throw error }
            return
        }
        synchronized(old) {
            val hadDraft = cache.hasDraft(key)
            try {
                if (old.state != State.ACTIVE) throw VaultError.Cancelled
                takeOver(session, key, content, draft)
            } catch (error: Exception) {
                // Only while the copy surely names another key is this one of no use.
                val named = runCatching { cache.keyID() }
                if (named.isSuccess && named.getOrNull() != key.id) {
                    runCatching { secrets.removeUserKey(key.id) }
                    if (!hadDraft) cache.saveDraft(null, key)
                }
                throw error
            }
            old.state = State.CLOSED
        }
    }

    /**
     * It begins with the session: should the app end here, no copy lies on the phone without an account, and an account
     * without a copy asks for a new sign-in.
     */
    @Synchronized
    private fun takeFirst(session: Session, key: StoredKey, content: VaultCache.Content) {
        if (state != State.PENDING) throw VaultError.Cancelled
        secrets.saveSession(session)
        secrets.addUserKey(key)
        KnownStretching.of(session)?.let(cache::saveStretching)
        cache.save(content, key)
        state = State.ACTIVE
    }

    /**
     * The offline copy names the key that opens it. Replacing that one file therefore moves this phone from the old
     * key and copy to the new ones in a single step. It is the last one that can fail, and both keys exist until then.
     * The new session goes first: it belongs to the same person and serves the old copy as well. The draft is laid down
     * for the new key before that step, and the old key stays for as long as something might need it.
     */
    @Synchronized
    private fun takeOver(session: Session, key: StoredKey, content: VaultCache.Content, draft: Pair<Draft, StoredKey>?) {
        if (state != State.PENDING) throw VaultError.Cancelled
        secrets.addUserKey(key)
        if (draft != null) {
            cache.saveDraft(draft.first, key)
            if (cache.loadDraft(key) == null) throw VaultError.Storage
        }
        secrets.saveSession(session)
        KnownStretching.of(session)?.let(cache::saveStretching)
        cache.save(content, key)
        state = State.ACTIVE
        if (draft != null && !cache.haveSameDraft(draft.second, key)) cache.saveDraft(null, draft.second)
        // An old key left behind opens nothing any more, unless a draft is still sealed for it.
        if (!cache.hasOtherDrafts(key)) runCatching { secrets.removeOtherUserKeys(key.id) }
    }

    @Synchronized
    fun erase() {
        state = State.CLOSED
        cache.beginErasing()
        secrets.erase()
        cache.erase()
    }
}
