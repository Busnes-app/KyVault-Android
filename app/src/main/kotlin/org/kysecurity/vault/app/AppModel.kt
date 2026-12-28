package org.kysecurity.vault.app

import android.content.Context
import android.os.Build
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.vault.account.HTTPClient
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.SignInStore
import org.kysecurity.vault.account.StoredKey
import org.kysecurity.vault.account.Transport
import org.kysecurity.vault.account.VaultAPI
import org.kysecurity.vault.account.VaultCache
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.krotri.KrotriSignIn
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultItem

/**
 * The state of the app: who is signed in, and the vault while it is open. Used on the main thread only.
 * Nothing but [signOut] erases anything, whatever a server answers.
 */
class AppModel(private val context: Context) {
    enum class Phase { STARTING, SIGNED_OUT, LOCKED, OPEN }

    val scope: CoroutineScope = MainScope()
    val preferences = Preferences(context)
    val presence = Presence(context)
    val clipboard = Clipboard(context, scope)
    val apps = OtherApps(context)
    val browser = BrowserSignIn(context, presence, apps)

    var phase by mutableStateOf(Phase.STARTING); private set
    var vault by mutableStateOf<Vault?>(null); private set
    var account by mutableStateOf<Session?>(null); private set
    var lastSync by mutableStateOf<Instant?>(null); private set
    var isSyncing by mutableStateOf(false); private set
    var isUnlocking by mutableStateOf(false); private set
    var isSigningIn by mutableStateOf(false); private set

    /** The server ended the sign-in, or this phone lost its key. The vault stays readable while it is open. */
    var needsSignIn by mutableStateOf(false); private set

    /** Locked by hand: the person does not want the unlock question at once. */
    var lockedByHand by mutableStateOf(false); private set

    /** The sign-in on this phone could not be read. Trying again may help. */
    var cannotStart by mutableStateOf(false); private set

    /** Shown in a dialog. */
    var problem by mutableStateOf<String?>(null)

    /** Shown for a moment at the bottom. */
    var toast by mutableStateOf<String?>(null); private set

    private val keys = PhoneKeys(context)
    private val cache = VaultCache(context.noBackupFilesDir)
    private var key: StoredKey? = null
    private var revision: Long? = null
    private var api: VaultAPI? = null
    private var keeper: SignInStore? = null

    /** Changes with every lock and sign-out, so that late answers find nothing to change. */
    private var generation = 0
    private var signOuts = 0
    private var syncAgain = false
    private var signInJob: Job? = null
    private var toastJob: Job? = null

    /** When the person left. This clock runs on while the phone sleeps and ignores changes to the time of day. */
    private var leftAt: Long? = null

    /** One screen of the app can cover another, and the new one appears before the old one goes. */
    private var visibleScreens = 0

    val transport: Transport = HTTPClient()::send

    private var madePasskeys: Passkeys? = null
    val passkeys: Passkeys @RequiresApi(34) get() = madePasskeys ?: Passkeys(this, context).also { madePasskeys = it }

    /** The person has only now shown that they are there, so the same question again would say nothing new. */
    val wasJustUnlocked: Boolean get() = unlockedAt?.let { SystemClock.elapsedRealtime() - it < 20_000 } == true
    private var unlockedAt: Long? = null
    private var starting: Job? = null
    val phone: PhoneInfo get() = PhoneInfo(preferences.deviceID, Build.MODEL)

    init { start() }

    // Start, lock, unlock

    /** Reads who is signed in. */
    fun start() {
        if (phase != Phase.STARTING) return
        cannotStart = false
        starting = scope.launch {
            try {
                val session = withContext(Dispatchers.IO) {
                    // Without a session, what is left is from a sign-in or sign-out that the app did not live to finish.
                    keys.session().also { if (it == null) { keys.erase(); cache.erase() } }
                }
                if (session == null) { phase = Phase.SIGNED_OUT; return@launch }
                val keeper = SignInStore(keys, cache, isStored = true)
                this@AppModel.keeper = keeper
                account = session
                api = VaultAPI(session, transport) { keeper.save(it) }
                phase = Phase.LOCKED
            } catch (error: VaultError) {
                cannotStart = true
                problem = error.text
            }
        }
    }

    /** Returns once it is known who is signed in. */
    suspend fun started() { starting?.join() }

    suspend fun unlock() {
        val account = account
        val keeper = keeper
        if (phase != Phase.LOCKED || isUnlocking || account == null || keeper == null) return
        isUnlocking = true
        val mine = generation
        try {
            val id = withContext(Dispatchers.IO) { cache.keyID() ?: keys.userKeyID() }
            val key = id?.let { keys.userKey(presence, it, account) }
            if (key == null) {
                needsSignIn = true
                problem = "This phone no longer has the key to your vault. That happens when its screen lock is removed. Sign in again."
                return
            }
            val stored = withContext(Dispatchers.Default) {
                cache.load(key)?.let { content -> runCatching { Vault.open(content.sync, key.key) to content }.getOrNull() }
            }
            if (mine != generation) return
            unlockedAt = SystemClock.elapsedRealtime()
            if (stored != null) {
                open(stored.first, key, stored.second)
                scope.launch { sync() }
                return
            }
            val (vault, content) = fetch(key) ?: return
            if (mine != generation) return
            withContext(Dispatchers.IO) { keeper.save(content, key) }
            if (mine == generation) open(vault, key, content)
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (mine != generation || error == VaultError.Cancelled) return
            // Without the copy on this phone, signing in is the only way on.
            if (error in ENDED) needsSignIn = true
            problem = message(error)
        } finally {
            isUnlocking = false
        }
    }

    private fun open(vault: Vault, key: StoredKey, content: VaultCache.Content) {
        this.vault = vault
        this.key = key
        revision = content.revision
        lastSync = content.date
        phase = Phase.OPEN
    }

    fun lock(byHand: Boolean = false) {
        if (phase != Phase.OPEN) return
        lockedByHand = byHand
        generation += 1
        forget()
        phase = Phase.LOCKED
    }

    private fun forget() {
        unlockedAt = null
        vault = null
        key = null
        revision = null
        isSyncing = false
        syncAgain = false
        toast = null
    }

    fun appeared() { if (visibleScreens++ == 0) cameBack() }

    fun disappeared() { if (--visibleScreens == 0) left() }

    private fun left() {
        leftAt = SystemClock.elapsedRealtime()
        if (phase != Phase.OPEN) return
        val seconds = preferences.lockAfter
        if (seconds > 0) LaterJob.schedule(context, LaterJob.LOCK, seconds) else if (!presence.isAsking) lock()
    }

    /** Also asked by [LaterJob]. The phone's own PIN screen is no reason to lock, unless it stays for long. */
    fun lockIfAway() {
        val away = SystemClock.elapsedRealtime() - (leftAt ?: return)
        if (away >= maxOf(preferences.lockAfter, if (presence.isAsking) PIN_SCREEN_SECONDS else 0) * 1000L) lock()
    }

    private fun cameBack() {
        LaterJob.cancel(context, LaterJob.LOCK)
        val left = leftAt ?: return
        lockedByHand = false
        // Leaving locked at once if the person chose that. What is still open here was covered by the PIN screen.
        val limit = if (preferences.lockAfter == 0) PIN_SCREEN_SECONDS else preferences.lockAfter
        if (SystemClock.elapsedRealtime() - left >= limit * 1000L) lock()
        leftAt = null
        if (phase == Phase.OPEN) scope.launch { sync() }
    }

    /** After a question was answered: the PIN screen may have closed onto another app. */
    private fun lockUnlessBack() {
        if (leftAt == null || preferences.lockAfter > 0) return
        scope.launch {
            delay(2000)
            if (leftAt != null && !presence.isAsking) lock()
        }
    }

    // Signing in and out

    fun signInWithKrotri() {
        if (isSigningIn) return
        isSigningIn = true
        signInJob = scope.launch {
            try {
                finishSignIn(KrotriSignIn(browser.vault, phone, transport).signIn(browser::open))
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                if (error != VaultError.Cancelled) problem = message(error)
            } finally {
                isSigningIn = false
            }
        }
    }

    fun cancelSignIn() { signInJob?.cancel() }

    /** Ends a sign-in, first or repeated, by bringing the vault to this phone. */
    suspend fun finishSignIn(signedIn: Pair<Session, VaultKey>) {
        if (!presence.hasScreenLock) throw VaultError.NoScreenLock
        val before = signOuts
        val keeper = SignInStore(keys, cache, isStored = false)
        val api = VaultAPI(signedIn.first, transport) { keeper.save(it) }
        val key = StoredKey(signedIn.second)
        val revision = api.revision()
        val data = api.sync()
        val vault = withContext(Dispatchers.Default) { Vault.open(data, key.key, isNew = true) }
        api.claim(vault.userID, vault.email)
        checkOwner(vault, before)

        keys.prepare(presence, key, api.session)
        val content = VaultCache.Content(data, revision)
        // From here on it can't be stopped halfway. A lock meanwhile does not matter: the person has just been asked.
        withContext(NonCancellable) {
            val old = this@AppModel.keeper
            val session = api.session
            try {
                checkOwner(vault, before)
                withContext(Dispatchers.IO) { keeper.activate(session, key, content, old) }
            } catch (error: Exception) {
                withContext(Dispatchers.IO) { keys.removeUserKey(key.id) }
                throw error
            }
            if (before != signOuts) { keeper.erase(); throw VaultError.Cancelled }
            this@AppModel.api = api
            this@AppModel.keeper = keeper
            account = session
            needsSignIn = false
            generation += 1
            isSyncing = false
            open(vault, key, content)
            lockUnlessBack()
        }
    }

    /** Signing in again is for the same person, and signing out meanwhile ends it. */
    private fun checkOwner(vault: Vault, before: Int) {
        account?.userID?.let { if (it != vault.userID) throw VaultError.OtherAccount }
        if (before != signOuts) throw VaultError.Cancelled
    }

    /** The one thing that erases the vault, and only from this phone. */
    fun signOut() {
        signInJob?.cancel()
        signOuts += 1
        keeper?.erase() ?: run { keys.erase(); cache.erase() }
        generation += 1
        forget()
        api = null
        keeper = null
        account = null
        lastSync = null
        needsSignIn = false
        cannotStart = false
        problem = null
        phase = Phase.SIGNED_OUT
    }

    // Syncing

    private suspend fun fetch(key: StoredKey): Pair<Vault, VaultCache.Content>? {
        val api = api ?: return null
        // Asked first: a change made during the sync then brings another one.
        val revision = api.revision()
        val data = api.sync()
        val vault = withContext(Dispatchers.Default) { Vault.open(data, key.key, isNew = true) }
        api.claim(vault.userID, vault.email)
        return vault to VaultCache.Content(data, revision)
    }

    /** [asked]: the person wants to know how it went. */
    suspend fun sync(asked: Boolean = false, force: Boolean = false) {
        val key = key
        val api = api
        val keeper = keeper
        if (phase != Phase.OPEN || key == null || api == null || keeper == null) return
        if (isSyncing) { syncAgain = syncAgain || force; return }
        val mine = generation
        isSyncing = true
        var fetches = force || asked
        try {
            do {
                if (syncAgain) fetches = true
                syncAgain = false
                val isSame = !fetches && api.revision() == revision
                if (mine != generation) return
                if (isSame) { lastSync = Instant.now(); continue }
                val (vault, content) = fetch(key) ?: return
                if (mine != generation) return
                this.vault = vault
                revision = content.revision
                lastSync = content.date
                withContext(Dispatchers.IO) { keeper.save(content, key) }
                if (mine != generation) return
            } while (syncAgain)
            needsSignIn = false
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (mine == generation) failed(error, asked)
        } finally {
            if (mine == generation) isSyncing = false
        }
    }

    private fun failed(error: Exception, tell: Boolean) {
        when (error) {
            in ENDED -> {
                // A removed phone is told once even if nobody asked.
                if (tell || error == VaultError.DeviceRemoved && !needsSignIn) problem = message(error)
                needsSignIn = true
            }
            VaultError.ChangedElsewhere -> {
                problem = message(error)
                scope.launch { sync(force = true) }
            }
            else -> if (tell) problem = message(error)
        }
    }

    fun message(error: Exception): String = (error as? VaultError)?.text
        ?: "The answer from the server could not be read. Update the app or try again."

    // Changes

    /** Sends a change, then brings this phone's copy up to date. False when it failed, which is then on screen. */
    private suspend fun change(work: suspend (VaultAPI) -> ByteArray?): Boolean {
        val api = api
        if (api == null || phase != Phase.OPEN) return false
        val mine = generation
        return try {
            val answer = work(api)
            if (mine != generation) return false
            if (answer != null) {
                // The change is saved. Should its answer be unreadable, the sync shows what became of it.
                runCatching { vault = vault?.replacing(answer)?.first }
                scope.launch { sync(force = true) }
            }
            true
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (mine == generation) failed(error, tell = true)
            false
        }
    }

    /** [base]: the item as it was when the person began to edit it. */
    suspend fun save(content: ItemContent, base: VaultItem?, folderID: String?, favorite: Boolean, needsCheck: Boolean): Boolean =
        change { api ->
            val vault = vault ?: throw VaultError.Cancelled
            val body = withContext(Dispatchers.Default) { vault.saveRequest(content, base, folderID, favorite, needsCheck) }
            api.saveItem(body, base?.id)
        }

    suspend fun place(item: VaultItem, folderID: String?, favorite: Boolean): Boolean =
        change { it.placeItem(item.id, folderID, favorite) }

    suspend fun trash(item: VaultItem): Boolean = removal { it.trashItem(item.id) }
    suspend fun restore(item: VaultItem): Boolean = removal { it.restoreItem(item.id) }
    suspend fun deleteForever(item: VaultItem): Boolean = removal { it.deleteItemForever(item.id) }
    suspend fun deleteFolder(id: String): Boolean = removal { it.deleteFolder(id) }

    suspend fun saveFolder(name: String, id: String?): Boolean = removal { api ->
        api.saveFolder((vault ?: throw VaultError.Cancelled).folderRequest(name), id)
    }

    /** A change the server answers without the new state: the sync that brings it is part of it. */
    private suspend fun removal(work: suspend (VaultAPI) -> Unit): Boolean {
        val done = change { work(it); null }
        if (done) sync(force = true)
        return done
    }

    // Small things

    fun copy(text: String, label: String) {
        clipboard.copy(text, preferences.clipboardSeconds)
        // Newer versions of Android say so themselves.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) show("$label copied")
    }

    fun show(text: String) {
        toast = text
        toastJob?.cancel()
        toastJob = scope.launch {
            delay(2500)
            toast = null
        }
    }

    private companion object {
        /** Only a new sign-in helps. */
        val ENDED = setOf<Exception>(VaultError.SignInAgain, VaultError.OtherKey, VaultError.DeviceRemoved)
        const val PIN_SCREEN_SECONDS = 60
    }
}
