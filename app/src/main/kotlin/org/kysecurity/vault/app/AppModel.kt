package org.kysecurity.vault.app

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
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
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultFile
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.plain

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

    /** Another screen of the phone that the app itself has opened is no reason to lock, unless it stays for long. */
    private val lockSeconds: Int
        get() = maxOf(preferences.lockAfter, if (presence.isAsking || isChoosingFile) PIN_SCREEN_SECONDS else 0)

    /** The phone's own page for choosing a file covers the app. */
    var isChoosingFile = false

    private fun left() {
        leftAt = SystemClock.elapsedRealtime()
        if (phase != Phase.OPEN) return
        val seconds = lockSeconds
        if (seconds > 0) LaterJob.schedule(context, LaterJob.LOCK, seconds) else lock()
    }

    /** Also asked by [LaterJob]. */
    fun lockIfAway() {
        val away = SystemClock.elapsedRealtime() - (leftAt ?: return)
        if (away >= lockSeconds * 1000L) lock()
    }

    private fun cameBack() {
        LaterJob.cancel(context, LaterJob.LOCK)
        isChoosingFile = false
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

    suspend fun archive(item: VaultItem, isArchived: Boolean): Boolean = change { it.archiveItem(item.id, isArchived) }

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

    // Files

    /** How many items of a file have been added so far, and of how many. */
    var importing by mutableStateOf<Pair<Int, Int>?>(null); private set

    /** Writes the vault to the file the person has chosen, readable for anybody. */
    suspend fun export(to: Uri) = withFile {
        presence.check("Export your vault")
        val vault = vault ?: throw VaultError.Cancelled
        val left = withContext(Dispatchers.IO) {
            val file = VaultFile.of(vault)
            val data = file.write()
            try {
                context.contentResolver.openOutputStream(to, "wt").use { (it ?: throw IOException()).write(data) }
            } catch (_: IOException) {
                throw VaultError.Refused("The file could not be written. Choose another place for it.")
            }
            file.left
        }
        if (left == 0) show("Exported") else problem = "Exported. $left items are missing because this phone can't read them."
    }

    suspend fun read(from: Uri): VaultFile? = withFile {
        withContext(Dispatchers.IO) {
            val data = try {
                context.contentResolver.openInputStream(from).use { (it ?: throw IOException()).start(VaultFile.SIZE_LIMIT + 1) }
            } catch (_: IOException) {
                throw VaultError.Refused("The file could not be opened.")
            }
            if (data.size > VaultFile.SIZE_LIMIT) throw VaultError.Refused("This file is too large.")
            VaultFile.read(data)
        }
    }

    private suspend fun <T> withFile(work: suspend () -> T): T? = try {
        work()
    } catch (error: Exception) {
        if (error is CancellationException) throw error
        // An app that keeps files can fail in ways of its own.
        if (error != VaultError.Cancelled) problem = (error as? VaultError)?.text ?: "The file could not be opened."
        null
    }

    /** Adds what is not in the vault yet, so that a file can be tried again after a failure. */
    suspend fun import(file: VaultFile) {
        val api = api
        val vault = vault
        if (importing != null || phase != Phase.OPEN || api == null || vault == null) return
        val mine = generation
        val known = vault.items.filter { it.organizationID == null && !it.isDeleted }.mapNotNullTo(HashSet()) { it.content?.known() }
        val folders = vault.folders.associateTo(HashMap()) { it.name to it.id }
        var added = 0
        var refused = file.left
        var stopped: Exception? = null
        importing = 0 to file.entries.size
        try {
            for ((index, entry) in file.entries.withIndex()) {
                importing = index to file.entries.size
                val folder = entry.folder?.let { name -> folders[name] ?: api.saveFolder(vault.folderRequest(name), null).also { folders[name] = it } }
                for (content in vault.parts(entry.content)) {
                    if (mine != generation) throw VaultError.Cancelled
                    if (!known.add(content.known())) continue
                    try {
                        val body = withContext(Dispatchers.Default) { vault.saveRequest(content, null, folder, entry.favorite, entry.needsCheck) }
                        val saved = api.saveItem(body, null)
                        added += 1
                        if (entry.isArchived) JSON.parse(saved)["id"]?.string?.let { api.archiveItem(it, true) }
                    } catch (_: VaultError.Refused) {
                        refused += 1
                    }
                }
            }
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            stopped = error
        } finally {
            importing = null
        }
        val result = when (added) { 0 -> "Nothing was added."; 1 -> "1 item was added."; else -> "$added items were added." }
        problem = when {
            mine != generation -> "The vault was locked before the import was done. $result Import the file again to add the rest."
            stopped != null -> "${message(stopped)} $result Import the file again to add the rest."
            refused > 0 -> "$result $refused could not be taken from the file."
            added == 0 -> "Everything in this file is already in your vault."
            else -> result
        }
        if (mine == generation) sync(force = true)
    }

    /** At most a little more than [size] bytes. */
    private fun InputStream.start(size: Int): ByteArray {
        val read = ByteArrayOutputStream()
        val piece = ByteArray(64 * 1024)
        while (read.size() < size) {
            val count = read(piece)
            if (count < 0) break
            read.write(piece, 0, count)
        }
        return read.toByteArray()
    }

    /** What makes two items the same for an import: the rest can have been left out or changed on the way. */
    private fun ItemContent.known() = plain().copy(history = emptyList(), passkeys = emptyList(), hasPasskey = passkeys.isNotEmpty())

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
