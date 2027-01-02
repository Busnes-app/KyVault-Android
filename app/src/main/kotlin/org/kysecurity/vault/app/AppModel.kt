package org.kysecurity.vault.app

import android.content.ActivityNotFoundException
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.annotation.RequiresApi
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.kysecurity.vault.account.HTTPClient
import org.kysecurity.vault.account.KnownStretching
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
import org.kysecurity.vault.model.Draft
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.LockedVaultFile
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultAttachment
import org.kysecurity.vault.model.VaultFile
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.plain
import org.kysecurity.vault.tools.AppLinks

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

    /** The server ended the sign-in. The vault on this phone stays readable. */
    var needsSignIn by mutableStateOf(false); private set

    /** Locked by hand: the person does not want the unlock question at once. */
    var lockedByHand by mutableStateOf(false); private set

    /** This phone no longer has the key to the vault. Only a new sign-in brings it back. */
    var hasNoKey by mutableStateOf(false); private set

    /** The key is there but could not be read. Trying again may help, and so may a new sign-in. */
    var cannotOpen by mutableStateOf(false); private set

    /** The sign-in on this phone is missing or can't be read, while a vault may still be here. */
    var cannotStart by mutableStateOf(false); private set

    val mayNeedSignIn: Boolean get() = needsSignIn || hasNoKey || cannotOpen || cannotStart

    /** What the person has begun to write. It outlives a lock and the end of the app, until it is saved or given up. */
    var draft: Draft? = null; private set

    /** Goes up when what is on screen no longer fits the vault, so that the pages begin anew. */
    var openings by mutableIntStateOf(0); private set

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

    /** How the last sync ended, for those who waited for it. */
    private var isCopied = false
    private var signInJob: Job? = null

    /** How many changes the server has taken. What was fetched before one of them is out of date. */
    private var changes = 0

    /** Held while the copy on this phone and the vault on screen are brought to a new state together. */
    private val writing = Mutex()
    private var toldStorage = false

    private var draftJob: Job? = null
    private var draftNumber = 0
    private var writtenDraft = 0
    private val draftLock = Any()
    private var toastJob: Job? = null

    /** When the person left. This clock runs on while the phone sleeps and ignores changes to the time of day. */
    private var leftAt: Long? = null

    /** One screen of the app can cover another, and the new one appears before the old one goes. */
    private var visibleScreens = 0

    val transport: Transport = HTTPClient()::send
    val links = AppLinks(transport)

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
                    // A sign-out that the app did not live to finish.
                    if (cache.isErasing) { keys.erase(); cache.erase() }
                    keys.session()
                }
                if (session == null) {
                    // A lost sign-in is no sign-out: a vault that is still here waits for its owner.
                    val isKept = withContext(Dispatchers.IO) { cache.keyID() != null || keys.userKeyID() != null }
                    if (isKept) cannotStart = true else phase = Phase.SIGNED_OUT
                    return@launch
                }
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
                hasNoKey = true
                problem = "This phone no longer has the key to your vault. That happens when its screen lock is removed. Sign in again."
                return
            }
            val stored = withContext(Dispatchers.Default) {
                cache.load(key)?.let { content -> runCatching { Vault.open(content.sync, key.key) to content }.getOrNull() }
            }
            val draft = withContext(Dispatchers.IO) { cache.loadDraft(key) }
            if (mine != generation) return
            unlockedAt = SystemClock.elapsedRealtime()
            if (stored != null) {
                open(stored.first, key, stored.second, draft)
                scope.launch { sync() }
                return
            }
            val (vault, content) = fetch(key) ?: return
            if (mine != generation) return
            val isStored = isStored { keeper.save(content, key) }
            if (mine != generation) return
            open(vault, key, content, draft)
            if (!isStored) revision = null
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (mine != generation || error == VaultError.Cancelled) return
            if (error == VaultError.KeyStorage) cannotOpen = true
            // Without the copy on this phone, signing in is the only way on.
            if (error in ENDED) needsSignIn = true
            problem = message(error)
        } finally {
            isUnlocking = false
        }
    }

    private fun open(vault: Vault, key: StoredKey, content: VaultCache.Content, draft: Draft?) {
        this.vault = vault
        this.draft = draft
        hasNoKey = false
        cannotOpen = false
        cannotStart = false
        this.key = key
        revision = content.revision
        lastSync = content.date
        phase = Phase.OPEN
    }

    fun lock(byHand: Boolean = false) {
        if (phase != Phase.OPEN) return
        lockedByHand = byHand
        storeDraft()
        generation += 1
        openings += 1
        forget()
        phase = Phase.LOCKED
    }

    private fun forget() {
        unlockedAt = null
        vault = null
        draft = null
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
    private var isChoosingFile = false

    /** [open] opens that page. */
    fun chooseFile(open: () -> Unit) {
        isChoosingFile = true
        try {
            open()
        } catch (_: ActivityNotFoundException) {
            isChoosingFile = false
            problem = "This phone has no app for choosing files."
        }
    }

    private fun left() {
        leftAt = SystemClock.elapsedRealtime()
        if (phase != Phase.OPEN) return
        storeDraft()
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

    // What is being written

    /** Called with every change in the edit page. Null: there is nothing to keep. */
    fun keep(new: Draft?) {
        if (phase != Phase.OPEN) return
        draft = new
        draftNumber += 1
        draftJob?.cancel()
        draftJob = scope.launch {
            delay(300)
            val key = key ?: return@launch
            val keeper = keeper ?: return@launch
            val number = draftNumber
            told { withContext(Dispatchers.IO) { write(new, number, key, keeper) } }
        }
    }

    /** At once: the app may be gone a moment later. */
    private fun storeDraft() {
        draftJob?.cancel()
        val key = key ?: return
        val keeper = keeper ?: return
        told { write(draft, draftNumber, key, keeper) }
    }

    /** An older state never takes the place of a newer one. */
    private fun write(draft: Draft?, number: Int, key: StoredKey, keeper: SignInStore) = synchronized(draftLock) {
        if (number > writtenDraft) {
            keeper.save(draft, key)
            writtenDraft = number
        }
    }

    private inline fun told(write: () -> Unit) {
        try {
            write()
        } catch (error: VaultError) {
            if (error == VaultError.Storage) {
                if (!toldStorage) problem = "What you are writing could not be stored on this phone. Save it before you leave the app."
                toldStorage = true
            }
        }
    }

    /**
     * The key on this phone for what was begun before a sign-in with [key], null when there is nothing. After a change of
     * the user key only an old one opens it. The newest that can be opened counts; the others stay where they are.
     */
    private suspend fun draftKey(key: StoredKey, owner: Session): StoredKey? {
        suspend fun <T> stored(look: () -> T): T = withContext(Dispatchers.IO) { look() }
        var best = key.takeIf { stored { cache.loadDraft(key) } != null }
        if (!stored { cache.hasNewerDraft(best ?: key) }) return best
        for (id in stored { (listOfNotNull(runCatching { cache.keyID() }.getOrNull()) + keys.userKeyIDs()).distinct() }) {
            try {
                val old = keys.userKey(presence, id, owner) ?: continue
                val now = best
                if (stored { cache.loadDraft(old) != null && (now == null || cache.isNewerDraft(old, now)) }) best = old
            } catch (error: VaultError) {
                if (error == VaultError.Cancelled) throw error
            }
            val found = best ?: continue
            if (!stored { cache.hasNewerDraft(found) }) return found
        }
        problem = "Changes you had not saved could not be opened. They stay on this phone, and the next sign-in tries again."
        return best
    }

    /** What this phone remembers of the master password's protection, even when the sign-in got lost. */
    suspend fun knownStretching(): KnownStretching? = withContext(Dispatchers.IO) { cache.knownStretching() }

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
        if (cannotStart) checkKeptVault(key, api.session)
        val openKey = this.key
        storeDraft()
        val kept = if (draft == null) draftKey(key, api.session) else null

        keys.prepare(presence, key, api.session)
        val content = VaultCache.Content(data, revision)
        // From here on it can't be stopped halfway. A lock meanwhile does not matter: the person has just been asked.
        withContext(NonCancellable) {
            // What is kept without a sign-in is replaced as carefully as with one.
            val old = this@AppModel.keeper ?: if (cannotStart) SignInStore(keys, cache, isStored = true) else null
            val session = api.session
            storeDraft()
            val shown = draft
            val shownKey = this@AppModel.key
            // Locked while the sign-in went on: the newest is what was stored then.
            val writing = if (shown != null && shownKey != null) shown to shownKey
                else listOfNotNull(openKey, kept).firstNotNullOfOrNull { from -> cache.loadDraft(from)?.let { it to from } }
            try {
                checkOwner(vault, before)
            } catch (error: Exception) {
                withContext(Dispatchers.IO) { keys.removeUserKey(key.id) }
                throw error
            }
            withContext(Dispatchers.IO) { keeper.activate(session, key, content, old, writing) }
            if (before != signOuts) { keeper.erase(); throw VaultError.Cancelled }
            this@AppModel.api = api
            this@AppModel.keeper = keeper
            account = session
            needsSignIn = false
            generation += 1
            isSyncing = false
            val wasOpen = phase == Phase.OPEN
            // One that an old key has only now opened comes on screen like after unlocking.
            val isFound = wasOpen && shown == null && writing != null
            open(vault, key, content, if (wasOpen && !isFound) draft else cache.loadDraft(key) ?: writing?.first)
            if (isFound) openings += 1
            // Also when it was given up while it was carried along.
            if (shown != null || draft != null) { draftNumber += 1; storeDraft() }
            lockUnlessBack()
        }
    }

    /** Signing in again is for the same person, and signing out meanwhile ends it. */
    private fun checkOwner(vault: Vault, before: Int) {
        account?.userID?.let { if (it != vault.userID) throw VaultError.OtherAccount }
        if (before != signOuts) throw VaultError.Cancelled
    }

    /** The sign-in that said whose vault this is got lost. It is replaced only by the same person's, or when nothing opens it. */
    private suspend fun checkKeptVault(key: StoredKey, owner: Session) {
        val isSame = withContext(Dispatchers.IO) {
            val id = cache.keyID() ?: keys.userKeyID() ?: return@withContext null
            id to (cache.load(StoredKey(key.key, id)) != null)
        } ?: return
        if (isSame.second) return
        try {
            keys.userKey(presence, isSame.first, owner)
        } catch (error: VaultError) {
            throw if (error == VaultError.KeyStorage) VaultError.KeptVault else error
        }
    }

    /** The one thing that erases the vault, and only from this phone. */
    fun signOut() {
        signInJob?.cancel()
        signOuts += 1
        draftJob?.cancel()
        (keeper ?: SignInStore(keys, cache, isStored = true)).erase()
        generation += 1
        openings += 1
        forget()
        api = null
        keeper = null
        account = null
        lastSync = null
        needsSignIn = false
        hasNoKey = false
        cannotOpen = false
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

    /** False when the phone could not store it. That is said once, and the next sync tries again. */
    private suspend fun isStored(write: () -> Unit): Boolean = try {
        withContext(Dispatchers.IO) { write() }
        toldStorage = false
        true
    } catch (error: VaultError) {
        if (error != VaultError.Storage) throw error
        if (!toldStorage) problem = "Everything is on the server, but this phone could not store its copy. Free some space on it. Until then the newest changes are missing here without a connection."
        toldStorage = true
        false
    }

    /**
     * [asked]: the person wants to know how it went. With [force] it returns once everything is fetched. True when this
     * phone then holds what the server has, in its copy as well as on screen.
     */
    suspend fun sync(asked: Boolean = false, force: Boolean = false): Boolean {
        val key = key
        val api = api
        val keeper = keeper
        if (phase != Phase.OPEN || key == null || api == null || keeper == null) return false
        val mine = generation
        if (isSyncing) {
            syncAgain = syncAgain || force
            while (force && isSyncing && mine == generation) delay(50)
            return force && mine == generation && isCopied
        }
        isSyncing = true
        isCopied = false
        var fetches = force || asked
        try {
            do {
                if (syncAgain) fetches = true
                syncAgain = false
                val seen = changes
                val isSame = !fetches && api.revision() == revision
                if (mine != generation) return false
                if (isSame) { lastSync = Instant.now(); continue }
                val (vault, content) = fetch(key) ?: return false
                writing.withLock {
                    if (mine != generation) return false
                    if (seen != changes) syncAgain = true else {
                        val isStored = isStored { keeper.save(content, key) }
                        if (mine != generation) return false
                        this.vault = vault
                        revision = if (isStored) content.revision else null
                        lastSync = content.date
                    }
                }
            } while (syncAgain)
            needsSignIn = false
            // Only a state that was stored has a revision here.
            isCopied = revision != null
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (mine == generation) failed(error, asked)
        } finally {
            if (mine == generation) isSyncing = false
        }
        return mine == generation && isCopied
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

    enum class Outcome { FAILED, NOT_HERE_YET, DONE }

    /** Says [text] once a change is on the server and on this phone. False when the server does not have it. */
    fun tell(outcome: Outcome, text: String): Boolean {
        if (outcome == Outcome.DONE) show(text)
        return outcome != Outcome.FAILED
    }

    /**
     * Sends a change, then brings this phone's copy up to date. [work] returns how the answer changes the copy, or null
     * when only a sync can tell. What went wrong is then on screen. NOT_HERE_YET: the server has the change, so sending
     * it again would be wrong, but the copy on this phone does not.
     */
    private suspend fun change(onConflict: (() -> Unit)? = null, work: suspend (VaultAPI) -> ((ByteArray) -> ByteArray)?): Outcome {
        val api = api
        val key = key
        val keeper = keeper
        if (api == null || key == null || keeper == null || phase != Phase.OPEN) return Outcome.FAILED
        val mine = generation
        val edit = try {
            work(api)
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (mine == generation) {
                if (error == VaultError.ChangedElsewhere && onConflict != null) {
                    onConflict()
                    scope.launch { sync(force = true) }
                } else failed(error, tell = true)
            }
            return Outcome.FAILED
        }
        changes += 1
        // The server has it. A lock or a closed page is no reason to leave it out of the copy on this phone.
        val isHere = withContext(NonCancellable) {
            if (edit != null && isKept(edit, key, keeper)) {
                scope.launch { sync(force = true) }
                true
            } else sync(force = true)
        }
        if (mine != generation) return Outcome.FAILED
        if (isHere) return Outcome.DONE
        if (problem == null) problem = "Your change is on the server, but not in the copy on this phone yet. The next sync tries again."
        return Outcome.NOT_HERE_YET
    }

    /** Puts a change into the copy. False when only a sync can bring it. */
    private suspend fun isKept(edit: (ByteArray) -> ByteArray, key: StoredKey, keeper: SignInStore): Boolean = writing.withLock {
        var new: Vault? = null
        try {
            isStored { new = keeper.change(key, edit)?.let { Vault.open(it.sync, key.key) } }
        } catch (error: Exception) {
            // The answer can't be read, or somebody signed in or out meanwhile.
            if (error is CancellationException) throw error
        }
        if (new != null && phase == Phase.OPEN && this.key?.id == key.id) vault = new
        new != null
    }

    private fun put(answer: ByteArray): (ByteArray) -> ByteArray = { Vault.putting(answer, it) }

    /** [base]: the item as it was when the person began to edit it. */
    suspend fun save(content: ItemContent, base: VaultItem?, folderID: String?, favorite: Boolean, needsCheck: Boolean): Outcome =
        change { api ->
            val vault = vault ?: throw VaultError.Cancelled
            val body = withContext(Dispatchers.Default) { vault.saveRequest(content, base, folderID, favorite, needsCheck) }
            put(api.saveItem(body, base?.id))
        }

    /** Saves what [keep] has kept, which is then no longer needed. [onConflict]: somebody else has changed [base] meanwhile. */
    suspend fun save(new: Draft, base: VaultItem?, onConflict: () -> Unit): Outcome {
        val key = key
        val keeper = keeper
        val mine = generation
        val kept = draft
        val keptNumber = draftNumber
        // Stored before it is sent, so that what is said about it when the server can't be reached is true.
        val isStored = kept != null && key != null && keeper != null &&
            withContext(Dispatchers.IO) { runCatching { write(kept, keptNumber, key, keeper) }.isSuccess }
        val outcome = change(onConflict) { api ->
            val vault = vault ?: throw VaultError.Cancelled
            val answers = (if (base == null) vault.parts(new.content.plain()) else listOf(new.content)).map { content ->
                val body = withContext(Dispatchers.Default) { vault.saveRequest(content, base, new.folderID, new.favorite, new.needsCheck) }
                api.saveItem(body, base?.id)
            }
            if (key != null && keeper != null) {
                draftJob?.cancel()
                draftNumber += 1
                val number = draftNumber
                withContext(NonCancellable + Dispatchers.IO) { runCatching { write(null, number, key, keeper) } }
                draft = null
                // Opened again meanwhile, with the same draft on screen.
                if (mine != generation) openings += 1
            }
            { sync -> answers.fold(sync) { all, answer -> Vault.putting(answer, all) } }
        }
        if (outcome == Outcome.FAILED && mine == generation && isStored && problem == VaultError.Unreachable.text) {
            problem = "Could not reach the server. Your changes are kept on this phone, but not saved yet. Save them again when you are connected."
        }
        return outcome
    }

    suspend fun place(item: VaultItem, folderID: String?, favorite: Boolean): Outcome =
        change { put(it.placeItem(item.id, folderID, favorite)) }

    suspend fun archive(item: VaultItem, isArchived: Boolean): Outcome = change { put(it.archiveItem(item.id, isArchived)) }

    suspend fun trash(item: VaultItem): Outcome = change { it.trashItem(item.id); now(item, it) }
    suspend fun restore(item: VaultItem): Outcome = change { it.restoreItem(item.id); now(item, it) }
    suspend fun deleteForever(item: VaultItem): Outcome = change { api ->
        api.deleteItemForever(item.id)
        val edit = { sync: ByteArray -> Vault.removing(item.id, sync) }
        edit
    }

    suspend fun deleteFolder(id: String): Outcome = change { it.deleteFolder(id); null }

    suspend fun saveFolder(name: String, id: String?): Outcome = change { api ->
        api.saveFolder((vault ?: throw VaultError.Cancelled).folderRequest(name), id)
        null
    }

    /** What became of [item], for a change the server answers without saying so. */
    private suspend fun now(item: VaultItem, api: VaultAPI): ((ByteArray) -> ByteArray)? = try {
        put(api.item(item.id))
    } catch (_: VaultError) {
        null
    }

    // Files

    /** How many items of a file have been added so far, and of how many. */
    var importing by mutableStateOf<Pair<Int, Int>?>(null); private set

    /** Writes a file of [item] to where the person wants it, readable for whoever may read there. */
    suspend fun save(file: VaultAttachment, item: VaultItem, to: Uri): Boolean = into(to) { vault ->
        val api = api ?: throw VaultError.Cancelled
        val mine = generation
        try {
            val sealed = api.attachment(item.id, file.id)
            if (mine != generation) throw locked()
            withContext(Dispatchers.IO) { write(to) { vault.open(file, item, sealed, it) } }
        } catch (_: OutOfMemoryError) {
            throw VaultError.Refused("This file is too large for this phone.")
        }
    }

    /** Encrypts the file at [from] and attaches it to [item]. */
    suspend fun attach(item: VaultItem, from: Uri): Outcome = change { api ->
        val vault = vault ?: throw VaultError.Cancelled
        val (name, declaredSize) = withContext(Dispatchers.IO) { fileDetails(from) }
        if (declaredSize != null && declaredSize > VaultAttachment.SIZE_LIMIT - 65) {
            throw VaultError.Refused("This file is too large for the app.")
        }
        val temp = withContext(Dispatchers.IO) {
            try { File.createTempFile("upload", null, context.cacheDir) }
            catch (_: IOException) { throw VaultError.Refused("There is not enough free space on this phone for this file.") }
        }
        try {
            val metadata = withContext(Dispatchers.IO) {
                val input = try { context.contentResolver.openInputStream(from) ?: throw IOException() }
                catch (_: IOException) { throw VaultError.Refused("The file could not be opened.") }
                input.use {
                    try { vault.sealAttachment(item, name, it, temp) }
                    catch (_: IOException) { throw VaultError.Refused("The file could not be read or prepared. Check the free space and try again.") }
                }
            }
            put(api.attachFile(item.id, metadata, temp))
        } finally {
            withContext(NonCancellable + Dispatchers.IO) { temp.delete() }
        }
    }

    /** Removes an attached file from [item]. */
    suspend fun removeAttachment(item: VaultItem, file: VaultAttachment): Outcome = change { api ->
        api.deleteAttachment(item.id, file.id)?.let(::put) ?: now(item, api)
    }

    private fun fileDetails(uri: Uri): Pair<String, Long?> {
        var name: String? = null
        var size: Long? = null
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIndex >= 0 && !cursor.isNull(nameIndex)) name = cursor.getString(nameIndex)
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) size = cursor.getLong(sizeIndex)
                }
            }
        }
        val clean = name.orEmpty().map { if (it == '/' || it == '\\' || it.isISOControl()) '_' else it }.joinToString("").trim().ifEmpty { "file" }
        return clean to size
    }

    private fun locked() = VaultError.Refused("The vault was locked before the file was written. Try again.")

    /** What was not written whole is taken away again. */
    private suspend fun into(file: Uri, work: suspend (Vault) -> Unit): Boolean {
        val isDone = withFile { work(vault ?: throw locked()); true } == true
        if (!isDone) withContext(NonCancellable + Dispatchers.IO) {
            runCatching { DocumentsContract.deleteDocument(context.contentResolver, file) }
        }
        return isDone
    }

    private fun write(to: Uri, work: (OutputStream) -> Unit) = try {
        context.contentResolver.openOutputStream(to, "wt").use { work(it ?: throw IOException()) }
    } catch (_: IOException) {
        throw VaultError.Refused("The file could not be written. Choose another place for it.")
    }

    suspend fun read(from: Uri): VaultFile.Opened? = withFile {
        val vault = vault ?: throw locked()
        val data = withContext(Dispatchers.IO) {
            try {
                context.contentResolver.openInputStream(from).use { (it ?: throw IOException()).start(VaultFile.SIZE_LIMIT + 1) }
            } catch (_: IOException) {
                throw VaultError.Refused("The file could not be opened.")
            }
        }
        if (data.size > VaultFile.SIZE_LIMIT) throw VaultError.Refused("This file is too large.")
        withContext(Dispatchers.Default) { vault.readFile(data) }
    }

    /** Opens a password-protected import file on a worker thread. Throws [VaultError.WrongFilePassword] on a wrong password. */
    suspend fun unlock(file: LockedVaultFile, password: String): VaultFile =
        withContext(Dispatchers.Default) { file.open(password) }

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
        val isHere = mine == generation && sync(force = true)
        val result = when (added) { 0 -> "Nothing was added."; 1 -> "1 item was added."; else -> "$added items were added." } +
            if (added > 0 && !isHere) " They are on the server, but not in the copy on this phone yet." else ""
        problem = when {
            mine != generation -> "The vault was locked before the import was done. $result Import the file again to add the rest."
            stopped != null -> "${message(stopped)} $result Import the file again to add the rest."
            refused > 0 -> "$result $refused could not be taken from the file."
            added == 0 -> "Everything in this file is already in your vault."
            else -> result
        }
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
