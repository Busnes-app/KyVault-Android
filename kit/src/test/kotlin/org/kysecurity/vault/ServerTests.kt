package org.kysecurity.vault

import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.time.Instant
import java.util.UUID
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.kysecurity.vault.account.HTTPClient
import org.kysecurity.vault.account.HTTPReply
import org.kysecurity.vault.account.PasswordSignIn
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.SecondFactor
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.VaultAPI
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.EncString
import org.kysecurity.vault.crypto.HKDF
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.MasterKey
import org.kysecurity.vault.crypto.SealedContent
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.base64
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.derive
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.CustomField
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.Passkey
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultFile
import org.kysecurity.vault.model.adding
import org.kysecurity.vault.model.passkeys
import org.kysecurity.vault.model.plain
import org.kysecurity.vault.tools.OneTimeCode

/**
 * Against a running server, which `scripts/test-server.sh` starts. Its answers are all that is known about it.
 * [fillForTheWalkthrough] also makes the accounts the walkthrough on the emulator signs in to.
 */
@EnabledIfEnvironmentVariable(named = "VAULT_TEST_SERVER", matches = ".+")
class ServerTests {
    private val server = ServerAddress.typed(System.getenv("VAULT_TEST_SERVER") ?: "unused.test")!!
    private val transport by lazy { HTTPClient(client = trusting(File(System.getenv("VAULT_TEST_CA")))).send() }

    private fun HTTPClient.send() = ::send

    private fun trusting(authority: File): OkHttpClient {
        val certificate = authority.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("test", certificate) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).run {
            init(store)
            trustManagers.filterIsInstance<X509TrustManager>().single()
        }
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
        return OkHttpClient.Builder().sslSocketFactory(context.socketFactory, trust).build()
    }

    private suspend fun post(path: String, body: JSON): HTTPReply =
        transport(VaultAPI.request("POST", server.origin + path).body("application/json", body.data))

    /** Makes an account the way a web vault does. */
    private suspend fun register(email: String, password: String, kdf: KDF = KDF.PBKDF2(600_000)) {
        val userKey = randomBytes(64)
        val master = kdf.derive(password.utf8, email.utf8)
        val stretched = VaultKey.AesHmac(HKDF.expand(master, "enc".utf8), HKDF.expand(master, "mac".utf8))
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val asked = post("/identity/accounts/register/send-verification-email", JSON.of(
            "email" to JSON.Text(email), "name" to JSON.Text("Test"), "receiveMarketingEmails" to JSON.Bool(false),
        ))
        // A server that sends no mail answers with what would have been in it.
        val token = JSON.parse(asked.body).string ?: error("Asking to register: ${asked.status}")
        var body = JSON.of(
            "email" to JSON.Text(email), "name" to JSON.Text("Test"),
            "masterPasswordHash" to JSON.Text(MasterKey(password, email, kdf).loginHash()),
            "emailVerificationToken" to JSON.Text(token), "userSymmetricKey" to JSON.Text(EncString.encrypt(userKey, SealedContent.BYTES, stretched)),
            "userAsymmetricKeys" to JSON.of(
                "publicKey" to JSON.Text(pair.public.encoded.base64),
                "encryptedPrivateKey" to
                    JSON.Text(EncString.encrypt(pair.private.encoded, SealedContent.BYTES, VaultKey.decode(userKey))),
            ),
        )
        body = when (kdf) {
            is KDF.PBKDF2 -> body.with("kdf", JSON.Num(0)).with("kdfIterations", JSON.Num(kdf.iterations.toLong()))
            is KDF.Argon2id -> body.with("kdf", JSON.Num(1)).with("kdfIterations", JSON.Num(kdf.iterations.toLong()))
                .with("kdfMemory", JSON.Num(kdf.memoryMiB.toLong())).with("kdfParallelism", JSON.Num(kdf.parallelism.toLong()))
        }
        val reply = post("/identity/accounts/register/finish", body)
        assertTrue(reply.isSuccess, "Registering: ${reply.status} ${reply.body.decodeToString()}")
    }

    private inner class Person(val email: String, val password: String) {
        val phone = PhoneInfo(UUID.randomUUID().toString(), "Test phone")
        lateinit var api: VaultAPI
        lateinit var key: VaultKey

        fun signIn() = PasswordSignIn(server, email, phone, transport = transport)

        fun use(signedIn: Pair<Session, VaultKey>) {
            api = VaultAPI(signedIn.first, transport) {}
            key = signedIn.second
        }

        suspend fun vault(): Vault = Vault.open(api.sync(), key, isNew = true)

        suspend fun add(content: ItemContent, folderID: String? = null, favorite: Boolean = false, needsCheck: Boolean = false) =
            vault().let { it.replacing(api.saveItem(it.saveRequest(content, null, folderID, favorite, needsCheck), null)).second }

        /** Adds a file the way a web vault does. Returns its ID. */
        suspend fun attach(itemID: String, name: String, content: ByteArray): String {
            val fileKey = randomBytes(64)
            val raw = JSON.parse(api.item(itemID))
            val itemKey = raw["key"]?.string?.let { VaultKey.decode(EncString.decrypt(it, key)) } ?: key
            val sealed = sealFile(content, VaultKey.decode(fileKey) as VaultKey.AesHmac)
            val entry = api.call("POST", "/api/ciphers/$itemID/attachment/v2", JSON.of(
                "key" to JSON.Text(EncString.encrypt(fileKey, SealedContent.BYTES, itemKey)),
                "fileName" to JSON.Text(EncString.encrypt(name.utf8, SealedContent.TEXT, itemKey)),
                "fileSize" to JSON.Num(sealed.size.toLong()), "adminRequest" to JSON.Bool(false),
            ).data).json
            val line = "file-boundary"
            val body = "--$line\r\nContent-Disposition: form-data; name=\"data\"; filename=\"file\"\r\n".utf8 +
                "Content-Type: application/octet-stream\r\n\r\n".utf8 + sealed + "\r\n--$line--\r\n".utf8
            val reply = transport(
                VaultAPI.request("POST", server.origin + "/api" + entry["url"]!!.string!!)
                    .header("Authorization", "Bearer ${api.session.accessToken}").body("multipart/form-data; boundary=$line", body),
            )
            assertTrue(reply.isSuccess, "Uploading: ${reply.status}")
            return entry["attachmentId"]!!.string!!
        }

        /** Turns on codes from an authenticator app and returns its key. */
        suspend fun useCodes(): String {
            val hash = JSON.Text(MasterKey(password, email, KDF.PBKDF2(600_000)).loginHash())
            val offered = api.call("POST", "/api/two-factor/get-authenticator", JSON.of("masterPasswordHash" to hash).data).json
            val secret = offered["authenticator"]!!["key"]!!.string!!
            api.call("PUT", "/api/two-factor/authenticator", JSON.of(
                "masterPasswordHash" to hash, "key" to JSON.Text(secret),
                "token" to JSON.Text(OneTimeCode.parse(secret)!!.code()),
                "userVerificationToken" to offered["userVerificationToken"]!!,
            ).data)
            return secret
        }
    }

    private fun login(name: String, username: String, password: String, vararg sites: String) = ItemContent(
        ItemKind.LOGIN, name, values = mapOf("username" to username, "password" to password), uris = sites.map { LoginURI(it) },
    )

    @Test fun aVaultFromSignInToTrash() = runBlocking {
        val person = Person("${UUID.randomUUID()}@example.test", "correct horse battery")
        register(person.email, person.password)

        val refused = runCatching { person.signIn().start("wrong") }.exceptionOrNull()
        assertTrue(refused is VaultError.Refused, "A wrong password: $refused")
        person.use(person.signIn().start(person.password))
        assertEquals(person.email, person.vault().email)
        assertTrue(person.api.revision() > 0)

        // Every kind the app makes comes back as it was written.
        for (kind in ItemKind.creatable) {
            val written = ItemContent(
                kind, "One ${kind.title()}", "Some notes", kind.fields.associate { it.id to if (it.id == "totp") "JBSWY3DPEHPK3PXP" else "1${it.id}" },
                fields = listOf(CustomField("Hidden one", "secret", CustomField.Kind.HIDDEN)),
            )
            val saved = runCatching { person.add(written) }
            if (kind == ItemKind.BANK_ACCOUNT && saved.exceptionOrNull() is VaultError.Refused) {
                println("The server does not know bank accounts: ${(saved.exceptionOrNull() as VaultError).text}")
                continue
            }
            val read = person.vault().items.single { it.id == saved.getOrThrow().id }.content!!
            assertEquals(written.name, read.name)
            assertEquals(written.notes, read.notes)
            assertEquals(written.values, read.values.filterValues(String::isNotEmpty), kind.name)
            assertEquals("secret", read.fields.single().value)
        }

        val made = person.add(login("Fern Mail", "ada", "first", "https://mail.example.test"))
        val before = person.vault()
        val old = before.items.single { it.id == made.id }
        val changed = before.saveRequest(old.content!!.with("password", "second"), old, null, false, false)
        person.api.saveItem(JSON.parse(changed).with("laterField", JSON.of("a" to JSON.Num(1))).data, old.id)
        // The same change once more comes from a version that is no longer the newest.
        // It takes a name it does not know, and says none that this app does not know: either would change what an edit sends.
        for (cipher in JSON.parse(person.api.sync())["ciphers"]!!.array!!) assertEquals(emptySet<String>(), Vault.unknownNames(cipher))
        val stale = runCatching { person.api.saveItem(changed, old.id) }.exceptionOrNull()
        assertEquals(VaultError.ChangedElsewhere, stale)
        val now = person.vault().items.single { it.id == made.id }
        assertEquals("second", now.content!!.password)
        assertEquals(listOf("first"), now.content.history.map { it.password })

        // A passkey stays as it was made, also after somebody edits the login.
        val passkey = Passkey(
            UUID.randomUUID().toString(), byteArrayOf(1, 2, 3, 4).base64URL, "mail.example.test", "Fern Mail", "cGVyc29u", "ada", "Ada",
            created = "2026-12-28T10:00:00.000Z",
        )
        suspend fun change(edit: ItemContent.() -> ItemContent) {
            val vault = person.vault()
            val item = vault.items.single { it.id == made.id }
            person.api.saveItem(vault.saveRequest(item.content!!.edit(), item, item.folderID, item.isFavorite, item.needsCheck), item.id)
        }
        change { adding(passkey) }
        change { with("username", "ada.l") }
        person.vault().items.single { it.id == made.id }.let {
            assertEquals("ada.l", it.content!!.username)
            assertEquals(listOf(passkey), it.passkeys("mail.example.test").map { kept -> kept.copy(source = null) })
        }

        // A file attaches, opens, stays with the login when it is edited, and can be removed.
        val content = randomBytes(70_000)
        val temp = File.createTempFile("attach-test", ".sealed")
        try {
            val withItem = person.vault()
            val target = withItem.items.single { it.id == made.id }
            val meta = withItem.sealAttachment(target, "Ticket ä.pdf", content.inputStream(), temp)
            val attachedAnswer = person.api.attachFile(made.id, meta, temp)
            val fileID = withItem.replacing(attachedAnswer).second.files.single().id
            change { with("username", "ada.m") }
            person.vault().let { vault ->
                val item = vault.items.single { it.id == made.id }
                assertEquals(listOf("Ticket ä.pdf"), item.files.map { it.name })
                assertEquals(fileID, item.files.single().id)
                assertArrayEquals(content, vault.open(item.files.single(), item, person.api.attachment(item.id, fileID)))
            }
            val removed = person.api.deleteAttachment(made.id, fileID)
            assertNotNull(removed)
            assertTrue(person.vault().items.single { it.id == made.id }.files.isEmpty())
        } finally {
            temp.delete()
        }

        suspend fun kept() = person.vault().items.single { it.id == made.id }
        person.api.archiveItem(made.id, true)
        assertTrue(kept().isArchived)
        change { copy(notes = "Changed in the archive") }
        assertTrue(kept().isArchived)
        person.api.archiveItem(made.id, false)
        assertFalse(kept().isArchived)

        // What a file to import holds comes back the same as new items.
        val file = VaultFile.read(fileOf(person.vault()).write())
        assertEquals(0, file.left)
        for (entry in file.entries) {
            val copy = person.add(entry.content, null, entry.favorite, entry.needsCheck)
            assertEquals(entry.content, person.vault().items.single { it.id == copy.id }.content!!.plain())
            person.api.deleteItemForever(copy.id)
        }

        val folderID = person.api.saveFolder(person.vault().folderRequest("Travel"), null)
        assertEquals(folderID, person.vault().folders.single().id)
        val folder = person.vault().folders.single()
        assertEquals("Travel", folder.name)
        person.api.placeItem(made.id, folder.id, true)
        person.vault().items.single { it.id == made.id }.let {
            assertEquals(folder.id, it.folderID)
            assertTrue(it.isFavorite)
        }
        person.api.deleteFolder(folder.id)
        assertTrue(person.vault().folders.isEmpty())

        person.api.trashItem(made.id)
        assertTrue(person.vault().items.single { it.id == made.id }.isDeleted)
        person.api.restoreItem(made.id)
        assertFalse(person.vault().items.single { it.id == made.id }.isDeleted)
        person.api.trashItem(made.id)
        person.api.deleteItemForever(made.id)
        assertTrue(person.vault().items.none { it.id == made.id })
    }

    @Test fun tokensAreRenewed() = runBlocking {
        val person = Person("${UUID.randomUUID()}@example.test", "correct horse battery")
        register(person.email, person.password, KDF.Argon2id(3, 64, 4))
        person.use(person.signIn().start(person.password))
        val first = person.api.session
        assertNotNull(first.refreshToken)
        val saved = ArrayList<Session>()
        val later = VaultAPI(first.copy(expires = Instant.EPOCH), transport) { saved.add(it) }
        assertTrue(later.revision() > 0)
        assertEquals(1, saved.size)
    }

    @Test fun aSecondStep() = runBlocking {
        val person = Person("${UUID.randomUUID()}@example.test", "correct horse battery")
        register(person.email, person.password)
        person.use(person.signIn().start(person.password))
        val secret = person.useCodes()
        val again = person.signIn()
        val asked = runCatching { again.start(person.password) }.exceptionOrNull()
        assertEquals(VaultError.NeedsCode(listOf(SecondFactor.AUTHENTICATOR)), asked)
        val wrong = runCatching { again.finish(SecondFactor.AUTHENTICATOR to "000000") }.exceptionOrNull()
        assertTrue(wrong is VaultError.Refused, "A wrong code: $wrong")
        // A server may take each code only once, and the one of this half minute turned the second step on.
        person.use(again.finish(SecondFactor.AUTHENTICATOR to OneTimeCode.parse(secret)!!.code(Instant.now().plusSeconds(30))))
        assertEquals(person.email, person.vault().email)
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "VAULT_TEST_NOTES", matches = ".+")
    fun fillForTheWalkthrough() = runBlocking {
        val walker = Person("walker@example.test", "correct horse battery")
        register(walker.email, walker.password)
        walker.use(walker.signIn().start(walker.password))
        walker.api.saveFolder(walker.vault().folderRequest("Travel"), null)
        val travel = walker.vault().folders.single().id
        walker.add(
            login("Fern Mail", "ada@fernmail.test", "Quiet-Harbour-52", "https://fernmail.test").with("totp", "JBSWY3DPEHPK3PXP"),
            favorite = true,
        )
        val rail = walker.add(login("Harbour Rail", "ada.l", "ticket-Lantern-7", "https://rail.example.test"), travel)
        walker.attach(rail.id, "Season-ticket.txt", "Coach 7, seat 52".utf8)
        walker.add(login("Test Form", "form-person", "form-Secret-1", "androidapp://org.kysecurity.vault.dev.test"))
        walker.add(login("Web Form", "web-person", "web-Secret-1", "https://form.example.test"))
        walker.add(login("Locked Drawer", "ada", "drawer-Secret-1", "https://drawer.example.test"), needsCheck = true)
        walker.add(ItemContent(
            ItemKind.CARD, "Everyday card",
            values = mapOf("cardholderName" to "Ada Example", "number" to "4111111111111111", "expMonth" to "4", "expYear" to "2031", "code" to "123"),
        ))
        walker.add(ItemContent(ItemKind.SECURE_NOTE, "Bicycle lock", "Left, right, left"))

        val second = Person("second@example.test", "correct horse battery")
        register(second.email, second.password)
        second.use(second.signIn().start(second.password))
        second.add(login("Only Item", "sam", "only-Secret-1", "https://only.example.test"))
        File(System.getenv("VAULT_TEST_NOTES")).writeText(second.useCodes())
    }

    private fun ItemKind.title() = name.lowercase()
}
