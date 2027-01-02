package org.kysecurity.vault

import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URLDecoder
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.kysecurity.vault.account.HTTPReply
import org.kysecurity.vault.account.HTTPRequest
import org.kysecurity.vault.account.KnownStretching
import org.kysecurity.vault.account.PasswordSignIn
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.SecondFactor
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.StoredKey
import org.kysecurity.vault.account.Stretching
import org.kysecurity.vault.account.VaultAPI
import org.kysecurity.vault.account.VaultCache
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.MasterKey
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.JSON

private const val TOKEN = "/identity/connect/token"

private fun tokens(access: String, expires: Long, refresh: String? = null): JSON =
    JSON.of("access_token" to JSON.Text(access), "expires_in" to JSON.Num(expires), "refresh_token" to JSON.optional(refresh))

private val HTTPRequest.form: Map<String, String> get() = body!!.decodeToString().split('&').associate {
    it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8)
}

class AccountTests {
    @Test fun addresses() {
        assertEquals("https://vault.example.org", ServerAddress.typed(" Vault.Example.org/ ")?.origin)
        assertEquals("https://example.org:8443/vault", ServerAddress.typed("https://example.org:8443/vault/")?.origin)
        for (bad in listOf("", "http://example.org", "https://me@example.org", "ftp://example.org", "https://a.org/../b", "https://",
            "https://a.org/%2e%2e/b", "a.org\\b")) assertNull(ServerAddress.typed(bad), bad)
    }

    @Test fun manyRequestsRefreshOnceAndSaveFirst() = runBlocking {
        val saved = ArrayList<Session>()
        val server = FakeServer { request, _ ->
            when {
                request.path == TOKEN -> reply(200, tokens("new", 7200, "next"))
                request.headers["Authorization"] != "Bearer new" -> reply(401)
                else -> { assertEquals("new", saved.last().accessToken); HTTPReply(200, "42".utf8) }
            }
        }
        val api = VaultAPI(session(), server.transport) { saved.add(it) }
        assertEquals(List(8) { 42L }, List(8) { async(Dispatchers.Default) { api.revision() } }.awaitAll())
        assertEquals(1, server.count(TOKEN))
        assertEquals(listOf("next"), saved.map { it.refreshToken })
    }

    /** The contract with the server: which answers mean that this phone was removed. */
    @Test fun onlyTwoAnswersMeanRemoved() {
        val cases = Vectors.load("device-status")["cases"]!!.array!!
        assertTrue(cases.size > 3)
        for (entry in cases) {
            val server = FakeServer { request, _ ->
                if (request.path == "/api/accounts/revision-date") return@FakeServer HTTPReply(200, "1".utf8)
                val part = entry[if (request.path == TOKEN) "refresh" else "device_status"]
                val status = part?.get("status")?.int ?: 500
                if (status == 200) reply(200, tokens("new", 7200)) else reply(status, part?.get("body") ?: JSON.of())
            }
            val api = VaultAPI(session(expires = Instant.EPOCH), server.transport) {}
            val error = runCatching { runBlocking { api.revision() } }.exceptionOrNull()
            assertEquals(entry["erase"]?.bool, error == VaultError.DeviceRemoved, entry["name"]?.string)
        }
    }

    @Test fun anEndedSignInWithoutRefreshAsksAgain() {
        val api = VaultAPI(session(refresh = null), FakeServer { _, _ -> reply(401) }.transport) {}
        refuses(VaultError.SignInAgain) { api.sync() }
        refuses(VaultError.NotAVault) { api.trashItem("../accounts") }
    }

    @Test fun passwordSignInWithASecondStep() = runBlocking {
        val vectors = Vectors.load("v1")
        val password = vectors["password"]!!.string!!
        val sealed = vectors["masters"]!!.array!![0]["key"]!!
        val hash = MasterKey(password, "v@example.test", KDF.PBKDF2(600_000)).loginHash()
        val server = FakeServer { request, _ ->
            if (request.path.endsWith("prelogin")) {
                return@FakeServer reply(200, JSON.of("kdf" to JSON.Num(0), "kdfIterations" to JSON.Num(600_000)))
            }
            assertFalse("horse" in request.body!!.decodeToString())
            val form = request.form
            when {
                form["password"] != hash ->
                    reply(400, JSON.of("errorModel" to JSON.of("message" to JSON.Text("Username or password is incorrect."))))
                form["two_factor_token"] != "123456" ->
                    reply(400, JSON.of("error" to JSON.Text("invalid_grant"), "TwoFactorProviders2" to JSON.of("0" to JSON.Null, "7" to JSON.Null)))
                else -> reply(200, tokens("t", 60, "r").with("Key", sealed))
            }
        }
        val phone = PhoneInfo("d", "Phone")
        val address = ServerAddress.typed("vault.example.test")!!
        refuses(VaultError.Refused("Username or password is incorrect.")) {
            PasswordSignIn(address, "v@example.test", phone, transport = server.transport).start("x")
        }
        val signIn = PasswordSignIn(address, " V@Example.test ", phone, transport = server.transport)
        refuses(VaultError.Unfinished) { signIn.finish(null) }
        refuses(VaultError.NeedsCode(listOf(SecondFactor.AUTHENTICATOR))) { signIn.start(password) }
        val (session, opened) = signIn.finish(SecondFactor.AUTHENTICATOR to "123 456")
        assertEquals(Vectors.userKey(vectors), opened)
        assertEquals("r" to "v@example.test", session.refreshToken to session.email)
        assertEquals("Session(redacted)", session.toString())
        assertEquals(session.copy(expires = Instant.EPOCH), Session.decode(session.encode())!!.copy(expires = Instant.EPOCH))
    }

    @Test fun sessionsSurviveTheRoundTrip() {
        val session = session(expires = Instant.ofEpochSecond(5))
        for (one in listOf(session, session.copy(refreshToken = null, userID = "u", isKrotri = true, stretching = Stretching(KDF.Argon2id(3, 64, 4), "s")))) {
            assertEquals(one, Session.decode(one.encode()))
        }
        assertNull(Session.decode("{}".utf8))
    }

    /** After a lost answer the same token is sent once more at once, while the server still repeats its answer. */
    @Test fun aLostRefreshAnswerIsAskedForAgain() {
        val server = FakeServer { request, count ->
            if (request.path != TOKEN) return@FakeServer HTTPReply(200, "1".utf8)
            assertEquals("old-refresh", request.form["refresh_token"])
            if (count == 1) throw VaultError.Unreachable
            reply(200, tokens("new", 7200, "next"))
        }
        val saved = ArrayList<Session>()
        val api = VaultAPI(session(expires = Instant.EPOCH), server.transport) { saved.add(it) }
        assertEquals(1, runBlocking { api.revision() })
        assertEquals(listOf("next"), saved.map { it.refreshToken })

        val gone = FakeServer { _, _ -> throw VaultError.Unreachable }
        val offline = VaultAPI(session(expires = Instant.EPOCH), gone.transport) { saved.add(it) }
        refuses(VaultError.Unreachable) { offline.revision() }
        assertEquals(2 to 1, gone.requests.size to saved.size)
    }

    private class Case(val before: KDF, val now: KDF, val salt: String?, val passes: Boolean)

    @Test fun weakerSettingsThanBeforeGetNothing() {
        fun pbkdf2(iterations: Int) = KDF.PBKDF2(iterations)
        val argon = KDF.Argon2id(3, 64, 4)
        for (case in listOf(
            Case(pbkdf2(600_000), pbkdf2(100_000), null, false),
            Case(pbkdf2(100_000), pbkdf2(100_000), null, true),
            Case(pbkdf2(100_000), pbkdf2(100_000), "a@example.test", true),
            Case(pbkdf2(100_000), pbkdf2(100_000), "other", false),
            Case(pbkdf2(100_000), pbkdf2(100_001), null, true),
            Case(pbkdf2(600_000), argon, null, true),
            Case(pbkdf2(600_000), KDF.Argon2id(2, 15, 1), null, false),
            Case(argon, KDF.Argon2id(6, 32, 4), null, true),
            Case(argon, KDF.Argon2id(2, 64, 4), null, false),
            Case(argon, pbkdf2(10_000_000), null, false),
        )) {
            val server = FakeServer { request, _ ->
                if (!request.path.endsWith("prelogin")) return@FakeServer reply(400)
                val answer = when (val now = case.now) {
                    is KDF.PBKDF2 -> JSON.of("kdf" to JSON.Num(0), "kdfIterations" to JSON.Num(now.iterations.toLong()))
                    is KDF.Argon2id -> JSON.of("kdf" to JSON.Num(1), "kdfIterations" to JSON.Num(now.iterations.toLong()),
                        "kdfMemory" to JSON.Num(now.memoryMiB.toLong()), "kdfParallelism" to JSON.Num(now.parallelism.toLong()))
                }
                reply(200, answer.with("salt", JSON.optional(case.salt)))
            }
            val earlier = session().copy(stretching = Stretching(case.before, "a@example.test"))
            // The sign-in before may be lost. What is remembered beside it says the same.
            val known = KnownStretching.decode(KnownStretching.of(earlier)!!.encode())
            for ((session, kept) in listOf(earlier to null, null to known)) {
                val asked = server.requests.size
                val signIn = PasswordSignIn(earlier.server, "A@example.test", PhoneInfo("d", "p"), session, kept, server.transport)
                val error = runCatching { runBlocking { signIn.start("x") } }.exceptionOrNull()
                assertEquals(!case.passes, error == VaultError.WeakerKDF, "${case.before} ${case.now}")
                assertEquals(if (case.passes) 2 else 1, server.requests.size - asked)
            }
            // Another account's settings are its own.
            val other = PasswordSignIn(earlier.server, "b@example.test", PhoneInfo("d", "p"), null, known, server.transport)
            assertFalse(runCatching { runBlocking { other.start("x") } }.exceptionOrNull() == VaultError.WeakerKDF)
            assertFalse("example" in known!!.encode().decodeToString())
        }
        assertNull(KnownStretching.of(session()))
    }

    @Test fun anEditMustKnowTheServersVersion() {
        val id = UUID.randomUUID().toString()
        val body = JSON.of("lastKnownRevisionDate" to JSON.Text("2026-12-01T10:00:00.1Z")).data
        for ((current, passes) in listOf("2026-12-01T10:00:00.1Z" to true, "2026-12-01T10:00:00.9Z" to false, null to false)) {
            val server = FakeServer { _, _ -> reply(200, JSON.of("revisionDate" to JSON.optional(current)), Instant.now()) }
            val api = VaultAPI(session(), server.transport) {}
            if (passes) runBlocking { api.saveItem(body, id) } else refuses(VaultError.ChangedElsewhere) { api.saveItem(body, id) }
            assertEquals(if (passes) listOf("GET", "PUT") else listOf("GET"), server.requests.map { it.method })
        }
    }

    /** The server itself takes a version up to a second old for the newest one. */
    @Test fun anEditOfAVeryNewVersionWaits() {
        val id = UUID.randomUUID().toString()
        val made = Instant.now().toString()
        val body = JSON.of("lastKnownRevisionDate" to JSON.Text(made)).data
        for (isChanged in listOf(false, true)) {
            val server = FakeServer { _, count ->
                reply(200, JSON.of("revisionDate" to JSON.Text(if (isChanged && count > 1) made.replace("Z", "1Z") else made)), Instant.parse(made))
            }
            val api = VaultAPI(session(), server.transport) {}
            if (isChanged) refuses(VaultError.ChangedElsewhere) { api.saveItem(body, id) } else runBlocking { api.saveItem(body, id) }
            assertEquals(if (isChanged) listOf("GET", "GET") else listOf("GET", "GET", "PUT"), server.requests.map { it.method })
        }
    }

    /** The token goes to the person's server only, and a file never comes over an open line. */
    @Test fun filesComeFromWhereTheServerSays() {
        val id = UUID.randomUUID().toString()
        fun ask(link: String): List<HTTPRequest> {
            val server = FakeServer { _, count -> if (count == 1) reply(200, JSON.of("url" to JSON.Text(link))) else HTTPReply(200, "file".utf8) }
            val api = VaultAPI(session(), server.transport) {}
            assertEquals("file", runBlocking { api.attachment(id, "abc123") }.decodeToString())
            return server.requests.toList()
        }
        ask("http://inner.test:8080/attachments/$id/abc123?token=x").let {
            assertEquals("https://vault.example.test/attachments/$id/abc123?token=x", it[1].url)
            assertTrue(it[1].headers.keys.none { name -> name.equals("Authorization", ignoreCase = true) })
        }
        ask("https://files.example.test/one?sig=y").let {
            assertEquals("https://files.example.test/one?sig=y", it[1].url)
            assertTrue(it[1].headers.keys.none { name -> name.equals("Authorization", ignoreCase = true) })
        }
        for (link in listOf("http://files.example.test/one", "file:///etc/hosts", "nothing")) {
            val server = FakeServer { _, _ -> reply(200, JSON.of("url" to JSON.Text(link))) }
            refuses(VaultError.NotAVault) { VaultAPI(session(), server.transport) {}.attachment(id, "abc123") }
            assertEquals(1, server.requests.size)
        }
        refuses(VaultError.NotAVault) { VaultAPI(session(), FakeServer { _, _ -> reply(200) }.transport) {}.attachment(id, "../x") }
    }

    @Test fun attachingAndRemovingFiles(@TempDir dir: Path) = runBlocking {
        val id = UUID.randomUUID().toString()
        val sealed = File(dir.toFile(), "f.sealed").apply { writeBytes(byteArrayOf(2, 1, 2, 3, 4)) }
        val meta = JSON.of("key" to JSON.Text("2.a|b|c"), "fileName" to JSON.Text("2.a|b|c"), "fileSize" to JSON.Num(5)).data
        val cipher = JSON.of("id" to JSON.Text(id))

        // Direct upload (fileUploadType = 0) sends multipart with token and returns cipherResponse.
        var uploaded = ByteArray(0)
        val direct = FakeServer { request, _ ->
            when {
                request.path == "/api/ciphers/$id/attachment/v2" -> reply(200, JSON.of(
                    "attachmentId" to JSON.Text("att1"), "fileUploadType" to JSON.Num(0),
                    "url" to JSON.Text("/ciphers/$id/attachment/att1"), "cipherResponse" to cipher,
                ))
                request.path == "/api/ciphers/$id/attachment/att1" && request.method == "POST" -> {
                    uploaded = ByteArrayOutputStream().also { request.stream!!.write(it) }.toByteArray()
                    assertTrue(request.headers["Authorization"] == "Bearer old")
                    assertTrue(request.headers["Content-Type"]!!.startsWith("multipart/form-data; boundary="))
                    reply(200)
                }
                else -> reply(404)
            }
        }
        assertEquals(id, JSON.parse(VaultAPI(session(), direct.transport) {}.attachFile(id, meta, sealed))["id"]?.string)
        assertTrue(uploaded.decodeToString().contains("name=\"data\"; filename=\"file\""))

        // Cloud presigned upload (fileUploadType = 1) PUTs without Authorization.
        var presignedBytes = ByteArray(0)
        val cloud = FakeServer { request, _ ->
            when {
                request.path == "/api/ciphers/$id/attachment/v2" -> reply(200, JSON.of(
                    "attachmentId" to JSON.Text("att2"), "fileUploadType" to JSON.Num(1),
                    "url" to JSON.Text("https://blob.example.test/put?sig=1"), "cipherResponse" to cipher,
                ))
                request.url == "https://blob.example.test/put?sig=1" && request.method == "PUT" -> {
                    assertTrue(request.headers.keys.none { it.equals("Authorization", ignoreCase = true) })
                    assertEquals("BlockBlob", request.headers["x-ms-blob-type"])
                    presignedBytes = ByteArrayOutputStream().also { request.stream!!.write(it) }.toByteArray()
                    reply(201)
                }
                else -> reply(404)
            }
        }
        VaultAPI(session(), cloud.transport) {}.attachFile(id, meta, sealed)
        assertTrue(presignedBytes.contentEquals(sealed.readBytes()))

        // Upload failure cleans up the pending record with DELETE.
        val failing = FakeServer { request, _ ->
            when {
                request.path == "/api/ciphers/$id/attachment/v2" -> reply(200, JSON.of(
                    "attachmentId" to JSON.Text("att3"), "fileUploadType" to JSON.Num(0),
                    "url" to JSON.Text("/ciphers/$id/attachment/att3"),
                ))
                request.method == "POST" -> reply(500)
                request.method == "DELETE" && request.path == "/api/ciphers/$id/attachment/att3" -> reply(200, JSON.of("cipher" to cipher))
                else -> reply(404)
            }
        }
        refuses(VaultError.Busy) { VaultAPI(session(), failing.transport) {}.attachFile(id, meta, sealed) }
        assertEquals(listOf("POST", "POST", "DELETE"), failing.requests.map { it.method })

        // Foreign or unsafe upload URLs are refused and cleaned up without sending bytes.
        for ((type, badUrl) in listOf(
            0 to "https://evil.example/ciphers/$id/attachment/att4",
            0 to "/ciphers/$id/attachment/other",
            1 to "http://blob.example.test/put",
            9 to "https://blob.example.test/put",
        )) {
            val bad = FakeServer { request, _ ->
                if (request.path.endsWith("/attachment/v2")) reply(200, JSON.of(
                    "attachmentId" to JSON.Text("att4"), "fileUploadType" to JSON.Num(type.toLong()), "url" to JSON.Text(badUrl),
                )) else reply(200)
            }
            refuses(VaultError.NotAVault) { VaultAPI(session(), bad.transport) {}.attachFile(id, meta, sealed) }
            assertEquals(listOf("POST", "DELETE"), bad.requests.map { it.method })
        }

        // Delete returns the updated cipher when provided, or null on an empty 200, and rejects bad IDs.
        val del = FakeServer { request, count ->
            assertEquals("DELETE", request.method)
            if (count == 1) reply(200, JSON.of("cipher" to cipher)) else HTTPReply(200, ByteArray(0))
        }
        val api = VaultAPI(session(), del.transport) {}
        assertEquals(id, JSON.parse(api.deleteAttachment(id, "att1")!!)["id"]?.string)
        assertNull(api.deleteAttachment(id, "att1"))
        refuses(VaultError.NotAVault) { api.deleteAttachment(id, "../bad") }
    }

    @Test fun wordsOfAServerStayOutOfErrors() {
        val error = VaultError.Refused("secret words")
        assertEquals("secret words", error.text)
        assertFalse(error.toString().contains("secret"))
        assertFalse(error.message.orEmpty().contains("secret"))
    }

    @Test fun onlyTheSamePersonsVaultIsTaken() = runBlocking {
        val saved = ArrayList<Session>()
        val api = VaultAPI(session().copy(email = ""), FakeServer { _, _ -> reply(200) }.transport) { saved.add(it) }
        api.claim("one", "a@b.test")
        api.claim("one", "changed@b.test")
        assertEquals(listOf("a@b.test"), saved.map { it.email })
        refuses(VaultError.OtherAccount) { api.claim("two", "a@b.test") }
    }

    @Test fun offlineCopy(@TempDir directory: Path) {
        val key = StoredKey(randomKey())
        val cache = VaultCache(directory.toFile())
        assertNull(cache.load(key))
        assertNull(cache.keyID())
        val content = VaultCache.Content("secret folder".utf8, 7, Instant.ofEpochMilli(9))
        cache.save(content, key)
        val read = cache.load(key)!!
        assertTrue(read.sync.contentEquals(content.sync))
        assertEquals(content.revision to content.date, read.revision to read.date)
        assertEquals(key.id, cache.keyID())
        assertNull(cache.load(StoredKey(randomKey(), key.id)))
        assertNull(cache.load(StoredKey(key.key)))
        val file = File(directory.toFile(), "vault.sealed")
        assertFalse("secret folder" in file.readBytes().toString(Charsets.ISO_8859_1))
        file.writeBytes(file.readBytes().also { it[20] = (it[20] + 1).toByte() })
        assertNull(cache.load(key))
        cache.erase()
        assertEquals(0L, Files.list(directory).use { it.count() })
    }
}
