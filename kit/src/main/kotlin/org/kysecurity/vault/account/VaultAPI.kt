package org.kysecurity.vault.account

import java.io.File
import java.net.URI
import java.time.Instant
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.kysecurity.vault.crypto.hex
import org.kysecurity.vault.crypto.randomBytes
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.VaultAttachment
import org.kysecurity.vault.model.vaultDate

/**
 * The calls to one vault server for one sign-in. [save] keeps changed tokens before they are used: the server may
 * already have forgotten the old ones.
 */
class VaultAPI(session: Session, private val transport: Transport, private val save: (Session) -> Unit) {
    @Volatile
    var session: Session = session
        private set

    private val lock = Mutex()
    private var refreshing: Deferred<Result<Unit>>? = null

    /** A refresh outlives the screen that asked for it: giving it up halfway could lose the only tokens. */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** Notes whose vault the first sync brought. Later ones must be the same person's. */
    suspend fun claim(userID: String, email: String) = lock.withLock {
        val known = session.userID
        if (known != null) {
            if (known != userID) throw VaultError.OtherAccount
            return@withLock
        }
        val named = session.copy(userID = userID, email = session.email.ifEmpty { email })
        save(named)
        session = named
    }

    // The vault

    /** Changes whenever anything in the account does. */
    suspend fun revision(): Long =
        call("GET", "/api/accounts/revision-date").body.decodeToString().trim().toLongOrNull() ?: throw VaultError.NotAVault

    suspend fun sync(): ByteArray = call("GET", "/api/sync?excludeDomains=true").body

    /** Saves a new item ([id] null) or a change. The answer is the item as the server keeps it. */
    suspend fun saveItem(body: ByteArray, id: String?): ByteArray {
        if (id == null) return call("POST", "/api/ciphers", body).body
        val path = "/api/ciphers/${checked(id)}"
        val known = JSON.parse(body)["lastKnownRevisionDate"]?.string?.let(::vaultDate) ?: throw VaultError.ChangedElsewhere
        // Servers let a save from a version up to a second older pass. So this one asks for the very same version, once it
        // is old enough: whoever changes it after that answer makes one the server itself no longer takes for this one.
        val answered = isStillCurrent(path, body)
        if (answered == null || answered < known.plusSeconds(SETTLED)) {
            delay(SETTLED * 1000)
            isStillCurrent(path, body)
        }
        return call("PUT", path, body).body
    }

    /** When the server said so. */
    private suspend fun isStillCurrent(path: String, body: ByteArray): Instant? {
        val reply = call("GET", path)
        val current = reply.json["revisionDate"]?.string
        if (current == null || JSON.parse(body)["lastKnownRevisionDate"]?.string != current) throw VaultError.ChangedElsewhere
        return reply.date
    }

    /** The item as the server has it now. */
    suspend fun item(id: String): ByteArray = call("GET", "/api/ciphers/${checked(id)}").body

    /** A file of an item, still encrypted. */
    suspend fun attachment(itemID: String, id: String): ByteArray {
        if (!FILE_FORM.matches(id)) throw VaultError.NotAVault
        val link = call("GET", "/api/ciphers/${checked(itemID)}/attachment/$id").json["url"]?.string
        val url = link?.let { runCatching { URI(it) }.getOrNull() } ?: throw VaultError.NotAVault
        // A server that keeps the files itself may know itself by another name than this phone does. Any other place gets
        // no token: the link alone opens the file there.
        val place = if (url.rawPath.orEmpty().startsWith("/attachments/")) {
            session.server.origin + url.rawPath + url.rawQuery?.let { "?$it" }.orEmpty()
        } else if (url.scheme.equals("https", ignoreCase = true)) link else throw VaultError.NotAVault
        val reply = transport(HTTPRequest("GET", place, timeoutSeconds = 600, maxReply = VaultAttachment.SIZE_LIMIT, isSealed = true))
        return if (reply.isSuccess) reply.body else throw if (reply.status >= 500 || reply.status == 429) VaultError.Busy
            else VaultError.Refused("The server did not hand over this file.")
    }

    /**
     * Attaches an already-encrypted file [sealed] to [itemID] using [metadata] from [org.kysecurity.vault.model.Vault.sealAttachment].
     * Returns the updated item JSON as the server keeps it. If the file upload fails after the server created the record,
     * removes the unfinished record so no empty file stays behind.
     */
    suspend fun attachFile(itemID: String, metadata: ByteArray, sealed: File): ByteArray {
        val cid = checked(itemID)
        val entry = call("POST", "/api/ciphers/$cid/attachment/v2", metadata).json
        val attachmentID = entry["attachmentId"]?.string?.takeIf(FILE_FORM::matches) ?: throw VaultError.NotAVault
        val rawUrl = entry["url"]?.string ?: throw VaultError.NotAVault
        val uploadType = entry["fileUploadType"]?.int ?: 0
        try {
            when (uploadType) {
                0 -> uploadDirect(cid, attachmentID, rawUrl, sealed)
                1 -> uploadPresigned(rawUrl, sealed)
                else -> throw VaultError.NotAVault
            }
        } catch (error: Exception) {
            withContext(NonCancellable) { runCatching { deleteAttachment(cid, attachmentID) } }
            throw error
        }
        return entry["cipherResponse"]?.data ?: item(cid)
    }

    private suspend fun uploadDirect(cid: String, attachmentID: String, rawUrl: String, sealed: File) {
        val parsed = runCatching { URI(rawUrl) }.getOrNull() ?: throw VaultError.NotAVault
        if (parsed.scheme != null || parsed.host != null || parsed.rawFragment != null) throw VaultError.NotAVault
        val expected = "/ciphers/$cid/attachment/$attachmentID"
        val path = when (parsed.rawPath) {
            expected -> "/api$expected"
            "/api$expected" -> "/api$expected"
            else -> throw VaultError.NotAVault
        } + parsed.rawQuery?.let { "?$it" }.orEmpty()
        val boundary = "vault-" + randomBytes(16).hex
        val head = "--$boundary\r\nContent-Disposition: form-data; name=\"data\"; filename=\"file\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8
        val tail = "\r\n--$boundary--\r\n".utf8
        val stream = StreamBody(head.size + sealed.length() + tail.size) { out ->
            out.write(head)
            sealed.inputStream().use { it.copyTo(out) }
            out.write(tail)
        }
        val contentType = "multipart/form-data; boundary=$boundary"
        if (session.expires < Instant.now().plusSeconds(60)) refresh(session.accessToken)
        val token = session.accessToken
        fun build(bearer: String) = request("POST", session.server.origin + path)
            .header("Authorization", "Bearer $bearer").body(contentType, stream).timeout(600)
        var reply = transport(build(token))
        if (reply.status == 401) {
            refresh(token)
            reply = transport(build(session.accessToken))
        }
        if (!reply.isSuccess) throw when {
            reply.status == 401 -> VaultError.SignInAgain
            reply.status == 429 || reply.status >= 500 -> VaultError.Busy
            else -> VaultError.Refused(reply.message ?: "The server did not accept this file.")
        }
    }

    private suspend fun uploadPresigned(rawUrl: String, sealed: File) {
        val parsed = runCatching { URI(rawUrl) }.getOrNull() ?: throw VaultError.NotAVault
        if (!parsed.scheme.equals("https", ignoreCase = true) || parsed.host.isNullOrEmpty()) throw VaultError.NotAVault
        val stream = StreamBody(sealed.length()) { out -> sealed.inputStream().use { it.copyTo(out) } }
        val reply = transport(
            HTTPRequest("PUT", rawUrl, mapOf("x-ms-blob-type" to "BlockBlob"), timeoutSeconds = 600)
                .body("application/octet-stream", stream),
        )
        if (!reply.isSuccess) throw when {
            reply.status == 429 || reply.status >= 500 -> VaultError.Busy
            else -> VaultError.Refused("The server did not accept this file.")
        }
    }

    /** Removes an attached file from [itemID]. Returns the updated item JSON when the server sends it. */
    suspend fun deleteAttachment(itemID: String, id: String): ByteArray? {
        if (!FILE_FORM.matches(id)) throw VaultError.NotAVault
        val reply = call("DELETE", "/api/ciphers/${checked(itemID)}/attachment/$id")
        return reply.json["cipher"]?.data
    }

    /** The folder and the star are the person's own, so they change without the right to edit. */
    suspend fun placeItem(id: String, folderID: String?, favorite: Boolean): ByteArray = call(
        "PUT", "/api/ciphers/${checked(id)}/partial",
        JSON.of("folderId" to JSON.optional(folderID), "favorite" to JSON.Bool(favorite)).data,
    ).body

    suspend fun trashItem(id: String) { call("PUT", "/api/ciphers/${checked(id)}/delete") }

    suspend fun restoreItem(id: String) { call("PUT", "/api/ciphers/${checked(id)}/restore") }

    /** Puts an item into the archive or takes it out. The answer is the item. */
    suspend fun archiveItem(id: String, isArchived: Boolean): ByteArray =
        call("PUT", "/api/ciphers/${checked(id)}/" + if (isArchived) "archive" else "unarchive").body

    suspend fun deleteItemForever(id: String) { call("DELETE", "/api/ciphers/${checked(id)}") }

    /** Returns the folder's ID. */
    suspend fun saveFolder(body: ByteArray, id: String?): String {
        val reply = if (id == null) call("POST", "/api/folders", body) else call("PUT", "/api/folders/${checked(id)}", body)
        return reply.json["id"]?.string ?: throw VaultError.NotAVault
    }

    suspend fun deleteFolder(id: String) { call("DELETE", "/api/folders/${checked(id)}") }

    // Requests

    internal suspend fun call(method: String, path: String, body: ByteArray? = null): HTTPReply {
        if (session.expires < Instant.now().plusSeconds(60)) refresh(session.accessToken)
        val token = session.accessToken
        var reply = transport(request(method, path, body, token))
        if (reply.status == 401) {
            refresh(token)
            reply = transport(request(method, path, body, session.accessToken))
        }
        return when {
            reply.isSuccess -> reply
            reply.status == 401 -> throw VaultError.SignInAgain
            reply.status == 429 || reply.status >= 500 -> throw VaultError.Busy
            else -> throw VaultError.Refused(reply.message ?: "The server refused this.")
        }
    }

    private fun request(method: String, path: String, body: ByteArray?, token: String): HTTPRequest {
        val request = request(method, session.server.origin + path).header("Authorization", "Bearer $token")
        return if (body == null) request else request.body("application/json", body)
    }

    // Tokens

    /** Waits for a refresh already on its way instead of starting another. */
    private suspend fun refresh(token: String) {
        val task = lock.withLock {
            if (session.accessToken != token) return
            refreshing ?: scope.async {
                val result = runCatching { takeFreshTokens() }
                lock.withLock { refreshing = null }
                result
            }.also { refreshing = it }
        }
        task.await().getOrThrow()
    }

    private suspend fun takeFreshTokens() {
        val old = session.refreshToken ?: throw VaultError.SignInAgain
        val request = form(
            session.server.origin + "/identity/connect/token",
            listOf("grant_type" to "refresh_token", "client_id" to "mobile", "refresh_token" to old),
        ).timeout(10)
        val reply = try {
            transport(request)
        } catch (_: VaultError.Unreachable) {
            // The answer may have been lost after the server changed the token. It gives the same answer again for half
            // a minute, so ask once more now. Later the old token may be refused, which ends the sign-in, nothing else.
            transport(request)
        }
        if (reply.isSuccess) {
            val fresh = lock.withLock { session.takingTokens(reply.json).let { it.copy(refreshToken = it.refreshToken ?: old) } }
            save(fresh)
            session = fresh
            return
        }
        if (reply.status != 400 && reply.status != 401) throw VaultError.Busy
        if (reply.status == 400 && saysRemoved(reply) && deviceStatusSaysRemoved(old)) throw VaultError.DeviceRemoved
        throw VaultError.SignInAgain
    }

    /** One answer alone is not enough to say so: a second address of the server has to say the same. */
    private suspend fun deviceStatusSaysRemoved(token: String): Boolean {
        val request = request("POST", session.server.origin + "/api/tenancy/device-status")
            .body("application/json", JSON.of("refresh_token" to JSON.Text(token)).data)
        val reply = try { transport(request) } catch (_: VaultError) { return false }
        return reply.status == 401 && saysRemoved(reply)
    }

    private fun saysRemoved(reply: HTTPReply): Boolean {
        val fields = (reply.json as? JSON.Obj)?.fields ?: return false
        return fields["error"] == JSON.Text("invalid_grant") && fields["ky_error"] == JSON.Text("device_revoked")
    }

    internal companion object {
        /** Android. */
        const val DEVICE_TYPE = 0

        /** An ID comes from the server and becomes part of an address. */
        fun checked(id: String): String =
            if (UUID_FORM.matches(id)) id else throw VaultError.NotAVault

        /** Seconds after which two versions can't be mistaken for each other, when both dates are cut to whole seconds. */
        private const val SETTLED = 2L

        private val FILE_FORM = Regex("[0-9A-Za-z-]{1,64}")
        private val UUID_FORM = Regex("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")

        fun isUUID(text: String): Boolean = UUID_FORM.matches(text) && UUID.fromString(text).toString() == text

        fun request(method: String, url: String) = HTTPRequest(method, url, mapOf(
            "Accept" to "application/json",
            // Servers use these to tell what a client can read. The version is the format's, not this app's.
            "Bitwarden-Client-Name" to "mobile", "Bitwarden-Client-Version" to "2026.10.1",
            "Device-Type" to DEVICE_TYPE.toString(),
        ))

        fun form(url: String, fields: List<Pair<String, String>>): HTTPRequest = request("POST", url).body(
            "application/x-www-form-urlencoded", fields.joinToString("&") { it.first + "=" + escaped(it.second) }.utf8,
        )

        private fun escaped(text: String): String = buildString {
            for (byte in text.utf8) {
                val char = (byte.toInt() and 0xff).toChar()
                if (char in 'a'..'z' || char in 'A'..'Z' || char in '0'..'9' || char in "-._~") append(char)
                else append("%%%02X".format(char.code))
            }
        }
    }
}
