package org.kysecurity.vault.account

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.MasterKey
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.model.JSON

/**
 * Signing in with a master password. Keeps the stretched password between the first try and the second step, so it is
 * typed and stretched once. The password itself is never sent. [earlier] is the sign-in this one renews, and [known]
 * what this phone remembers even without it.
 */
class PasswordSignIn(
    private val server: ServerAddress, email: String, private val phone: PhoneInfo, earlier: Session? = null,
    known: KnownStretching? = null, private val transport: Transport,
) {
    private val email = email.trim().lowercase()
    private val known = listOfNotNull(earlier?.let(KnownStretching::of), known)
    @Volatile private var master: Pair<MasterKey, Stretching>? = null

    /** The first try. Throws [VaultError.NeedsCode] when the account wants a code: then call [finish]. */
    suspend fun start(password: String): Pair<Session, VaultKey> {
        val stretching = prelogin()
        if (!stretching.kdf.isAcceptable) throw VaultError.WeakKDF
        // Checked before anything made from the password leaves the phone: weaker settings would make it easy to guess.
        if (known.any { !it.allows(server, email, stretching) }) throw VaultError.WeakerKDF
        master = withContext(Dispatchers.Default) { MasterKey(password, stretching.salt, stretching.kdf) } to stretching
        return finish(null)
    }

    suspend fun finish(factor: Pair<SecondFactor, String>?): Pair<Session, VaultKey> {
        val (master, stretching) = master ?: throw VaultError.Unfinished
        var fields = listOf(
            "grant_type" to "password", "username" to email, "password" to master.loginHash(),
            "scope" to "api offline_access", "client_id" to "mobile", "device_identifier" to phone.id,
            "device_name" to phone.name, "device_type" to VaultAPI.DEVICE_TYPE.toString(),
        )
        if (factor != null) fields = fields + listOf(
            "two_factor_provider" to factor.first.number.toString(),
            "two_factor_token" to factor.second.filterNot(Char::isWhitespace), "two_factor_remember" to "0",
        )
        val reply = transport(VaultAPI.form(server.origin + "/identity/connect/token", fields))
        val answer = reply.json
        if (!reply.isSuccess) {
            val ways = answer["twoFactorProviders2"] as? JSON.Obj
            if (factor == null && ways != null) {
                throw VaultError.NeedsCode(SecondFactor.entries.filter { it.number.toString() in ways.fields })
            }
            throw refusal(reply)
        }
        val sealed = answer["key"]?.string
            ?: answer["userDecryptionOptions"]?.get("masterPasswordUnlock")?.get("masterKeyEncryptedUserKey")?.string
            ?: throw VaultError.NotAVault
        val session = Session.new(server, email, phone, isKrotri = false).takingTokens(answer)
        return session.copy(stretching = stretching) to master.openUserKey(sealed)
    }

    /** Has the server send a code by email. */
    suspend fun sendEmailCode() {
        val (master, _) = master ?: throw VaultError.Unfinished
        val reply = transport(VaultAPI.request("POST", server.origin + "/api/two-factor/send-email-login").body(
            "application/json", JSON.of(
                "email" to JSON.Text(email), "masterPasswordHash" to JSON.Text(master.loginHash()),
                "deviceIdentifier" to JSON.Text(phone.id),
            ).data,
        ))
        if (!reply.isSuccess) throw refusal(reply)
    }

    private suspend fun prelogin(): Stretching {
        val reply = transport(VaultAPI.request("POST", server.origin + "/identity/accounts/prelogin")
            .body("application/json", JSON.of("email" to JSON.Text(email)).data))
        val answer = reply.json
        if (reply.status == 429 || reply.status >= 500) throw VaultError.Busy
        val kind = answer["kdf"]?.int
        val iterations = answer["kdfIterations"]?.int
        if (!reply.isSuccess || kind == null || iterations == null) throw VaultError.NotAVault
        val kdf = when (kind) {
            0 -> KDF.PBKDF2(iterations)
            1 -> KDF.Argon2id(
                iterations, answer["kdfMemory"]?.int ?: throw VaultError.NotAVault,
                answer["kdfParallelism"]?.int ?: throw VaultError.NotAVault,
            )
            else -> throw VaultError.WeakKDF
        }
        return Stretching(kdf, answer["salt"]?.string?.ifEmpty { null } ?: email)
    }

    internal companion object {
        fun refusal(reply: HTTPReply): VaultError = when (reply.status) {
            429, in 500..599 -> VaultError.Busy
            404, in 300..399 -> VaultError.NotAVault
            else -> VaultError.Refused(reply.message ?: "The server refused the sign-in.")
        }
    }
}
