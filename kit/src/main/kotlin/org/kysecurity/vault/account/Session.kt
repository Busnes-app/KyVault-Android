package org.kysecurity.vault.account

import java.time.Instant
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.model.JSON

/** A sign-in on this phone. Holds tokens: it is stored encrypted and belongs in no log. */
data class Session(
    val server: ServerAddress,
    /** Empty until the first sync of a Krotri sign-in names it. */
    val email: String,
    /** Null until the first sync. */
    val userID: String?,
    val deviceID: String,
    val accessToken: String,
    val expires: Instant,
    /** Null for a sign-in that ends with its access token. */
    val refreshToken: String?,
    /** Signed in with a Krotri account, not a master password. */
    val isKrotri: Boolean,
    /** How the server had the master password stretched when it last proved to be the right one. */
    val stretching: Stretching? = null,
) {
    override fun toString() = "Session(redacted)"

    fun encode(): ByteArray = JSON.of(
        "server" to JSON.Text(server.origin), "email" to JSON.Text(email), "userID" to JSON.optional(userID),
        "deviceID" to JSON.Text(deviceID), "accessToken" to JSON.Text(accessToken),
        "expires" to JSON.Num(expires.epochSecond), "refreshToken" to JSON.optional(refreshToken),
        "isKrotri" to JSON.Bool(isKrotri), "stretching" to (stretching?.json ?: JSON.Null),
    ).data

    internal fun takingTokens(answer: JSON): Session {
        val token = answer["access_token"]?.string
        if (token.isNullOrEmpty()) throw VaultError.NotAVault
        return copy(
            accessToken = token,
            expires = Instant.now().plusSeconds((answer["expires_in"]?.int ?: 0).coerceIn(0, 86_400).toLong()),
            refreshToken = answer["refresh_token"]?.string,
        )
    }

    companion object {
        /** Null when it is not a session this app wrote. */
        fun decode(data: ByteArray): Session? = runCatching {
            val json = JSON.parse(data)
            Session(
                ServerAddress(json["server"]!!.string!!), json["email"]!!.string!!, json["userID"]?.string,
                json["deviceID"]!!.string!!, json["accessToken"]!!.string!!,
                Instant.ofEpochSecond((json["expires"] as JSON.Num).value), json["refreshToken"]?.string,
                json["isKrotri"]!!.bool!!, json["stretching"]?.let(Stretching::read),
            )
        }.getOrNull()

        internal fun new(server: ServerAddress, email: String, phone: PhoneInfo, isKrotri: Boolean) =
            Session(server, email, null, phone.id, "", Instant.now(), null, isKrotri)
    }
}

data class Stretching(val kdf: KDF, val salt: String) {
    internal val json: JSON get() = when (kdf) {
        is KDF.PBKDF2 -> JSON.of("salt" to JSON.Text(salt), "iterations" to JSON.Num(kdf.iterations.toLong()))
        is KDF.Argon2id -> JSON.of(
            "salt" to JSON.Text(salt), "iterations" to JSON.Num(kdf.iterations.toLong()),
            "memory" to JSON.Num(kdf.memoryMiB.toLong()), "parallelism" to JSON.Num(kdf.parallelism.toLong()),
        )
    }

    internal companion object {
        fun read(json: JSON): Stretching? {
            val iterations = json["iterations"]?.int ?: return null
            val memory = json["memory"]?.int
            val kdf = if (memory == null) KDF.PBKDF2(iterations)
                else KDF.Argon2id(iterations, memory, json["parallelism"]?.int ?: return null)
            return Stretching(kdf, json["salt"]?.string ?: return null)
        }
    }
}

/** What a request says about this phone. [id] stays the same while the app is installed, so the server counts one device. */
class PhoneInfo(val id: String, name: String) {
    val name = name.take(50)
}
