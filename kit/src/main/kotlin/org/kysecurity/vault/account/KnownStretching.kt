package org.kysecurity.vault.account

import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.sha256
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.JSON

/**
 * How an account's master password was stretched when it was last right. It lies beside the vault and not only in the
 * session, so that a sign-in that got lost does not let a server ask for less. The numbers are no secret; whose they
 * are is there only as a hash.
 */
class KnownStretching private constructor(private val account: String, private val salt: String, private val kdf: KDF) {
    /** Whether [now] is no weaker. Another account has nothing to do with this one. */
    internal fun allows(server: ServerAddress, email: String, now: Stretching): Boolean =
        account != tag(server, email) || salt == tag(server, email, now.salt) && now.kdf.isAsStrong(kdf)

    internal fun encode(): ByteArray = Stretching(kdf, salt).json.with("account", JSON.Text(account)).data

    override fun toString() = "KnownStretching"

    companion object {
        /** Null for a sign-in without a master password. */
        fun of(session: Session): KnownStretching? = session.stretching?.let {
            KnownStretching(tag(session.server, session.email), tag(session.server, session.email, it.salt), it.kdf)
        }

        /** Null when it is not one this app wrote. */
        internal fun decode(data: ByteArray): KnownStretching? = runCatching {
            val json = JSON.parse(data)
            Stretching.read(json)?.let { KnownStretching(json["account"]!!.string!!, it.salt, it.kdf) }
        }.getOrNull()

        private fun tag(server: ServerAddress, email: String, vararg more: String): String =
            sha256(listOf("krotri-vault/stretching/v1", server.origin, email.trim().lowercase(), *more).joinToString("\n").utf8).base64URL
    }
}
