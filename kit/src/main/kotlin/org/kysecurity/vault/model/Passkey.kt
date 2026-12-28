package org.kysecurity.vault.model

import java.nio.ByteBuffer
import java.time.Instant
import java.util.UUID
import org.kysecurity.vault.crypto.CBOR
import org.kysecurity.vault.crypto.fromBase64URL

/**
 * A key pair for one account on one site, with the words the vault formats use for it: numbers and yes or no are text,
 * bytes are base64url and the credential's name is a UUID that stands for its 16 bytes. [source] is as in [LoginURI].
 */
data class Passkey(
    val credentialID: String,
    /** PKCS#8 */
    val key: String,
    val site: String,
    val siteName: String = "",
    val userHandle: String = "",
    val userName: String = "",
    val displayName: String = "",
    val counter: String = "0",
    val isDiscoverable: Boolean = true,
    val algorithm: String = ECDSA,
    val curve: String = P256,
    val created: String = "",
    val source: Int? = null,
) {
    /** The name a site knows it by; null for a form this app does not know, which is then never offered. */
    val rawID: ByteArray? get() = runCatching { UUID.fromString(credentialID) }.getOrNull()
        ?.takeIf { it.toString() == credentialID.lowercase() }
        ?.let { ByteBuffer.allocate(16).putLong(it.mostSignificantBits).putLong(it.leastSignificantBits).array() }

    val isUsable: Boolean
        get() = algorithm == ECDSA && curve == P256 && rawID != null && key.fromBase64URL() != null &&
            userHandle.fromBase64URL() != null && counter.toUIntOrNull() != null

    /** The same account on the same site: a site that asks for a new passkey for it means it to take this one's place. */
    fun isSameAccount(other: Passkey) = site == other.site && userHandle == other.userHandle

    override fun toString() = "Passkey"

    /** Name and value of all that is encrypted in the older format. */
    private val texts: List<Pair<String, String>> get() = listOf(
        "credentialId" to credentialID, "keyType" to "public-key", "keyAlgorithm" to algorithm, "keyCurve" to curve,
        "keyValue" to key, "rpId" to site, "rpName" to siteName, "userHandle" to userHandle, "userName" to userName,
        "userDisplayName" to displayName, "counter" to counter, "discoverable" to isDiscoverable.toString(),
    )

    internal fun toJSON(seal: (String) -> JSON): JSON =
        JSON.of(*texts.map { it.first to seal(it.second) }.toTypedArray(), "creationDate" to JSON.Text(created))

    internal fun toCBOR(): CBOR = CBOR.named(
        *texts.map { (name, value) -> name to if (value.isEmpty()) CBOR.Null else CBOR.Text(value) }.toTypedArray(),
        "creationDate" to CBOR.Text(created),
    )

    companion object {
        const val ECDSA = "ECDSA"
        const val P256 = "P-256"

        internal fun new(id: UUID, key: String, site: String, siteName: String, userHandle: String, userName: String, displayName: String, now: Instant) =
            Passkey(id.toString(), key, site, siteName, userHandle, userName, displayName, created = now.vaultText)

        /** Null when a part that it can't work without is missing. */
        internal fun read(index: Int, value: (String) -> String?): Passkey? {
            if (value("keyType").let { it != null && it != "public-key" }) return null
            return Passkey(
                value("credentialId") ?: return null, value("keyValue") ?: return null, value("rpId") ?: return null,
                value("rpName").orEmpty(), value("userHandle").orEmpty(), value("userName").orEmpty(),
                value("userDisplayName").orEmpty(), value("counter") ?: "0", value("discoverable") != "false",
                value("keyAlgorithm").orEmpty(), value("keyCurve").orEmpty(), value("creationDate").orEmpty(), index,
            )
        }
    }
}

/** Passkeys of this item that open [site]. */
fun VaultItem.passkeys(site: String): List<Passkey> =
    if (!canAutoFill) emptyList() else content!!.passkeys.filter { it.site == site && it.isUsable }

/**
 * Whether [passkey] can be added to this login. Only one goes into a login, because nobody promises that every app of
 * the person can show more; a new one for the same account takes the old one's place.
 */
fun VaultItem.canTake(passkey: Passkey): Boolean =
    canAutoFill && canEdit && content!!.let { if (it.hasPasskey) it.passkeys.singleOrNull()?.isSameAccount(passkey) == true else true }

fun ItemContent.adding(passkey: Passkey): ItemContent =
    copy(passkeys = passkeys.filterNot(passkey::isSameAccount) + passkey, hasPasskey = true)
