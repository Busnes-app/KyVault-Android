package org.kysecurity.vault.crypto

import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.JSON

/**
 * The newer item format: everything but the bookkeeping in one CBOR document, sealed with a key of its own.
 *
 *     {"format_version":1, "wrapped_cek":"2.…" (under the item key), "envelope":"…" (COSE, AES-256-GCM)}
 */
internal object SealedItem {
    private const val CONTENT_TYPE = "application/x.bitwarden.cbor-padded"
    private const val AES_GCM = 3L
    private const val BLOCK = 256

    fun open(data: String, itemKey: VaultKey): CBOR {
        val wire = JSON.parse(data)
        val version = wire["format_version"]?.int
        val wrappedKey = wire["wrapped_cek"]?.string
        val envelope = wire["envelope"]?.string
        if (version == null || wrappedKey == null || envelope == null) throw CryptoError.malformed()
        if (version != 1) throw CryptoError.unsupported()
        val cose = CBOR.decode(EncString.decrypt(wrappedKey, itemKey).unpadded())
        val message = CoseMessage(envelope.fromBase64() ?: throw CryptoError.malformed())
        val key = cose[-1]?.bytes
        if (message.header[1]?.int != AES_GCM || message.header[3]?.text != CONTENT_TYPE || cose[3]?.int != AES_GCM ||
            key?.size != 32 || !message.header[4]?.bytes.contentEquals(cose[2]?.bytes) ||
            message.nonce.size != 12 || message.sealed.size <= 16
        ) throw CryptoError.unsupported()
        val plain = AES.openGCM(message.sealed, key, message.nonce, CoseMessage.aad(message.headerBytes))
        return CBOR.decode(plain.unpadded())
    }

    /** Seals an item with a content key made for this version of it. */
    fun seal(item: CBOR, itemKey: VaultKey): String {
        val id = randomBytes(16)
        val key = randomBytes(32)
        val nonce = randomBytes(12)
        val cose = CBOR.of(
            1L to CBOR.Num(4), 2L to CBOR.Bytes(id), 3L to CBOR.Num(AES_GCM), 4L to CBOR.Arr(listOf(CBOR.Num(4))),
            -1L to CBOR.Bytes(key),
        ).encoded
        val header = CBOR.of(
            1L to CBOR.Num(AES_GCM), 3L to CBOR.Text(CONTENT_TYPE), 4L to CBOR.Bytes(id),
            -80002L to CBOR.Num(2), -80001L to CBOR.Num(1),
        ).encoded
        val sealed = AES.sealGCM(item.encoded.padded(BLOCK), key, nonce, CoseMessage.aad(header))
        return JSON.of(
            "format_version" to JSON.Num(1),
            "wrapped_cek" to JSON.Text(EncString.encrypt(cose.paddedKey(), SealedContent.COSE_KEY, itemKey)),
            "envelope" to JSON.Text(CoseMessage.write(header, nonce, sealed).base64),
        ).encoded
    }

    /**
     * The newer format of a server's item; null for the older one. Anything else is a format this app does not know:
     * it throws, so that the item is shown as unreadable and never written over.
     */
    fun text(cipher: JSON, kind: ItemKind): String? {
        var data = cipher["data"] ?: JSON.Null
        data.string?.let { text ->
            val parsed = runCatching { JSON.parse(text) }.getOrNull()
            if (parsed !is JSON.Obj || parsed["format_version"] != null) return text
            data = parsed
        }
        // Some servers repeat the older format's fields here.
        if ((data != JSON.Null && data !is JSON.Obj) || data["format_version"] != null ||
            (cipher["name"]?.string == null && cipher[kind.field] !is JSON.Obj)
        ) throw CryptoError.unsupported()
        return null
    }
}
