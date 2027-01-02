package org.kysecurity.vault.crypto

import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.kysecurity.vault.account.VaultError

/** What a decrypted value is, which the newer format writes into the authenticated header. */
internal enum class SealedContent(val type: String) {
    TEXT("application/x.bitwarden.utf8-padded"),
    BYTES("application/octet-stream"),
    LEGACY_KEY("application/x.bitwarden.legacy-key"),
    COSE_KEY("application/cose-key"),
}

/**
 * One encrypted value: `2.iv|data|mac` (AES-256-CBC with HMAC-SHA256) or `7.cose` (a COSE message).
 * The unauthenticated types 0 and 1 are refused.
 */
internal object EncString {
    private const val COSE_TEXT_BLOCK = 32

    fun decrypt(text: String, key: VaultKey): ByteArray {
        val dot = text.indexOf('.')
        if (dot <= 0 || dot == text.lastIndex) throw CryptoError.malformed()
        val type = text.take(dot)
        val content = text.substring(dot + 1)
        return when {
            type == "2" && key is VaultKey.AesHmac -> {
                val fields = content.split("|").map { it.fromBase64() ?: throw CryptoError.malformed() }
                if (fields.size != 3 || fields[0].size != 16) throw CryptoError.malformed()
                val (iv, body, tag) = fields
                if (!MessageDigest.isEqual(hmacSHA256(key.mac, iv + body), tag)) throw CryptoError.wrongKey()
                AES.openCBC(body, key.encryption, iv)
            }
            type == "7" && key is VaultKey.Cose -> openCose(content.fromBase64() ?: throw CryptoError.malformed(), key)
            type == "2" || type == "7" -> throw CryptoError.wrongKey()
            else -> throw CryptoError.unsupported()
        }
    }

    fun decryptText(text: String, key: VaultKey): String = decrypt(text, key).utf8Text()

    fun encrypt(text: String, key: VaultKey): String = encrypt(text.utf8, SealedContent.TEXT, key)

    fun encrypt(plain: ByteArray, content: SealedContent, key: VaultKey): String = when (key) {
        is VaultKey.AesHmac -> {
            val iv = randomBytes(16)
            val body = AES.sealCBC(plain, key.encryption, iv)
            "2." + listOf(iv, body, hmacSHA256(key.mac, iv + body)).joinToString("|") { it.base64 }
        }
        is VaultKey.Cose -> {
            val header = CBOR.of(
                1L to CBOR.Num(key.algorithm.id), 3L to CBOR.Text(content.type), 4L to CBOR.Bytes(key.keyID),
            ).encoded
            val nonce = randomBytes(CoseAlgorithm.NONCE_BYTES)
            val body = if (content == SealedContent.TEXT) plain.padded(COSE_TEXT_BLOCK) else plain
            val sealed = key.algorithm.seal(body, key.secret, nonce, CoseMessage.aad(header))
            "7." + CoseMessage.write(header, nonce, sealed).base64
        }
    }

    private fun openCose(data: ByteArray, key: VaultKey.Cose): ByteArray {
        val message = CoseMessage(data)
        message.header[4]?.bytes?.let { if (!it.contentEquals(key.keyID)) throw CryptoError.wrongKey() }
        if (message.header[1]?.int != key.algorithm.id) throw CryptoError.unsupported()
        if (message.nonce.size != CoseAlgorithm.NONCE_BYTES) throw CryptoError.malformed()
        val plain = key.algorithm.open(message.sealed, key.secret, message.nonce, CoseMessage.aad(message.headerBytes))
        return if (message.header[3]?.text == SealedContent.TEXT.type) plain.unpadded() else plain
    }
}

/** An attached file as the server keeps it: a byte for the kind (2), the IV, the HMAC-SHA256 over IV and data, the data (AES-256-CBC). */
internal object SealedFile {
    private const val HEAD = 1 + 16 + 32
    private const val PIECE = 64 * 1024

    fun seal(plain: ByteArray, key: VaultKey.AesHmac): ByteArray {
        val iv = randomBytes(16)
        val body = AES.sealCBC(plain, key.encryption, iv)
        return byteArrayOf(2) + iv + hmacSHA256(key.mac, iv + body) + body
    }

    /** Streams [from] into [to] without holding the file in memory. Returns the encrypted size in bytes. */
    fun seal(from: InputStream, key: VaultKey.AesHmac, to: File, limit: Long): Long {
        if (HEAD + 16 > limit) throw VaultError.Refused("This file is too large for the app.")
        val iv = randomBytes(16)
        val cipher = AES.cbcEncrypt(key.encryption, iv)
        val mac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(key.mac, "HmacSHA256"))
            update(iv)
        }
        val piece = ByteArray(PIECE)
        var plainBytes = 0L
        var sealedBytes = HEAD.toLong()
        RandomAccessFile(to, "rw").use { out ->
            out.setLength(0)
            out.write(ByteArray(HEAD))
            while (true) {
                val count = from.read(piece)
                if (count < 0) break
                plainBytes += count
                if (HEAD + ((plainBytes / 16) + 1) * 16 > limit) {
                    throw VaultError.Refused("This file is too large for the app.")
                }
                cipher.update(piece, 0, count)?.let { chunk ->
                    if (chunk.isNotEmpty()) {
                        mac.update(chunk)
                        out.write(chunk)
                        sealedBytes += chunk.size
                    }
                }
            }
            val end = cipher.doFinal()
            if (end.isNotEmpty()) {
                mac.update(end)
                out.write(end)
                sealedBytes += end.size
            }
            out.seek(0)
            out.write(2)
            out.write(iv)
            out.write(mac.doFinal())
        }
        return sealedBytes
    }

    /** Works on [data] where it lies: a second copy of a large file could be more than a phone has. */
    fun open(data: ByteArray, key: VaultKey, to: OutputStream) {
        if (data.isEmpty()) throw CryptoError.malformed()
        if (data[0] != 2.toByte() || key !is VaultKey.AesHmac) throw CryptoError.unsupported()
        if (data.size < HEAD) throw CryptoError.malformed()
        val iv = data.copyOfRange(1, 17)
        val mac = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key.mac, "HmacSHA256"))
            update(iv)
            update(data, HEAD, data.size - HEAD)
            doFinal()
        }
        if (!MessageDigest.isEqual(mac, data.copyOfRange(17, HEAD))) throw CryptoError.wrongKey()
        AES.openCBC(data, HEAD, key.encryption, iv, to)
    }
}

/** A COSE_Encrypt0 message (RFC 9052). */
internal class CoseMessage(data: ByteArray) {
    val headerBytes: ByteArray
    val header: CBOR
    val nonce: ByteArray
    val sealed: ByteArray

    init {
        var value = CBOR.decode(data)
        if (value is CBOR.Tagged && value.tag == 16uL) value = value.value
        val parts = value.array?.takeIf { it.size == 3 } ?: throw CryptoError.malformed()
        headerBytes = parts[0].bytes ?: throw CryptoError.malformed()
        nonce = parts[1][5]?.bytes ?: throw CryptoError.malformed()
        sealed = parts[2].bytes ?: throw CryptoError.malformed()
        header = CBOR.decode(headerBytes)
    }

    companion object {
        fun write(header: ByteArray, nonce: ByteArray, sealed: ByteArray): ByteArray =
            CBOR.Arr(listOf(CBOR.Bytes(header), CBOR.of(5L to CBOR.Bytes(nonce)), CBOR.Bytes(sealed))).encoded

        fun aad(header: ByteArray): ByteArray =
            CBOR.Arr(listOf(CBOR.Text("Encrypt0"), CBOR.Bytes(header), CBOR.Bytes(ByteArray(0)))).encoded
    }
}
