package org.kysecurity.vault.tools

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The six digits a website asks for beside the password (RFC 6238). Reads a bare key, an `otpauth://` link and
 * Steam's `steam://` keys, whose codes are five letters.
 */
class OneTimeCode private constructor(
    private val secret: ByteArray, private val hash: String, val digits: Int, val period: Int, private val isSteam: Boolean,
) {
    fun code(at: Instant = Instant.now()): String {
        val counter = maxOf(0, at.epochSecond) / period
        val mac = Mac.getInstance(hash).run {
            init(SecretKeySpec(secret, hash))
            doFinal(ByteBuffer.allocate(8).putLong(counter).array())
        }
        var value = ByteBuffer.wrap(mac).getInt(mac.last().toInt() and 0x0f) and 0x7fff_ffff
        if (isSteam) return String(CharArray(digits) {
            STEAM_LETTERS[value % STEAM_LETTERS.length].also { value /= STEAM_LETTERS.length }
        })
        return value.toString().padStart(digits, '0').takeLast(digits)
    }

    fun secondsLeft(at: Instant = Instant.now()): Int = period - (maxOf(0, at.epochSecond) % period).toInt()

    companion object {
        private const val STEAM_LETTERS = "23456789BCDFGHJKMNPQRTVWXY"
        private val hashes = mapOf("SHA1" to "HmacSHA1", "SHA256" to "HmacSHA256", "SHA512" to "HmacSHA512")

        fun parse(input: String): OneTimeCode? {
            val text = input.trim()
            if (text.startsWith("steam://", ignoreCase = true)) return make(text.drop(8), "HmacSHA1", 5, 30, true)
            if (!text.startsWith("otpauth://", ignoreCase = true)) return make(text, "HmacSHA1", 6, 30, false)
            val link = text.drop(10).substringBefore('#')
            if (!link.takeWhile { it != '/' && it != '?' }.equals("totp", ignoreCase = true)) return null
            val query = link.substringAfter('?', "").split('&').associate {
                it.substringBefore('=').lowercase() to unescaped(it.substringAfter('=', ""))
            }
            val hash = hashes[(query["algorithm"] ?: "SHA1").uppercase()] ?: return null
            val digits = (query["digits"] ?: "6").toIntOrNull()?.takeIf { it in 5..10 } ?: return null
            val period = (query["period"] ?: "30").toIntOrNull()?.takeIf { it in 1..3600 } ?: return null
            return make(query["secret"] ?: return null, hash, digits, period, false)
        }

        private fun make(key: String, hash: String, digits: Int, period: Int, isSteam: Boolean): OneTimeCode? =
            base32(key)?.takeIf { it.isNotEmpty() }?.let { OneTimeCode(it, hash, digits, period, isSteam) }

        private fun unescaped(text: String): String =
            runCatching { java.net.URLDecoder.decode(text.replace("+", "%2B"), "UTF-8") }.getOrDefault("?")

        /** RFC 4648 base32 in either case; spaces, dashes and padding are ignored, as people type them. */
        internal fun base32(text: String): ByteArray? {
            val out = ByteArrayOutputStream()
            var buffer = 0
            var bits = 0
            for (char in text) {
                val value = when (char) {
                    in 'A'..'Z' -> char - 'A'
                    in 'a'..'z' -> char - 'a'
                    in '2'..'7' -> char - '2' + 26
                    ' ', '-', '=' -> continue
                    else -> return null
                }
                buffer = (buffer shl 5) or value
                bits += 5
                if (bits >= 8) {
                    bits -= 8
                    out.write(buffer shr bits)
                    buffer = buffer and ((1 shl bits) - 1)
                }
            }
            return out.toByteArray()
        }

        /** `123456` as `123 456`. */
        fun grouped(code: String): String {
            if (code.length < 6 || !code.all(Char::isDigit)) return code
            val middle = (code.length + 1) / 2
            return code.take(middle) + " " + code.drop(middle)
        }
    }
}
