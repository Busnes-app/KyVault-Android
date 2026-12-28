package org.kysecurity.vault.model

import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.crypto.utf8Text

/** Any JSON value. Server objects stay in this form, so fields this app does not know go back unchanged. */
sealed class JSON {
    data class Obj(val fields: Map<String, JSON>) : JSON() { override fun toString() = "JSON" }
    data class Arr(val values: List<JSON>) : JSON() { override fun toString() = "JSON" }
    data class Text(val value: String) : JSON() { override fun toString() = "JSON" }
    data class Num(val value: Long) : JSON() { override fun toString() = "JSON" }
    data class Real(val value: Double) : JSON() { override fun toString() = "JSON" }
    data class Bool(val value: Boolean) : JSON() { override fun toString() = "JSON" }
    data object Null : JSON() { override fun toString() = "JSON" }

    /** Servers disagree about the case of names: `Key` and `key` mean the same. The exact name wins. */
    operator fun get(name: String): JSON? = (this as? Obj)?.fields?.let { it[name] ?: it[name.replaceFirstChar(Char::uppercaseChar)] }

    /** A copy with [name] set, or without it when [value] is null. */
    fun with(name: String, value: JSON?): JSON =
        if (this !is Obj) this else Obj(if (value == null) fields - name else fields + (name to value))

    val string: String? get() = (this as? Text)?.value
    val array: List<JSON>? get() = (this as? Arr)?.values
    val bool: Boolean? get() = (this as? Bool)?.value
    val int: Int? get() = when (this) {
        is Num -> value.toInt().takeIf { it.toLong() == value }
        is Real -> value.toInt().takeIf { it.toDouble() == value }
        is Text -> value.toIntOrNull()
        else -> null
    }

    val encoded: String get() = StringBuilder().also(::write).toString()
    val data: ByteArray get() = encoded.utf8

    private fun write(out: StringBuilder) {
        when (this) {
            is Obj -> {
                out.append('{')
                fields.entries.forEachIndexed { index, (name, value) ->
                    if (index > 0) out.append(',')
                    quote(name, out); out.append(':'); value.write(out)
                }
                out.append('}')
            }
            is Arr -> {
                out.append('[')
                values.forEachIndexed { index, value -> if (index > 0) out.append(','); value.write(out) }
                out.append(']')
            }
            is Text -> quote(value, out)
            is Num -> out.append(value)
            is Real -> out.append(if (value.isFinite()) value.toString() else "null")
            is Bool -> out.append(value)
            is Null -> out.append("null")
        }
    }

    companion object {
        fun of(vararg fields: Pair<String, JSON>): JSON = Obj(linkedMapOf(*fields))
        fun optional(value: String?): JSON = value?.let(::Text) ?: Null
        fun parse(data: ByteArray): JSON = parse(data.utf8Text())
        fun parse(text: String): JSON = Parser(text).parse()

        private fun quote(text: String, out: StringBuilder) {
            out.append('"')
            text.forEachIndexed { index, char ->
                when {
                    char == '"' || char == '\\' -> out.append('\\').append(char)
                    // Half a pair has no UTF-8 form; written out it survives the round trip.
                    char < ' ' || char == '\u2028' || char == '\u2029' || isLoneSurrogate(text, index) ->
                        out.append("\\u%04x".format(char.code))
                    else -> out.append(char)
                }
            }
            out.append('"')
        }

        private fun isLoneSurrogate(text: String, index: Int): Boolean = when {
            text[index].isHighSurrogate() -> text.getOrNull(index + 1)?.isLowSurrogate() != true
            text[index].isLowSurrogate() -> text.getOrNull(index - 1)?.isHighSurrogate() != true
            else -> false
        }
    }

    private class Parser(private val text: String) {
        private var at = 0

        fun parse(): JSON {
            val value = value(0)
            space()
            if (at != text.length) fail()
            return value
        }

        private fun fail(): Nothing = throw CryptoError.malformed()

        private fun space() { while (at < text.length && text[at] in " \t\r\n") at++ }

        private fun skip(char: Char): Boolean {
            space()
            if (text.getOrNull(at) != char) return false
            at++
            return true
        }

        private fun value(depth: Int): JSON {
            if (depth > 128) fail()
            space()
            return when (text.getOrNull(at) ?: fail()) {
                '{' -> {
                    at++
                    val fields = LinkedHashMap<String, JSON>()
                    if (!skip('}')) {
                        do {
                            space()
                            val name = string()
                            if (!skip(':')) fail()
                            fields[name] = value(depth + 1)
                        } while (skip(','))
                        if (!skip('}')) fail()
                    }
                    Obj(fields)
                }
                '[' -> {
                    at++
                    val values = ArrayList<JSON>()
                    if (!skip(']')) {
                        do values.add(value(depth + 1)) while (skip(','))
                        if (!skip(']')) fail()
                    }
                    Arr(values)
                }
                '"' -> Text(string())
                't' -> word("true", Bool(true))
                'f' -> word("false", Bool(false))
                'n' -> word("null", Null)
                else -> number()
            }
        }

        private fun word(word: String, value: JSON): JSON {
            if (!text.startsWith(word, at)) fail()
            at += word.length
            return value
        }

        private fun number(): JSON {
            val start = at
            while (at < text.length && (text[at].isAsciiDigit() || text[at] in "+-.eE")) at++
            val number = text.substring(start, at)
            if (!NUMBER.matches(number)) fail()
            return number.toLongOrNull()?.let(::Num) ?: Real(number.toDouble())
        }

        private fun string(): String {
            if (text.getOrNull(at) != '"') fail()
            at++
            val plain = at
            while (at < text.length && text[at] != '"' && text[at] != '\\' && text[at] >= ' ') at++
            if (text.getOrNull(at) == '"') return text.substring(plain, at++)
            val out = StringBuilder(text.substring(plain, at))
            while (true) {
                val char = text.getOrNull(at++) ?: fail()
                when {
                    char == '"' -> return out.toString()
                    char < ' ' -> fail()
                    char != '\\' -> out.append(char)
                    else -> out.append(when (text.getOrNull(at++)) {
                        '"' -> '"'
                        '\\' -> '\\'
                        '/' -> '/'
                        'b' -> '\b'
                        'f' -> '\u000c'
                        'n' -> '\n'
                        'r' -> '\r'
                        't' -> '\t'
                        'u' -> {
                            if (at + 4 > text.length) fail()
                            val digits = text.substring(at, at + 4)
                            if (!digits.all { it.isAsciiDigit() || it in 'a'..'f' || it in 'A'..'F' }) fail()
                            at += 4
                            digits.toInt(16).toChar()
                        }
                        else -> fail()
                    })
                }
            }
        }

        private fun Char.isAsciiDigit() = this in '0'..'9'

        private companion object {
            val NUMBER = Regex("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")
        }
    }
}
