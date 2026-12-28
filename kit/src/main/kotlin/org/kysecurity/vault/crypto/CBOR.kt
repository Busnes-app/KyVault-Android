package org.kysecurity.vault.crypto

import java.io.ByteArrayOutputStream

/**
 * The part of CBOR (RFC 8949) the vault formats use. Maps keep their order, so an item this app does not fully
 * understand is written back the way it was read. Two values are equal when their encodings are.
 */
sealed class CBOR {
    class Num(val value: Long) : CBOR()
    class Bytes(val value: ByteArray) : CBOR()
    class Text(val value: String) : CBOR()
    class Arr(val values: List<CBOR>) : CBOR()
    class Dict(val pairs: List<Pair<CBOR, CBOR>>) : CBOR()
    class Tagged(val tag: ULong, val value: CBOR) : CBOR()
    class Bool(val value: Boolean) : CBOR()
    class Real(val value: Double) : CBOR()
    data object Null : CBOR() {
        override fun toString() = "CBOR"
    }

    override fun equals(other: Any?) = other is CBOR && encoded.contentEquals(other.encoded)
    override fun hashCode() = encoded.contentHashCode()

    /** Items are kept in this form, so it never prints its content. */
    override fun toString() = "CBOR"

    operator fun get(key: Long): CBOR? =
        (this as? Dict)?.pairs?.firstOrNull { (it.first as? Num)?.value == key }?.second

    operator fun get(name: String): CBOR? = (this as? Dict)?.pairs?.firstOrNull { it.first.text == name }?.second

    val text: String? get() = (this as? Text)?.value
    val bytes: ByteArray? get() = (this as? Bytes)?.value
    val int: Long? get() = (this as? Num)?.value
    val array: List<CBOR>? get() = (this as? Arr)?.values
    val bool: Boolean? get() = (this as? Bool)?.value

    /** A copy with the value of [name] replaced in place, or appended. */
    fun with(name: String, value: CBOR): CBOR {
        if (this !is Dict) return this
        val index = pairs.indexOfFirst { it.first.text == name }
        return Dict(if (index < 0) pairs + (Text(name) to value)
            else pairs.mapIndexed { i, pair -> if (i == index) pair.first to value else pair })
    }

    val encoded: ByteArray get() = ByteArrayOutputStream().also(::write).toByteArray()

    private fun write(out: ByteArrayOutputStream) {
        when (this) {
            is Num -> if (value >= 0) head(0, value.toULong(), out) else head(1, (-1 - value).toULong(), out)
            is Bytes -> { head(2, value.size.toULong(), out); out.write(value, 0, value.size) }
            is Text -> { val data = value.utf8; head(3, data.size.toULong(), out); out.write(data, 0, data.size) }
            is Arr -> { head(4, values.size.toULong(), out); values.forEach { it.write(out) } }
            is Dict -> {
                head(5, pairs.size.toULong(), out)
                for ((key, value) in pairs) { key.write(out); value.write(out) }
            }
            is Tagged -> { head(6, tag, out); value.write(out) }
            is Bool -> out.write(if (value) 0xf5 else 0xf4)
            is Null -> out.write(0xf6)
            is Real -> { out.write(0xfb); number(value.toRawBits().toULong(), 8, out) }
        }
    }

    companion object {
        fun of(vararg pairs: Pair<Long, CBOR>): CBOR = Dict(pairs.map { Num(it.first) to it.second })

        fun named(vararg pairs: Pair<String, CBOR>): CBOR = Dict(pairs.map { Text(it.first) to it.second })

        fun optional(value: String?): CBOR = value?.let(::Text) ?: Null

        fun decode(data: ByteArray): CBOR {
            val reader = Reader(data)
            return reader.value(0).also { if (reader.position != data.size) throw CryptoError.malformed() }
        }

        private fun head(major: Int, value: ULong, out: ByteArrayOutputStream) {
            val top = major shl 5
            when {
                value < 24u -> out.write(top or value.toInt())
                value <= 0xffu -> { out.write(top or 24); number(value, 1, out) }
                value <= 0xffffu -> { out.write(top or 25); number(value, 2, out) }
                value <= 0xffff_ffffu -> { out.write(top or 26); number(value, 4, out) }
                else -> { out.write(top or 27); number(value, 8, out) }
            }
        }

        private fun number(value: ULong, count: Int, out: ByteArrayOutputStream) {
            for (index in count - 1 downTo 0) out.write((value shr (8 * index)).toInt() and 0xff)
        }
    }

    private class Reader(private val data: ByteArray) {
        var position = 0

        private fun take(count: Int): ByteArray {
            if (count > data.size - position) throw CryptoError.malformed()
            position += count
            return data.copyOfRange(position - count, position)
        }

        private fun number(info: Int): ULong = when {
            info < 24 -> info.toULong()
            info <= 27 -> take(1 shl (info - 24)).fold(0uL) { sum, byte -> (sum shl 8) or (byte.toULong() and 0xffu) }
            else -> throw CryptoError.unsupported() // Indefinite lengths are never written.
        }

        fun value(depth: Int): CBOR {
            if (depth >= 32) throw CryptoError.malformed()
            val first = take(1)[0].toInt() and 0xff
            val major = first shr 5
            val info = first and 31
            if (major == 7) return when (info) {
                20 -> Bool(false)
                21 -> Bool(true)
                22, 23 -> Null
                26 -> Real(Float.fromBits(number(26).toInt()).toDouble())
                27 -> Real(Double.fromBits(number(27).toLong()))
                else -> throw CryptoError.unsupported()
            }
            val count = number(info)
            if (major == 6) return Tagged(count, value(depth + 1))
            if (major < 2) {
                if (count > Long.MAX_VALUE.toULong()) throw CryptoError.unsupported()
                return Num(if (major == 0) count.toLong() else -1 - count.toLong())
            }
            // Every element takes at least a byte, so a larger count is damage, not data to reserve memory for.
            if (count > (data.size - position).toULong()) throw CryptoError.malformed()
            val length = count.toInt()
            return when (major) {
                2 -> Bytes(take(length))
                3 -> Text(take(length).utf8Text())
                4 -> Arr(List(length) { value(depth + 1) })
                else -> Dict(List(length) { value(depth + 1) to value(depth + 1) })
            }
        }
    }
}
