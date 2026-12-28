package org.kysecurity.vault.tools

import kotlin.math.log2
import org.kysecurity.vault.crypto.randomIndex

/** What a generated password is made of. Saved in the settings, never the password itself. */
data class PasswordRecipe(
    val style: Style = Style.CHARACTERS,
    val length: Int = 20,
    val uppercase: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    /** Leaves out characters that look alike, such as `l` and `1`. */
    val avoidsLookalikes: Boolean = true,
    val words: Int = 5,
    val separator: String = "-",
    val capitalizes: Boolean = true,
    val addsNumber: Boolean = true,
) {
    enum class Style { CHARACTERS, WORDS }

    /** The groups of characters. A password has at least one of each. */
    internal val groups: List<String> get() = listOfNotNull(
        "abcdefghijkmnopqrstuvwxyz" + if (avoidsLookalikes) "" else "l",
        if (uppercase) "ABCDEFGHJKLMNPQRSTUVWXYZ" + (if (avoidsLookalikes) "" else "IO") else null,
        if (digits) "23456789" + (if (avoidsLookalikes) "" else "01") else null,
        if (symbols) "!@#$%^&*-_=+?" else null,
    )

    fun generate(): String = when (style) {
        Style.CHARACTERS -> {
            val groups = groups
            val all = groups.joinToString("")
            // Drawing again until every group is there keeps all allowed passwords equally likely.
            generateSequence { String(CharArray(length.coerceIn(LENGTHS)) { all[randomIndex(all.length)] }) }
                .first { password -> groups.all { group -> password.any(group::contains) } }
        }
        Style.WORDS -> {
            val chosen = MutableList(words.coerceIn(WORD_COUNTS)) {
                val word = WORDS[randomIndex(WORDS.size)]
                if (capitalizes) word.replaceFirstChar(Char::uppercaseChar) else word
            }
            if (addsNumber) randomIndex(chosen.size).let { chosen[it] += randomIndex(10) }
            chosen.joinToString(separator)
        }
    }

    /** The bits of chance in it. */
    val strength: Double get() = when (style) {
        Style.CHARACTERS -> length * log2(groups.sumOf(String::length).toDouble())
        Style.WORDS -> words * log2(WORDS.size.toDouble()) + if (addsNumber) log2(words * 10.0) else 0.0
    }

    companion object {
        val LENGTHS = 8..64
        val WORD_COUNTS = 4..10
        internal val WORDS: List<String> by lazy { resourceLines("eff-large-wordlist.txt") }
    }
}
