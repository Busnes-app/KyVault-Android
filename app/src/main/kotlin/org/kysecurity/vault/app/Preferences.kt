package org.kysecurity.vault.app

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.edit
import java.util.UUID
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.tools.PasswordRecipe

/** The settings. Nothing secret is among them. */
class Preferences(context: Context) {
    private val store: SharedPreferences = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    /** Seconds away from the app until the vault locks. */
    var lockAfter by number("lock-after", 60)
    var clipboardSeconds by number("clipboard-seconds", 60)
    var pair by text("theme-pair", "heather-pair")
    var appearance by text("appearance", "system")
    private var recipeText by text("password-recipe", "")

    /** One random ID for as long as the app is installed, so a server counts one phone. */
    val deviceID: String by lazy {
        store.getString("device-id", null)
            ?: UUID.randomUUID().toString().also { id -> store.edit(commit = true) { putString("device-id", id) } }
    }

    var recipe: PasswordRecipe
        get() = runCatching {
            val json = JSON.parse(recipeText.toByteArray())
            PasswordRecipe(
                PasswordRecipe.Style.valueOf(json["style"]!!.string!!), json["length"]!!.int!!, json["uppercase"]!!.bool!!,
                json["digits"]!!.bool!!, json["symbols"]!!.bool!!, json["avoidsLookalikes"]!!.bool!!, json["words"]!!.int!!,
                json["separator"]!!.string!!, json["capitalizes"]!!.bool!!, json["addsNumber"]!!.bool!!,
            )
        }.getOrDefault(PasswordRecipe())
        set(new) {
            recipeText = String(JSON.of(
                "style" to JSON.Text(new.style.name), "length" to JSON.Num(new.length.toLong()),
                "uppercase" to JSON.Bool(new.uppercase), "digits" to JSON.Bool(new.digits),
                "symbols" to JSON.Bool(new.symbols), "avoidsLookalikes" to JSON.Bool(new.avoidsLookalikes),
                "words" to JSON.Num(new.words.toLong()), "separator" to JSON.Text(new.separator),
                "capitalizes" to JSON.Bool(new.capitalizes), "addsNumber" to JSON.Bool(new.addsNumber),
            ).data)
        }

    private fun number(name: String, usual: Int) = Stored(store.getInt(name, usual)) { putInt(name, it) }
    private fun text(name: String, usual: String) = Stored(store.getString(name, null) ?: usual) { putString(name, it) }

    /** A setting that screens follow as it changes. */
    private inner class Stored<T>(first: T, private val put: SharedPreferences.Editor.(T) -> Unit) : ReadWriteProperty<Any, T> {
        private var value by mutableStateOf(first)

        override fun getValue(thisRef: Any, property: KProperty<*>): T = value
        override fun setValue(thisRef: Any, property: KProperty<*>, value: T) {
            this.value = value
            store.edit { put(value) }
        }
    }

    companion object {
        val LOCK_CHOICES = listOf(0, 60, 300, 900)
        val CLIPBOARD_CHOICES = listOf(30, 60, 120, 300)

        fun duration(seconds: Int): String = when {
            seconds < 60 -> "$seconds seconds"
            seconds == 60 -> "1 minute"
            else -> "${seconds / 60} minutes"
        }
    }
}
