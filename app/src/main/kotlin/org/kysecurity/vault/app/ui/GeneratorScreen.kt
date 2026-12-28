package org.kysecurity.vault.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.app.Preferences
import org.kysecurity.vault.tools.PasswordRecipe

@Stable
class GeneratorState(private val preferences: Preferences) {
    var recipe by mutableStateOf(preferences.recipe); private set
    var password by mutableStateOf(recipe.generate()); private set

    fun renew() { password = recipe.generate() }

    fun change(new: PasswordRecipe) {
        if (new == recipe) return
        recipe = new
        preferences.recipe = new
        renew()
    }
}

/** With [onUse], it is over an item's form, which takes the password. */
@Composable
fun GeneratorScreen(model: AppModel, state: GeneratorState, onClose: (() -> Unit)? = null, onUse: ((String) -> Unit)? = null) {
    val recipe = state.recipe
    Page(if (onUse == null) "Generator" else "New password", onClose, actions = {
        if (onUse != null) TextButton({ onUse(state.password) }, Modifier.tagged("use")) { Text("Use") }
    }) {
        item {
            Column(
                Modifier.fillMaxWidth().background(LocalPalette.current.surface, MaterialTheme.shapes.large).padding(16.dp),
                Arrangement.spacedBy(18.dp),
            ) {
                Box(Modifier.fillMaxWidth().heightIn(min = 96.dp), Alignment.Center) {
                    PasswordText(
                        state.password, Modifier.tagged("generated"), MaterialTheme.typography.titleLarge.copy(textAlign = TextAlign.Center),
                    )
                }
                Strength(recipe.strength)
                @Composable
                fun buttons(modifier: Modifier) {
                    WideButton("New", icon = Icons.Rounded.Refresh, isPlain = true, modifier = modifier, onClick = state::renew)
                    if (onUse == null) WideButton("Copy", icon = Icons.Rounded.ContentCopy, modifier = modifier) {
                        model.copy(state.password, "Password")
                    }
                }
                if (hasLargeText()) Column(verticalArrangement = Arrangement.spacedBy(12.dp)) { buttons(Modifier) }
                else Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) { buttons(Modifier.weight(1f)) }
            }
        }
        item {
            Segments(listOf(PasswordRecipe.Style.CHARACTERS to "Characters", PasswordRecipe.Style.WORDS to "Words"), recipe.style) {
                state.change(recipe.copy(style = it))
            }
        }
        item {
            Group {
                when (recipe.style) {
                    PasswordRecipe.Style.CHARACTERS -> {
                        Amount("Length", recipe.length, PasswordRecipe.LENGTHS) { state.change(state.recipe.copy(length = it)) }
                        SwitchLine("Capital letters", recipe.uppercase) { state.change(recipe.copy(uppercase = it)) }
                        SwitchLine("Digits", recipe.digits) { state.change(recipe.copy(digits = it)) }
                        SwitchLine("Symbols", recipe.symbols) { state.change(recipe.copy(symbols = it)) }
                        SwitchLine("Leave out look-alikes", recipe.avoidsLookalikes) { state.change(recipe.copy(avoidsLookalikes = it)) }
                    }
                    PasswordRecipe.Style.WORDS -> {
                        Amount("Words", recipe.words, PasswordRecipe.WORD_COUNTS) { state.change(state.recipe.copy(words = it)) }
                        ChoiceLine(
                            "Between words", recipe.separator,
                            listOf("-" to "Hyphen", "." to "Full stop", "_" to "Underscore", " " to "Space"),
                        ) { state.change(recipe.copy(separator = it)) }
                        SwitchLine("Capitalise", recipe.capitalizes) { state.change(recipe.copy(capitalizes = it)) }
                        SwitchLine("Add a digit", recipe.addsNumber) { state.change(recipe.copy(addsNumber = it)) }
                    }
                }
            }
        }
    }
}

@Composable
fun <T> Segments(choices: List<Pair<T, String>>, value: T, onChange: (T) -> Unit) =
    if (hasLargeText()) Group {
        for ((choice, title) in choices) {
            Line(Modifier.selectable(choice == value, role = Role.RadioButton) { onChange(choice) }) {
                RadioButton(choice == value, null)
                Text(title, Modifier.weight(1f))
            }
        }
    }
    else SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        choices.forEachIndexed { index, (choice, title) ->
            SegmentedButton(
                choice == value, { onChange(choice) }, SegmentedButtonDefaults.itemShape(index, choices.size),
                colors = SegmentedButtonDefaults.colors(inactiveContainerColor = LocalPalette.current.surface),
                label = { Text(title) },
            )
        }
    }

@Composable
private fun Amount(title: String, value: Int, range: IntRange, onChange: (Int) -> Unit) = Line {
    Column(Modifier.weight(1f)) {
        Row {
            Text(title, Modifier.weight(1f))
            Text("$value")
        }
        Slider(
            value.toFloat(), { onChange(it.roundToInt()) }, valueRange = range.first.toFloat()..range.last.toFloat(),
            modifier = Modifier.semantics { contentDescription = title; stateDescription = "$value" },
        )
    }
}

@Composable
private fun Strength(bits: Double) {
    val palette = LocalPalette.current
    val (filled, word, color) = when {
        bits < 50 -> Triple(1, "Weak", palette.danger)
        bits < 64 -> Triple(2, "Fair", palette.warning)
        bits < 100 -> Triple(3, "Strong", palette.success)
        else -> Triple(4, "Very strong", palette.success)
    }
    Column(
        Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = "Strength: $word" }, Arrangement.spacedBy(8.dp),
        Alignment.CenterHorizontally,
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            for (step in 1..4) Box(Modifier.weight(1f).height(5.dp).background(if (step <= filled) color else palette.line, CircleShape))
        }
        Text(word, color = color, style = MaterialTheme.typography.titleSmall)
    }
}
