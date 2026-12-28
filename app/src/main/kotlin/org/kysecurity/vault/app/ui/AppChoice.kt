package org.kysecurity.vault.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.app.OtherApps

/** The name people know an app by, and the one Android knows it by. */
@Composable
fun AppName(model: AppModel, name: String, modifier: Modifier = Modifier, label: String = remember(name) { model.apps.label(name) }) =
    Column(modifier, Arrangement.spacedBy(3.dp)) {
        Text(label)
        if (label != name) Text(name, color = LocalPalette.current.secondary, style = MaterialTheme.typography.bodySmall)
    }

/**
 * Links an app with a login. It is done here, from inside the vault, and never when an app asks for a password: an app
 * can call itself what it likes, so the person says which one is meant while nobody is waiting for the answer.
 */
@Composable
fun AppChoice(model: AppModel, onClose: () -> Unit, onChosen: (String) -> Unit) {
    val all by produceState<List<OtherApps.Found>?>(null) { value = withContext(Dispatchers.IO) { model.apps.all() } }
    var search by remember { mutableStateOf("") }
    var picked by remember { mutableStateOf<OtherApps.Found?>(null) }
    val words = search.trim()
    val found = all?.filter { it.label.contains(words, ignoreCase = true) || it.name.contains(words, ignoreCase = true) }
    Page("Add app", onClose) {
        item(key = "search") { SearchField(search, "Search your apps") { search = it } }
        if (found != null) item(key = "apps") {
            if (found.isEmpty()) Empty("Nothing found", Icons.Rounded.SearchOff)
            else Group { for (app in found) Line(onClick = { picked = app }) { AppName(model, app.name, Modifier.weight(1f), app.label) } }
        }
    }
    picked?.let { app ->
        val source = remember(app) { model.apps.source(app.name) }
        val isChanged = remember(app) { model.apps.trust(app.name, asBrowser = false) == OtherApps.Trust.CHANGED }
        Question(
            "Is “${app.label}” the real app?",
            "${app.name}\n$source\n\nIt will get this login when you fill it in there. Go on only if you got the app from a place you trust." +
                if (isChanged) "\n\nIt is not signed by the same maker as the one you added before." else "",
            "Add app", { picked = null },
        ) {
            model.apps.approve(app.name, asBrowser = false)
            onChosen(app.name)
        }
    }
}
