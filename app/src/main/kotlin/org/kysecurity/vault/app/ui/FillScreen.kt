package org.kysecurity.vault.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.app.FillForm
import org.kysecurity.vault.app.OtherApps.Trust
import org.kysecurity.vault.model.FillTarget
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.belongs
import org.kysecurity.vault.model.canAutoFill
import org.kysecurity.vault.model.valueFor

/** The logins for one form. A single one that surely belongs there is used at once; for all else the person decides. */
@Composable
fun FillScreen(
    model: AppModel, form: FillForm, target: FillTarget, asBrowser: Boolean, onClose: () -> Unit,
    onFill: (ItemContent) -> Unit,
) {
    val vault = model.vault ?: return
    val apps = model.apps
    val label = remember { apps.label(form.app) }
    var trust by remember { mutableStateOf(apps.trust(form.app, asBrowser)) }
    val place = if (target is FillTarget.Site) target.host else label
    BackHandler(onBack = onClose)

    if (asBrowser && trust == Trust.NEW) return MarkPage("Is $label a browser you trust?", "It says that you are on $place. Only a real browser tells the truth about that. You are asked once.") {
        WideButton("Trust this browser", icon = Icons.Rounded.Language) {
            apps.approve(form.app, asBrowser = true)
            trust = apps.trust(form.app, asBrowser = true)
        }
        TextButton(onClose) { Text("Cancel") }
    }
    if (trust == null || trust == Trust.CHANGED) return MarkPage(
        "Not filled in", if (trust == null) "Android does not say which app this is."
        else "$label is not signed by the same maker as the app you used before. If you trust it, forget the approved apps in the settings of Krotri Vault.",
    ) { WideButton("Close", icon = Icons.Rounded.Close, onClick = onClose) }

    val usable = remember(vault) { vault.items.filter { item -> item.canAutoFill && form.fields.any { item.content?.valueFor(it.second) != null } } }
    val matching = remember(usable) { usable.filter { it.belongs(target) } }
    var search by remember { mutableStateOf("") }
    var picked by remember { mutableStateOf<VaultItem?>(null) }
    var isBusy by remember { mutableStateOf(false) }

    fun use(item: VaultItem, remembers: Boolean = false) {
        val content = item.content ?: return
        if (isBusy) return
        isBusy = true
        model.scope.launch {
            try {
                if (item.needsCheck) model.presence.check("Fill in this item")
                if (remembers) {
                    val more = content.copy(uris = content.uris + LoginURI(target.uri))
                    if (!model.save(more, item, item.folderID, item.isFavorite, item.needsCheck)) return@launch
                }
                if (!asBrowser && (remembers || item.belongs(target))) apps.approve(form.app, asBrowser = false)
                onFill(content)
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                if (error != VaultError.Cancelled) model.problem = model.message(error)
            } finally {
                isBusy = false
            }
        }
    }

    fun choose(item: VaultItem) { if (item.belongs(target) && trust == Trust.KNOWN) use(item) else picked = item }

    LaunchedEffect(Unit) { matching.singleOrNull()?.let { if (trust == Trust.KNOWN) use(it) } }

    val words = search.trim()
    val found = if (words.isEmpty()) emptyList() else usable.filter { it !in matching && it.matches(words) }
    Page("Fill in $place", onClose) {
        item(key = "search") { SearchField(search) { search = it } }
        section("For $place", matching.filter { words.isEmpty() || it.matches(words) }, model, ::choose)
        section("Other logins", found, model, ::choose)
        if (words.isEmpty() && matching.isEmpty()) item(key = "none") {
            Empty("No login for $place", Icons.Rounded.Key, "Search your vault to use another one.")
        } else if (words.isNotEmpty() && found.isEmpty() && matching.none { it.matches(words) }) item(key = "nothing") {
            Empty("Nothing found", Icons.Rounded.SearchOff, "No login here matches “$words”.")
        }
    }

    picked?.let { item ->
        val belongs = item.belongs(target)
        AlertDialog(
            { picked = null }, icon = { Icon(if (belongs) Icons.Rounded.Key else Icons.Rounded.Warning, null) },
            title = { Text(if (belongs) "Fill in “${item.name}” in $label?" else "Use “${item.name}” here?") },
            text = {
                Text(
                    if (belongs) "This login is saved for the app ${form.app}. Go on only if you got it from a place you trust. You are asked once."
                    else "It is not saved for ${if (target is FillTarget.Site) target.uri else "$label (${form.app})"}. A false site or app would get your password.",
                )
            },
            confirmButton = {
                if (belongs) TextButton({ picked = null; use(item) }) { Text("Fill in") }
                else Column {
                    TextButton({ picked = null; use(item) }) { Text("Use once") }
                    if (item.canEdit) TextButton({ picked = null; use(item, remembers = true) }) { Text("Use and remember") }
                }
            },
            dismissButton = { TextButton({ picked = null }) { Text("Cancel") } },
        )
    }
}
