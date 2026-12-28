package org.kysecurity.vault.app.ui

import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.app.BuildConfig
import org.kysecurity.vault.app.Preferences
import org.kysecurity.vault.app.R
import org.kysecurity.vault.model.VaultFolder

@Composable
fun SettingsScreen(model: AppModel, navigator: Navigator) {
    val preferences = model.preferences
    var asksToSignOut by remember { mutableStateOf(false) }
    val opens: @Composable () -> Unit = {
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = LocalPalette.current.secondary)
    }
    Page("Settings") {
        item { Account(model) }
        item {
            Group("Security", "The time counts from when you leave the app.") {
                ChoiceLine(
                    "Lock", preferences.lockAfter,
                    Preferences.LOCK_CHOICES.map { it to if (it == 0) "Immediately" else "After ${Preferences.duration(it)}" },
                ) { preferences.lockAfter = it }
                ChoiceLine(
                    "Clear copied values", preferences.clipboardSeconds,
                    Preferences.CLIPBOARD_CHOICES.map { it to "After ${Preferences.duration(it)}" },
                ) { preferences.clipboardSeconds = it }
                ActionLine("Lock now", Icons.Rounded.Lock) { model.lock(byHand = true) }
            }
        }
        item {
            Group {
                ActionLine("Appearance", Icons.Rounded.Palette, trailing = opens) { navigator.open(Route.Appearance) }
                ActionLine("Folders", Icons.Rounded.Folder, trailing = opens) { navigator.open(Route.Folders) }
                ActionLine("About", Icons.Rounded.Info, trailing = opens) { navigator.open(Route.About) }
            }
        }
        item {
            Group {
                ActionLine("Sign out", Icons.AutoMirrored.Rounded.Logout, color = LocalPalette.current.danger) { asksToSignOut = true }
            }
        }
    }
    if (asksToSignOut) SignOutQuestion(model) { asksToSignOut = false }
}

@Composable
private fun Account(model: AppModel) {
    val palette = LocalPalette.current
    Group {
        Line(Modifier.semantics(mergeDescendants = true) {}) {
            Icon(Icons.Rounded.AccountCircle, null, Modifier.size(40.dp), palette.accent)
            Column {
                Text(model.account?.email.orEmpty(), maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.titleMedium)
                Text(
                    model.account?.server?.name.orEmpty(), color = palette.secondary, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        ActionLine("Sync now", Icons.Rounded.Sync, trailing = {
            if (model.isSyncing) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            else model.lastSync?.let {
                Text(
                    DateUtils.getRelativeTimeSpanString(it.toEpochMilli(), System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString(),
                    color = palette.secondary, style = MaterialTheme.typography.bodySmall,
                )
            }
        }) { model.scope.launch { model.sync(asked = true) } }
    }
}

@Composable
fun AppearanceScreen(preferences: Preferences, onBack: () -> Unit) = Page("Appearance", onBack) {
    item {
        Segments(Appearance.entries.map { it to it.title }, Appearance.of(preferences.appearance)) { preferences.appearance = it.id }
    }
    item {
        Group("Colours") {
            val chosen = ThemePair.of(preferences.pair)
            for (pair in ThemePair.entries) Line(
                Modifier.selectable(pair == chosen, role = Role.RadioButton) { preferences.pair = pair.id },
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy((-8).dp)) {
                    for (color in listOf(pair.light.accent, pair.light.background, pair.dark.background, pair.dark.accent)) Row(
                        Modifier.size(26.dp).background(LocalPalette.current.line, CircleShape).padding(1.dp).clip(CircleShape)
                            .background(color),
                    ) {}
                }
                Text(pair.title, Modifier.weight(1f))
                if (pair == chosen) Icon(Icons.Rounded.Check, null, tint = LocalPalette.current.accent)
            }
        }
    }
}

@Composable
fun FoldersScreen(model: AppModel, onBack: () -> Unit) {
    val folders = model.vault?.folders.orEmpty()
    var isNaming by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<VaultFolder?>(null) }
    var deleting by remember { mutableStateOf<VaultFolder?>(null) }
    Page("Folders", onBack, actions = {
        IconButton({ editing = null; isNaming = true }) { Icon(Icons.Rounded.Add, "New folder") }
    }) {
        if (folders.isEmpty()) item { Empty("No folders", Icons.Rounded.Folder) }
        else item {
            Group(footer = "Deleting a folder keeps its items.") {
                for (folder in folders) ActionLine(folder.name, Icons.Rounded.Folder, trailing = {
                    IconButton({ deleting = folder }) { Icon(Icons.Rounded.Delete, "Delete ${folder.name}") }
                }) { editing = folder; isNaming = true }
            }
        }
    }
    if (isNaming) NameDialog(editing, { isNaming = false }) { name -> model.scope.launch { model.saveFolder(name, editing?.id) } }
    deleting?.let { folder ->
        Question("Delete “${folder.name}”?", "Deleting a folder keeps its items.", "Delete", { deleting = null }) {
            model.scope.launch { model.deleteFolder(folder.id) }
        }
    }
}

@Composable
private fun NameDialog(folder: VaultFolder?, onClose: () -> Unit, onSave: (String) -> Unit) {
    var name by remember { mutableStateOf(folder?.name.orEmpty()) }
    val focus = remember { FocusRequester() }
    AlertDialog(
        onDismissRequest = onClose, title = { Text(if (folder == null) "New folder" else "Rename folder") },
        text = {
            OutlinedTextField(
                name, { name = it }, Modifier.focusRequester(focus).tagged("folder-name"), label = { Text("Name") }, singleLine = true,
                keyboardOptions = KeyboardOptions(KeyboardCapitalization.Sentences),
            )
            LaunchedEffect(Unit) { focus.requestFocus() }
        },
        confirmButton = { TextButton({ onClose(); onSave(name.trim()) }, enabled = name.isNotBlank()) { Text("Save") } },
        dismissButton = { TextButton(onClose) { Text("Cancel") } },
    )
}

private val works = listOf(
    "Libraries" to R.raw.contents, "Apache License 2.0" to R.raw.licence_apache, "Bouncy Castle" to R.raw.licence_bouncy_castle,
    "EFF word list" to R.raw.licence_word_list, "Public suffix list" to R.raw.licence_public_suffixes,
    "Space Grotesk" to R.raw.space_grotesk_ofl,
)

@Composable
fun AboutScreen(navigator: Navigator) = Page("About", navigator::back) {
    item {
        Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp), Alignment.CenterHorizontally) {
            BrandMark(80.dp)
            Text("Krotri Vault", style = MaterialTheme.typography.headlineSmall)
            Text("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", color = LocalPalette.current.secondary)
            Text(
                "Krotri, built on Ky Technologies.", color = LocalPalette.current.secondary, textAlign = TextAlign.Center,
                style = MaterialTheme.typography.bodySmall,
            )
            LegalLinks()
        }
    }
    item {
        Group("Works by others") {
            for ((title, text) in works) ActionLine(title, null, trailing = {
                Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = LocalPalette.current.secondary)
            }) { navigator.open(Route.Text(title, text)) }
        }
    }
}

@Composable
fun TextScreen(page: Route.Text, onBack: () -> Unit) {
    val resources = LocalResources.current
    var paragraphs by remember { mutableStateOf(emptyList<String>()) }
    LaunchedEffect(page) {
        paragraphs = withContext(Dispatchers.IO) {
            resources.openRawResource(page.resource).bufferedReader().use { it.readText() }.trim().split("\n\n")
        }
    }
    Page(page.title, onBack) {
        items(paragraphs.size) { SelectionContainer(Modifier.fillMaxWidth()) { Text(paragraphs[it], style = MaterialTheme.typography.bodySmall) } }
    }
}
