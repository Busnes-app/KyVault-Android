package org.kysecurity.vault.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.CornerSize
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FilterList
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.FolderOff
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.VaultFolder
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.VaultOrganization

/** Which part of the vault the list shows. */
sealed interface Scope {
    data object All : Scope
    data object NoFolder : Scope
    data object Archive : Scope
    data object Trash : Scope
    data class Folder(val folder: VaultFolder) : Scope
    data class Organization(val organization: VaultOrganization) : Scope

    val title: String get() = when (this) {
        All -> "Vault"
        NoFolder -> "No folder"
        Archive -> "Archive"
        Trash -> "Trash"
        is Folder -> folder.name
        is Organization -> organization.name
    }

    fun holds(item: VaultItem): Boolean = when (this) {
        Trash -> item.isDeleted
        Archive -> item.isArchived && !item.isDeleted
        else -> !item.isDeleted && !item.isArchived && when (this) {
            NoFolder -> item.folderID == null
            is Folder -> item.folderID == folder.id
            is Organization -> item.organizationID == organization.id
            else -> true
        }
    }
}

/** What the list keeps while other pages are open. */
@Stable
class ListState {
    var scope by mutableStateOf<Scope>(Scope.All)
    var kind by mutableStateOf<ItemKind?>(null)
    var search by mutableStateOf("")
    val position = LazyListState()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ListScreen(model: AppModel, navigator: Navigator, state: ListState) {
    val vault = model.vault ?: return
    val scope = state.scope
    val inScope = remember(vault, scope) { vault.items.filter(scope::holds) }
    val kinds = remember(inScope) { ItemKind.entries.filter { kind -> inScope.any { it.kind == kind } } }
    val kind = state.kind?.takeIf { it in kinds }
    val search = state.search.trim()
    val shown = remember(inScope, kind, search) {
        inScope.filter { (kind == null || it.kind == kind) && (search.isEmpty() || it.matches(search)) }
    }
    val (favorites, rest) = remember(shown, search, scope) {
        if (search.isEmpty() && scope != Scope.Trash) shown.partition(VaultItem::isFavorite) else emptyList<VaultItem>() to shown
    }
    // The folder shown can be renamed or deleted elsewhere.
    LaunchedEffect(vault.folders, scope) {
        if (scope is Scope.Folder) state.scope = vault.folders.firstOrNull { it.id == scope.folder.id }?.let(Scope::Folder) ?: Scope.All
    }
    var isPulled by remember { mutableStateOf(false) }

    fun show(item: VaultItem) = navigator.open(Route.Item(item.id))
    fun add(kind: ItemKind) = navigator.open(Route.Edit(kind, null, (scope as? Scope.Folder)?.folder?.id))

    Page(
        scope.title, state = state.position, bottom = 72.dp,
        actions = { ScopeMenu(vault.folders, vault.organizations, scope) { state.scope = it; state.kind = null } },
        floating = { AddButton(::add) },
        around = { content ->
            PullToRefreshBox(isPulled, {
                model.scope.launch {
                    isPulled = true
                    model.sync(asked = true)
                    isPulled = false
                }
            }) { content() }
        },
    ) {
        item(key = "search") { SearchField(state.search) { state.search = it } }
        if (model.needsSignIn) item(key = "again") {
            Group {
                Line(Modifier.background(LocalPalette.current.warningSoft), { navigator.open(Route.SignInAgain) }) {
                    Icon(Icons.Rounded.Warning, null, tint = LocalPalette.current.warning)
                    Text("Sign in again to sync", style = MaterialTheme.typography.titleSmall)
                }
            }
        }
        if (kinds.size > 1) item(key = "kinds") { Kinds(kinds, kind) { state.kind = it } }
        section("Favourites", favorites, model, ::show)
        section(if (rest.size == 1) "1 item" else "${rest.size} items", rest, model, ::show)
        if (shown.isEmpty()) item(key = "empty") {
            when {
                search.isNotEmpty() -> Empty("Nothing found", Icons.Rounded.SearchOff, "Nothing here matches “$search”.")
                scope == Scope.Trash -> Empty("The trash is empty", Icons.Rounded.Delete)
                scope == Scope.Archive -> Empty("Nothing archived", Icons.Rounded.Archive)
                else -> Empty("Nothing here yet", Icons.Rounded.Lock, "Keep your first password safe.") {
                    Button({ add(ItemKind.LOGIN) }) { Text("Add a login") }
                }
            }
        }
    }
}

/** One lazy entry for each item, drawn as one group: a vault can hold thousands. */
fun LazyListScope.section(title: String, items: List<VaultItem>, model: AppModel, onClick: (VaultItem) -> Unit) {
    if (items.isEmpty()) return
    itemsIndexed(items, { _, item -> item.id }, { _, _ -> "item" }) { index, item ->
        val isFirst = index == 0
        val isLast = index == items.lastIndex
        // Closes the gap the page leaves between its groups.
        Column(Modifier.joined(isFirst)) {
            if (isFirst) Header(title) else HorizontalDivider(color = LocalPalette.current.line)
            val round = MaterialTheme.shapes.large
            val none = CornerSize(0.dp)
            Box(Modifier.clip(round.copy(
                topStart = if (isFirst) round.topStart else none, topEnd = if (isFirst) round.topEnd else none,
                bottomStart = if (isLast) round.bottomStart else none, bottomEnd = if (isLast) round.bottomEnd else none,
            ))) { ItemRow(item, model) { onClick(item) } }
        }
    }
}

@Composable
fun SearchField(search: String, hint: String = "Search your vault", onChange: (String) -> Unit) = TextField(
    search, onChange, Modifier.fillMaxWidth().tagged("search"), singleLine = true, shape = CircleShape,
    placeholder = { Text(hint) }, leadingIcon = { Icon(Icons.Rounded.Search, null) },
    trailingIcon = if (search.isEmpty()) null else ({
        IconButton({ onChange("") }) { Icon(Icons.Rounded.Close, "Clear the search") }
    }),
    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Text, imeAction = ImeAction.Search),
    colors = TextFieldDefaults.colors(
        focusedContainerColor = LocalPalette.current.surface, unfocusedContainerColor = LocalPalette.current.surface,
        focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
    ),
)

@Composable
private fun Kinds(kinds: List<ItemKind>, chosen: ItemKind?, onChoose: (ItemKind?) -> Unit) =
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), Arrangement.spacedBy(8.dp)) {
        val palette = LocalPalette.current
        for (kind in listOf(null) + kinds) FilterChip(
            kind == chosen, { onChoose(if (kind == chosen) null else kind) }, { Text(kind?.plural ?: "All") },
            leadingIcon = kind?.let { { Icon(it.icon, null, Modifier.size(18.dp)) } }, shape = CircleShape, border = null,
            colors = FilterChipDefaults.filterChipColors(
                containerColor = palette.surface, labelColor = palette.text, iconColor = palette.accent,
                selectedContainerColor = palette.accent, selectedLabelColor = palette.onAccent,
                selectedLeadingIconColor = palette.onAccent,
            ),
        )
    }

@Composable
private fun ScopeMenu(
    folders: List<VaultFolder>, organizations: List<VaultOrganization>, chosen: Scope, onChoose: (Scope) -> Unit,
) = MenuButton(Icons.Rounded.FilterList, "Filter") { close ->
    @Composable
    fun line(title: String, icon: ImageVector, scope: Scope) =
        MenuLine(title, icon, scope == chosen) { close(); onChoose(scope) }
    line("All items", Icons.Rounded.Layers, Scope.All)
    for (folder in folders) line(folder.name, Icons.Rounded.Folder, Scope.Folder(folder))
    if (folders.isNotEmpty()) line("No folder", Icons.Rounded.FolderOff, Scope.NoFolder)
    for (organization in organizations) line(organization.name, Icons.Rounded.Group, Scope.Organization(organization))
    HorizontalDivider(Modifier.padding(vertical = 4.dp), color = LocalPalette.current.line)
    line("Archive", Icons.Rounded.Archive, Scope.Archive)
    line("Trash", Icons.Rounded.Delete, Scope.Trash)
}

@Composable
private fun AddButton(onAdd: (ItemKind) -> Unit) {
    var isOpen by remember { mutableStateOf(false) }
    Box {
        FloatingActionButton(
            { isOpen = true }, Modifier.tagged("add"), containerColor = LocalPalette.current.accent,
            contentColor = LocalPalette.current.onAccent,
        ) { Icon(Icons.Rounded.Add, "Add") }
        DropdownMenu(isOpen, { isOpen = false }) {
            for (kind in ItemKind.creatable) MenuLine(kind.title, kind.icon) { isOpen = false; onAdd(kind) }
        }
    }
}
