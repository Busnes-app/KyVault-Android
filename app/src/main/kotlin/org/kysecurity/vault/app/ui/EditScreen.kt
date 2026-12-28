package org.kysecurity.vault.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.RemoveCircleOutline
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.CustomField
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemField
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.LoginURI

private data class Draft(val content: ItemContent, val folderID: String?, val favorite: Boolean, val needsCheck: Boolean) {
    override fun toString() = "Draft"
}

private val ItemField.Style.input: Input get() = when (this) {
    ItemField.Style.TEXT -> Input.WORDS
    ItemField.Style.USERNAME, ItemField.Style.EMAIL -> Input.EMAIL
    ItemField.Style.PHONE -> Input.PHONE
    ItemField.Style.DIGITS, ItemField.Style.NUMBER -> Input.DIGITS
    ItemField.Style.CODE -> Input.PLAIN
    ItemField.Style.PASSWORD, ItemField.Style.SECRET -> Input.SECRET
    ItemField.Style.SECRET_DIGITS -> Input.SECRET_DIGITS
}

/** [Route.Edit.base] is the item as it was when this opened. A sync meanwhile may change it, and then nothing is saved over it. */
@Composable
fun EditScreen(model: AppModel, navigator: Navigator, page: Route.Edit) {
    val base = page.base
    val original = remember {
        Draft(
            base?.content ?: ItemContent(page.kind, uris = if (page.kind == ItemKind.LOGIN) listOf(LoginURI()) else emptyList()),
            page.folderID, base?.isFavorite ?: false, base?.needsCheck ?: false,
        )
    }
    var draft by remember { mutableStateOf(original) }
    var isSaving by remember { mutableStateOf(false) }
    var asksToDiscard by remember { mutableStateOf(false) }
    var generates by remember { mutableStateOf(false) }
    val generator = remember { GeneratorState(model.preferences) }
    val name = remember { FocusRequester() }
    val content = draft.content
    val isChanged = draft != original

    fun edit(change: ItemContent.() -> ItemContent) { draft = draft.copy(content = draft.content.change()) }
    fun leave() { if (isSaving) return; if (isChanged) asksToDiscard = true else navigator.close(page) }
    fun save() {
        isSaving = true
        model.scope.launch {
            val saved = draft.content.copy(uris = draft.content.uris.filter { it.uri.isNotBlank() })
            if (model.save(saved, base, draft.folderID, draft.favorite, draft.needsCheck)) {
                navigator.close(page)
                model.show(if (base == null) "Saved" else "Changes saved")
            }
            isSaving = false
        }
    }

    if (generates) {
        BackHandler { generates = false }
        return GeneratorScreen(model, generator, onClose = { generates = false }) { password ->
            edit { with("password", password) }
            generates = false
        }
    }
    BackHandler { leave() }
    LaunchedEffect(Unit) { if (base == null && content.name.isEmpty()) name.requestFocus() }

    Page(if (base == null) "New ${page.kind.title.replaceFirstChar { if (page.kind == ItemKind.SSH_KEY) it else it.lowercaseChar() }}" else "Edit", ::leave, actions = {
        if (isSaving) CircularProgressIndicator(Modifier.padding(horizontal = 20.dp).size(22.dp), strokeWidth = 2.dp)
        else TextButton(::save, Modifier.tagged("save"), isChanged && content.name.isNotBlank()) { Text("Save") }
    }) {
        item {
            Group {
                InputLine(
                    "Name", content.name, { edit { copy(name = it) } }, Modifier.focusRequester(name).tagged("name"), Input.SENTENCES,
                )
            }
        }
        if (page.kind.fields.isNotEmpty()) item {
            Group {
                for (field in page.kind.fields) InputLine(
                    field.label, content[field.id], { edit { with(field.id, it) } }, Modifier.tagged(field.id), field.style.input,
                    trailing = if (field.style != ItemField.Style.PASSWORD) null else ({
                        IconButton({ generates = true }) { Icon(Icons.Rounded.AutoFixHigh, "Generate a password") }
                    }),
                )
            }
        }
        if (page.kind == ItemKind.LOGIN) item {
            Group("Websites") {
                content.uris.forEachIndexed { index, uri ->
                    InputLine(
                        "Website", uri.uri, { new -> edit { copy(uris = uris.changed(index) { it.copy(uri = new) }) } },
                        Modifier.tagged("website"), Input.ADDRESS, "example.com",
                        trailing = { RemoveButton("Remove website") { edit { copy(uris = uris.without(index)) } } },
                    )
                }
                ActionLine("Add website", Icons.Rounded.Add) { edit { copy(uris = uris + LoginURI()) } }
            }
        }
        if (content.passkeys.isNotEmpty()) item {
            Group("Passkeys", "The site keeps its half. Remove the passkey there too.") {
                content.passkeys.forEachIndexed { index, passkey ->
                    Line {
                        Text(passkey.userName.ifBlank { passkey.site }, Modifier.weight(1f))
                        RemoveButton("Remove passkey") { edit { copy(passkeys = passkeys.without(index)) } }
                    }
                }
            }
        }
        item {
            Group {
                InputLine(
                    "Notes", content.notes, { edit { copy(notes = it) } }, Modifier.tagged("notes"), Input.SENTENCES,
                    lines = if (page.kind == ItemKind.SECURE_NOTE) 8 else 3,
                )
            }
        }
        item {
            Group("More fields") {
                content.fields.forEachIndexed { index, field ->
                    CustomFieldLines(field, { new -> edit { copy(fields = fields.changed(index) { new }) } }) {
                        edit { copy(fields = fields.without(index)) }
                    }
                }
                AddField { edit { copy(fields = fields + it) } }
            }
        }
        item {
            Group {
                ChoiceLine(
                    "Folder", draft.folderID, listOf(null to "No folder") + model.vault?.folders.orEmpty().map { it.id to it.name },
                ) { draft = draft.copy(folderID = it) }
                SwitchLine("Favourite", draft.favorite) { draft = draft.copy(favorite = it) }
                SwitchLine("Ask for your screen lock again", draft.needsCheck) { draft = draft.copy(needsCheck = it) }
            }
        }
    }
    if (asksToDiscard) Question("Discard your changes?", null, "Discard changes", { asksToDiscard = false }) { navigator.close(page) }
}

private fun <T> List<T>.changed(index: Int, change: (T) -> T): List<T> = mapIndexed { at, one -> if (at == index) change(one) else one }
private fun <T> List<T>.without(index: Int): List<T> = filterIndexed { at, _ -> at != index }

@Composable
private fun RemoveButton(label: String, onClick: () -> Unit) =
    IconButton(onClick) { Icon(Icons.Rounded.RemoveCircleOutline, label, tint = LocalPalette.current.danger) }

@Composable
private fun CustomFieldLines(field: CustomField, onChange: (CustomField) -> Unit, onRemove: () -> Unit) = Column {
    InputLine("Label", field.name, { onChange(field.copy(name = it)) }, trailing = { RemoveButton("Remove field", onRemove) })
    val label = field.name.ifEmpty { "Value" }
    when (field.kind) {
        CustomField.Kind.BOOLEAN -> SwitchLine("On", field.value == "true") { onChange(field.copy(value = it.toString())) }
        CustomField.Kind.LINKED -> FactLine("Linked field", "")
        CustomField.Kind.HIDDEN -> InputLine(label, field.value, { onChange(field.copy(value = it)) }, input = Input.SECRET)
        CustomField.Kind.TEXT -> InputLine(label, field.value, { onChange(field.copy(value = it)) }, input = Input.SENTENCES)
    }
}

@Composable
private fun AddField(onAdd: (CustomField) -> Unit) {
    var isOpen by remember { mutableStateOf(false) }
    ActionLine("Add field", Icons.Rounded.Add, trailing = {
        DropdownMenu(isOpen, { isOpen = false }) {
            MenuLine("Text", null) { isOpen = false; onAdd(CustomField(kind = CustomField.Kind.TEXT)) }
            MenuLine("Hidden", null) { isOpen = false; onAdd(CustomField(kind = CustomField.Kind.HIDDEN)) }
            MenuLine("On or off", null) { isOpen = false; onAdd(CustomField(value = "false", kind = CustomField.Kind.BOOLEAN)) }
        }
    }) { isOpen = true }
}
