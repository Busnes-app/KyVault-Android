package org.kysecurity.vault.app.ui

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.text.format.Formatter
import android.webkit.MimeTypeMap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material.icons.rounded.Unarchive
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.VerbatimTtsAnnotation
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withAnnotation
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import java.net.URI
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.CustomField
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemField
import org.kysecurity.vault.model.VaultAttachment
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.tools.OneTimeCode

@Composable
fun ItemScreen(model: AppModel, navigator: Navigator, page: Route.Item) {
    // Always the newest state: a sync can change or remove the item while it is on screen.
    val vault = model.vault ?: return
    val item = remember(vault) { vault.items.firstOrNull { it.id == page.id } }
        ?: return Page("", navigator::back) { item { Empty("This item is gone", Icons.Rounded.Delete) } }
    val content = item.content
    val isOpen = !item.needsCheck || page.isChecked
    var asksToDelete by remember { mutableStateOf(false) }
    var asksForFolder by remember { mutableStateOf(false) }
    var showsHistory by remember { mutableStateOf(false) }

    Page("", navigator::back, actions = {
        if (item.isDeleted) TextButton(
            { model.scope.launch { if (model.tell(model.restore(item), "Restored")) navigator.close(page) } }, enabled = item.canDelete,
        ) { Text("Restore") } else {
            IconButton({ model.scope.launch { model.place(item, item.folderID, !item.isFavorite) } }) {
                if (item.isFavorite) Icon(Icons.Rounded.Star, "Remove from favourites", tint = LocalPalette.current.accent)
                else Icon(Icons.Rounded.StarBorder, "Add to favourites")
            }
            if (item.canEdit && item.canSeeSecrets && content != null && isOpen) IconButton(
                { navigator.open(Route.Edit(item.kind, item, item.folderID)) }, Modifier.tagged("edit"),
            ) { Icon(Icons.Rounded.Edit, "Edit") }
        }
        MenuButton(Icons.Rounded.MoreVert, "More") { close ->
            if (!item.isDeleted && vault.folders.isNotEmpty()) MenuLine("Folder", Icons.Rounded.Folder) { close(); asksForFolder = true }
            if (!item.isDeleted) MenuLine(
                if (item.isArchived) "Take out of the archive" else "Archive",
                if (item.isArchived) Icons.Rounded.Unarchive else Icons.Rounded.Archive, isEnabled = item.canEdit,
            ) {
                close()
                model.scope.launch {
                    model.tell(model.archive(item, !item.isArchived), if (item.isArchived) "Taken out of the archive" else "Archived")
                }
            }
            MenuLine(if (item.isDeleted) "Delete forever" else "Move to trash", Icons.Rounded.Delete, isEnabled = item.canDelete) {
                close()
                asksToDelete = true
            }
        }
    }) {
        item {
            Header(
                item, vault.organizations.firstOrNull { it.id == item.organizationID }?.name,
                vault.folders.firstOrNull { it.id == item.folderID }?.name,
            )
        }
        if (content == null) item {
            Group { Line { Text("This phone can't read this item. Open it in the web vault.", color = LocalPalette.current.secondary) } }
        } else if (!isOpen) item { CheckFirst(model, page) }
        else details(item, content, model, showsHistory) { showsHistory = it }
        val canEditFiles = !item.isDeleted && item.canEdit && content != null
        if (isOpen && (item.files.isNotEmpty() || canEditFiles)) item { Files(model, item, canEditFiles) }
        item { Facts(item) }
    }

    if (asksToDelete) Question(
        if (item.isDeleted) "Delete this item forever?" else "Move this item to the trash?", null,
        if (item.isDeleted) "Delete forever" else "Move to trash", { asksToDelete = false },
    ) {
        model.scope.launch {
            val outcome = if (item.isDeleted) model.deleteForever(item) else model.trash(item)
            if (model.tell(outcome, if (item.isDeleted) "Deleted" else "Moved to the trash")) navigator.close(page)
        }
    }
    if (asksForFolder) ChoiceDialog(
        "Folder", item.folderID, listOf(null to "No folder") + vault.folders.map { it.id to it.name }, { asksForFolder = false },
    ) { folder -> model.scope.launch { model.place(item, folder, item.isFavorite) } }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Header(item: VaultItem, organization: String?, folder: String?) = Column(
    Modifier.fillMaxWidth().padding(bottom = 6.dp).semantics(mergeDescendants = true) { heading() },
    Arrangement.spacedBy(12.dp), Alignment.CenterHorizontally,
) {
    ItemTile(item, 72.dp)
    Text(item.name, textAlign = TextAlign.Center, style = MaterialTheme.typography.headlineSmall)
    if (organization != null || folder != null) FlowRow(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        organization?.let { Place(it, Icons.Rounded.Group) }
        folder?.let { Place(it, Icons.Rounded.Folder) }
    }
}

@Composable
private fun Place(name: String, icon: ImageVector) = Row(
    horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically,
) {
    Icon(icon, null, Modifier.size(16.dp), LocalPalette.current.secondary)
    Text(name, color = LocalPalette.current.secondary, style = MaterialTheme.typography.bodySmall)
}

@Composable
private fun CheckFirst(model: AppModel, page: Route.Item) = Column(
    verticalArrangement = Arrangement.spacedBy(14.dp), horizontalAlignment = Alignment.CenterHorizontally,
) {
    Text(
        "This item asks for another check before it is shown.", color = LocalPalette.current.secondary, textAlign = TextAlign.Center,
    )
    WideButton("Show", icon = Icons.Rounded.Fingerprint) {
        model.scope.launch {
            try {
                model.presence.check("Show this item")
                page.isChecked = true
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                if (error != VaultError.Cancelled) model.problem = model.message(error)
            }
        }
    }
}

private fun LazyListScope.details(
    item: VaultItem, content: ItemContent, model: AppModel, showsHistory: Boolean, onHistory: (Boolean) -> Unit,
) {
    val shown = item.kind.fields.filter { content[it.id].isNotEmpty() && it.id != "totp" }
    if (shown.isNotEmpty() || content.totp.isNotEmpty()) item {
        Group(footer = if (item.canSeeSecrets) null else "Your organisation hides the passwords of this item.") {
            for (field in shown) ValueLine(
                model, field.label, content[field.id], field.style, field.style.isSecret && !item.canSeeSecrets,
            )
            if (item.canSeeSecrets && content.totp.isNotEmpty()) CodeLine(model, content.totp)
        }
    }
    if (content.hasPasskey) item {
        Group {
            for (passkey in content.passkeys) FactLine("Passkey", passkey.userName.ifBlank { passkey.site })
            if (content.passkeys.isEmpty()) Line { Text("Has a passkey", Modifier.weight(1f)) }
        }
    }
    if (content.uris.isNotEmpty()) item {
        Group("Websites") { for (uri in content.uris) WebsiteLine(model, uri.uri) }
    }
    if (content.fields.isNotEmpty()) item {
        Group("More fields") {
            for (field in content.fields) when (field.kind) {
                CustomField.Kind.BOOLEAN -> FactLine(field.name, if (field.value == "true") "On" else "Off")
                CustomField.Kind.LINKED -> FactLine(field.name, "Linked field")
                CustomField.Kind.TEXT -> ValueLine(model, field.name, field.value, ItemField.Style.TEXT)
                CustomField.Kind.HIDDEN ->
                    ValueLine(model, field.name, field.value, ItemField.Style.SECRET, !item.canSeeSecrets)
            }
        }
    }
    if (content.notes.isNotEmpty()) item {
        Group("Notes") { Line { SelectionContainer(Modifier.weight(1f)) { Text(content.notes) } } }
    }
    if (item.canSeeSecrets && content.history.isNotEmpty()) item {
        Group {
            ActionLine("Earlier passwords", null, trailing = {
                Icon(if (showsHistory) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, if (showsHistory) "Close" else "Open")
            }) { onHistory(!showsHistory) }
            if (showsHistory) for (old in content.history) {
                ValueLine(model, old.date?.let(::shown) ?: "Earlier", old.password, ItemField.Style.PASSWORD)
            }
        }
    }
}

@Composable
private fun Facts(item: VaultItem) {
    val facts = listOfNotNull(item.changed?.let { "Changed" to it }, item.created?.let { "Created" to it })
    if (facts.isEmpty()) return
    Group { for ((title, date) in facts) FactLine(title, shown(date)) }
}

/** A file is written to a place the person chooses, and opened from there. No readable copy stays in this app. */
@Composable
private fun Files(model: AppModel, item: VaultItem, canEditFiles: Boolean) {
    val context = LocalContext.current
    var wanted by remember { mutableStateOf<VaultAttachment?>(null) }
    var isBusy by remember { mutableStateOf(false) }
    var isAttaching by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<VaultAttachment?>(null) }
    var asksToRemove by remember { mutableStateOf<VaultAttachment?>(null) }
    var saved by remember { mutableStateOf<Uri?>(null) }
    var warns by remember { mutableStateOf(false) }
    val busy = isBusy || isAttaching || removing != null
    val create = rememberLauncherForActivityResult(CreateDocument("*/*")) { place ->
        val file = wanted
        if (place != null && file != null) model.scope.launch {
            isBusy = true
            if (model.save(file, item, place)) saved = place
            isBusy = false
        }
    }
    val pick = rememberLauncherForActivityResult(OpenDocument()) { chosen ->
        if (chosen != null) model.scope.launch {
            isAttaching = true
            model.tell(model.attach(item, chosen), "File attached")
            isAttaching = false
        }
    }
    Group("Files") {
        for (file in item.files) {
            val name = file.name
            Line(Modifier.tagged("file"), if (name == null || busy) null else ({
                if ((file.size ?: 0) > VaultAttachment.SIZE_LIMIT) model.problem = "This file is too large for the app. Open it in the web vault."
                else { wanted = file; warns = true }
            })) {
                Icon(Icons.Rounded.AttachFile, null, tint = LocalPalette.current.secondary)
                Column(Modifier.weight(1f)) {
                    Text(name ?: "Open this file in the web vault")
                    file.size?.let {
                        Text(
                            Formatter.formatShortFileSize(context, it), color = LocalPalette.current.secondary,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                if ((isBusy && wanted == file) || removing == file) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                } else {
                    if (name != null) Icon(Icons.Rounded.Download, "Save", tint = LocalPalette.current.secondary)
                    if (canEditFiles) IconButton({ asksToRemove = file }, enabled = !busy) {
                        Icon(Icons.Rounded.Delete, "Remove ${name ?: "file"}", tint = LocalPalette.current.danger)
                    }
                }
            }
        }
        if (canEditFiles) {
            if (isAttaching) Line {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                Text("Attaching file", Modifier.weight(1f))
            } else ActionLine("Attach a file", Icons.Rounded.Add, Modifier.tagged("attach-file")) {
                if (!busy) model.chooseFile { pick.launch(arrayOf("*/*")) }
            }
        }
    }
    if (warns) Question(
        "Save without encryption?", "Anybody who can open the place you choose can read this file there.", "Choose a place", { warns = false },
    ) {
        val name = wanted?.name.orEmpty().map { if (it == '/' || it.isISOControl()) '_' else it }.joinToString("")
        model.chooseFile { create.launch(name) }
    }
    asksToRemove?.let { file ->
        val label = file.name?.let { "“$it”" } ?: "this file"
        Question("Remove $label?", "The file will be deleted from this item.", "Remove", { asksToRemove = null }) {
            model.scope.launch {
                removing = file
                model.tell(model.removeAttachment(item, file), "File removed")
                removing = null
            }
        }
    }
    saved?.let { place ->
        Question("File saved", "It is not encrypted there. Delete it when you don't need it any more.", "Open", { saved = null }, "Done") {
            val type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(wanted?.name.orEmpty().substringAfterLast('.', "").lowercase())
            try {
                context.startActivity(
                    Intent(Intent.ACTION_VIEW).setDataAndType(place, type ?: "*/*").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                )
            } catch (_: ActivityNotFoundException) {
                model.problem = "This phone has no app that opens this file."
            }
        }
    }
}

private val dates = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
private fun shown(date: Instant): String = dates.format(date.atZone(ZoneId.systemDefault()))

private val monospaced = setOf(
    ItemField.Style.SECRET, ItemField.Style.SECRET_DIGITS, ItemField.Style.NUMBER, ItemField.Style.DIGITS, ItemField.Style.CODE,
)

/** One value: a tap copies it. [isHidden]: the person may not see it, so there is nothing to show or copy. */
@Composable
fun ValueLine(model: AppModel, label: String, value: String, style: ItemField.Style, isHidden: Boolean = false) {
    var isShown by remember(value) { mutableStateOf(false) }
    val isMasked = style.isSecret && !isShown || isHidden
    val palette = LocalPalette.current
    Line(onClick = null) {
        Column(
            Modifier.weight(1f).heightIn(min = 40.dp).then(
                if (isHidden) Modifier else Modifier.clickable(onClickLabel = "Copy", role = Role.Button) {
                    model.copy(value, label.ifEmpty { "Value" })
                }
            ),
            Arrangement.spacedBy(3.dp, Alignment.CenterVertically),
        ) {
            if (label.isNotEmpty()) Text(label, color = palette.secondary, style = MaterialTheme.typography.bodySmall)
            when {
                isMasked -> Text("••••••••••", Modifier.semantics { contentDescription = "Hidden" })
                style == ItemField.Style.PASSWORD -> PasswordText(value)
                else -> Text(value, fontFamily = if (style in monospaced) FontFamily.Monospace else null)
            }
        }
        if (style.isSecret && !isHidden) RevealButton(isShown) { isShown = it }
    }
}

/** A password in which letters, digits and symbols can be told apart, and which a screen reader spells out. */
@Composable
fun PasswordText(password: String, modifier: Modifier = Modifier, style: TextStyle = MaterialTheme.typography.bodyLarge) {
    val palette = LocalPalette.current
    val text = remember(password, palette) { colored(password, palette.accent, palette.danger) }
    Text(text, modifier, fontFamily = FontFamily.Monospace, style = style)
}

private fun colored(password: String, digits: Color, symbols: Color): AnnotatedString = buildAnnotatedString {
    withAnnotation(VerbatimTtsAnnotation(password)) {
        var index = 0
        while (index < password.length) {
            val point = password.codePointAt(index)
            val one = String(Character.toChars(point))
            when {
                Character.isDigit(point) -> withStyle(SpanStyle(digits)) { append(one) }
                Character.isLetter(point) -> append(one)
                else -> withStyle(SpanStyle(symbols)) { append(one) }
            }
            index += one.length
        }
    }
}

/** The current code of an authenticator key, with the time it has left. */
@Composable
private fun CodeLine(model: AppModel, secret: String) {
    val code = remember(secret) { OneTimeCode.parse(secret) }
        ?: return FactLine("Verification code", "The key can't be read")
    var now by remember { mutableStateOf(Instant.now()) }
    LaunchedEffect(code) {
        while (true) {
            now = Instant.now()
            delay(1000 - System.currentTimeMillis() % 1000)
        }
    }
    val palette = LocalPalette.current
    val left = code.secondsLeft(now)
    val digits = remember(code, now.epochSecond / code.period) { code.code(now) }
    val copy = { model.copy(code.code(), "Code") }
    Line(
        // The seconds are left out: a screen reader would start again with every one of them.
        Modifier.clearAndSetSemantics {
            contentDescription = "Verification code ${digits.toList().joinToString(" ")}"
            onClick("Copy") { copy(); true }
        },
        copy,
    ) {
        Column(Modifier.weight(1f), Arrangement.spacedBy(3.dp)) {
            Text("Verification code", color = palette.secondary, style = MaterialTheme.typography.bodySmall)
            Text(
                OneTimeCode.grouped(digits), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold,
                style = MaterialTheme.typography.titleLarge,
            )
        }
        Box(Modifier.size(36.dp), Alignment.Center) {
            val color = if (left <= 5) palette.danger else palette.accent
            CircularProgressIndicator({ left / code.period.toFloat() }, Modifier.size(36.dp), color, 3.dp, palette.line)
            Text("$left", style = MaterialTheme.typography.labelSmall)
        }
    }
}

/** Only web addresses open: an item could hold any other kind. */
private fun website(uri: String): String? {
    val address = if ("://" in uri) uri else "https://$uri"
    val parsed = runCatching { URI(address) }.getOrNull() ?: return null
    return address.takeIf { parsed.scheme?.lowercase() in setOf("https", "http") && !parsed.host.isNullOrEmpty() }
}

@Composable
private fun WebsiteLine(model: AppModel, uri: String) {
    val links = LocalUriHandler.current
    Line {
        Text(
            uri, Modifier.weight(1f).heightIn(min = 24.dp).clickable(onClickLabel = "Copy", role = Role.Button) { model.copy(uri, "Address") },
            maxLines = 2, overflow = TextOverflow.Ellipsis,
        )
        website(uri)?.let { address ->
            IconButton({ runCatching { links.openUri(address) }.onFailure { model.problem = "No browser can open this address." } }) {
                Icon(Icons.AutoMirrored.Rounded.OpenInNew, "Open")
            }
        }
    }
}
