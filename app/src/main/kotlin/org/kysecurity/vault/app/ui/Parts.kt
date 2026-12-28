package org.kysecurity.vault.app.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.FlowRowScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.kysecurity.vault.app.R

private val PAGE_GAP = 18.dp

/** A page: a bar with its name, and groups of lines below it. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Page(
    title: String,
    onBack: (() -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
    floating: @Composable () -> Unit = {},
    state: LazyListState = remember { LazyListState() },
    bottom: Dp = 0.dp,
    around: @Composable (@Composable () -> Unit) -> Unit = { it() },
    content: LazyListScope.() -> Unit,
) {
    val palette = LocalPalette.current
    Scaffold(
        containerColor = palette.background,
        topBar = {
            TopAppBar(
                title = {
                    Text(title, Modifier.semantics { heading() }, maxLines = 1, overflow = TextOverflow.Ellipsis)
                },
                navigationIcon = {
                    if (onBack != null) IconButton(onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Back") }
                },
                actions = actions,
                colors = TopAppBarDefaults.topAppBarColors(containerColor = palette.background, scrolledContainerColor = palette.background),
            )
        },
        floatingActionButton = floating,
    ) { inner ->
        val direction = LocalLayoutDirection.current
        Box(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding()).imePadding(), Alignment.TopCenter) {
            around {
                LazyColumn(
                    Modifier.fillMaxSize().widthIn(max = 640.dp), state,
                    PaddingValues(
                        start = 16.dp + inner.calculateStartPadding(direction), top = 4.dp,
                        end = 16.dp + inner.calculateEndPadding(direction), bottom = 24.dp + inner.calculateBottomPadding() + bottom,
                    ),
                    verticalArrangement = Arrangement.spacedBy(PAGE_GAP), horizontalAlignment = Alignment.CenterHorizontally,
                    content = content,
                )
            }
        }
    }
}

/** Lines that belong together. Each [Line] paints itself; the gaps between them are the dividers. */
@Composable
fun Group(header: String? = null, footer: String? = null, content: @Composable ColumnScope.() -> Unit) {
    val palette = LocalPalette.current
    Column(Modifier.fillMaxWidth()) {
        if (header != null) Header(header)
        Column(
            Modifier.fillMaxWidth().clip(MaterialTheme.shapes.large).background(palette.line),
            Arrangement.spacedBy(1.dp), content = content,
        )
        if (footer != null) Text(
            footer, Modifier.padding(horizontal = 16.dp, vertical = 8.dp), palette.secondary,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
fun Header(text: String) = Text(
    text, Modifier.padding(start = 16.dp, bottom = 8.dp).semantics { heading() }, LocalPalette.current.secondary,
    style = MaterialTheme.typography.titleSmall,
)

@Composable
fun Line(modifier: Modifier = Modifier, onClick: (() -> Unit)? = null, content: @Composable RowScope.() -> Unit) = Row(
    Modifier.fillMaxWidth().background(LocalPalette.current.surface)
        .then(if (onClick == null) Modifier else Modifier.clickable(role = Role.Button, onClick = onClick))
        .then(modifier).heightIn(min = 56.dp).padding(horizontal = 16.dp, vertical = 10.dp),
    Arrangement.spacedBy(14.dp), Alignment.CenterVertically, content,
)

/** A line with a symbol that opens or does something. */
@Composable
fun ActionLine(
    title: String, icon: ImageVector?, modifier: Modifier = Modifier, color: Color = LocalPalette.current.text,
    detail: String? = null, trailing: @Composable () -> Unit = {}, onClick: () -> Unit,
) = Line(modifier, onClick) {
    if (icon != null) Icon(icon, null, tint = if (color == LocalPalette.current.text) LocalPalette.current.accent else color)
    if (detail == null) Text(title, Modifier.weight(1f), color)
    else Apart {
        Text(title, Modifier.padding(end = 14.dp), color)
        Text(detail, Modifier.align(Alignment.CenterVertically), LocalPalette.current.secondary, style = MaterialTheme.typography.bodySmall)
    }
    trailing()
}

@Composable
fun SwitchLine(title: String, isOn: Boolean, onChange: (Boolean) -> Unit) =
    Line(Modifier.toggleable(isOn, role = Role.Switch, onValueChange = onChange)) {
        Text(title, Modifier.weight(1f))
        Switch(isOn, null)
    }

@Composable
fun FactLine(title: String, value: String) = Line(Modifier.semantics(mergeDescendants = true) {}) {
    Apart {
        Text(title, Modifier.padding(end = 14.dp), LocalPalette.current.secondary)
        Text(value)
    }
}

/** Two texts at the two ends of a line, or below each other where they don't fit, as with large text. */
@Composable
private fun RowScope.Apart(content: @Composable FlowRowScope.() -> Unit) = FlowRow(
    Modifier.weight(1f), Arrangement.SpaceBetween, Arrangement.spacedBy(2.dp), content = content,
)

/** True where the person has asked for text so large that things side by side no longer fit. */
@Composable
fun hasLargeText(): Boolean = LocalDensity.current.fontScale > 1.3f

/** A line that shows a choice and offers the others in a dialog. */
@Composable
fun <T> ChoiceLine(title: String, value: T, choices: List<Pair<T, String>>, onChange: (T) -> Unit) {
    var isOpen by remember { mutableStateOf(false) }
    Line(onClick = { isOpen = true }) {
        Apart {
            Text(title, Modifier.padding(end = 14.dp))
            Text(choices.firstOrNull { it.first == value }?.second.orEmpty(), color = LocalPalette.current.secondary)
        }
    }
    if (isOpen) ChoiceDialog(title, value, choices, { isOpen = false }, onChange)
}

@Composable
fun <T> ChoiceDialog(title: String, value: T, choices: List<Pair<T, String>>, onClose: () -> Unit, onChange: (T) -> Unit) =
    AlertDialog(
        onDismissRequest = onClose, title = { Text(title) }, confirmButton = { TextButton(onClose) { Text("Close") } },
        text = {
            LazyColumn {
                items(choices.size) { index ->
                    val (choice, name) = choices[index]
                    Row(
                        Modifier.fillMaxWidth().clip(MaterialTheme.shapes.small)
                            .selectable(choice == value, role = Role.RadioButton) { onClose(); if (choice != value) onChange(choice) }
                            .heightIn(min = 48.dp).padding(horizontal = 4.dp),
                        Arrangement.spacedBy(12.dp), Alignment.CenterVertically,
                    ) {
                        RadioButton(choice == value, null)
                        Text(name, style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
        },
    )

/** The main action of a screen, across its width. */
@Composable
fun WideButton(
    title: String, modifier: Modifier = Modifier, icon: ImageVector? = null, isBusy: Boolean = false, isPlain: Boolean = false,
    isEnabled: Boolean = true, onClick: () -> Unit,
) {
    val content: @Composable RowScope.() -> Unit = {
        if (isBusy) CircularProgressIndicator(Modifier.size(20.dp), LocalPalette.current.secondary, 2.dp)
        else if (icon != null) Icon(icon, null, Modifier.size(20.dp))
        if (isBusy || icon != null) Spacer(Modifier.width(10.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
    }
    val wide = modifier.fillMaxWidth().heightIn(min = 52.dp)
    if (isPlain) OutlinedButton(onClick, wide, isEnabled && !isBusy, content = content)
    else Button(onClick, wide, isEnabled && !isBusy, content = content)
}

@Composable
fun ProblemDialog(text: String?, onClose: () -> Unit) {
    if (text != null) AlertDialog(
        onDismissRequest = onClose, title = { Text("Vault") }, text = { Text(text) },
        confirmButton = { TextButton(onClose) { Text("OK") } },
    )
}

/** Asks before something that can't simply be undone. */
@Composable
fun Question(
    title: String, text: String?, action: String, onClose: () -> Unit, dismiss: String = "Cancel", onYes: () -> Unit,
) = AlertDialog(
    onDismissRequest = onClose, title = { Text(title) }, text = text?.let { { Text(it) } },
    confirmButton = {
        TextButton({ onClose(); onYes() }) { Text(action, color = LocalPalette.current.danger) }
    },
    dismissButton = { TextButton(onClose) { Text(dismiss) } },
)

@Composable
fun RevealButton(isShown: Boolean, onChange: (Boolean) -> Unit) = IconButton({ onChange(!isShown) }) {
    Icon(if (isShown) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, if (isShown) "Hide" else "Show")
}

/** What a field takes, for the keyboard. */
enum class Input(val type: KeyboardType, val capitals: KeyboardCapitalization = KeyboardCapitalization.None) {
    WORDS(KeyboardType.Text, KeyboardCapitalization.Words), SENTENCES(KeyboardType.Text, KeyboardCapitalization.Sentences),
    PLAIN(KeyboardType.Ascii), ADDRESS(KeyboardType.Uri), EMAIL(KeyboardType.Email), PHONE(KeyboardType.Phone),
    DIGITS(KeyboardType.Number), SECRET(KeyboardType.Password), SECRET_DIGITS(KeyboardType.NumberPassword),
}

/** A field as a line of a [Group]. Secret ones are hidden until asked for, and the keyboard learns nothing from them. */
@Composable
fun InputLine(
    label: String, value: String, onChange: (String) -> Unit, modifier: Modifier = Modifier, input: Input = Input.WORDS,
    placeholder: String? = null, isEnabled: Boolean = true, lines: Int = 1, action: ImeAction = ImeAction.Next,
    onAction: (() -> Unit)? = null, trailing: (@Composable () -> Unit)? = null,
) {
    val palette = LocalPalette.current
    val isSecret = input == Input.SECRET || input == Input.SECRET_DIGITS
    var isShown by remember { mutableStateOf(false) }
    TextField(
        value, onChange, modifier.fillMaxWidth(), enabled = isEnabled,
        textStyle = MaterialTheme.typography.bodyLarge.let { if (isSecret) it.copy(fontFamily = FontFamily.Monospace) else it },
        label = { Text(label) }, placeholder = placeholder?.let { { Text(it) } },
        trailingIcon = if (!isSecret && trailing == null) null else ({
            Row {
                if (isSecret) RevealButton(isShown) { isShown = it }
                trailing?.invoke()
            }
        }),
        visualTransformation = if (isSecret && !isShown) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            capitalization = input.capitals, autoCorrectEnabled = input == Input.SENTENCES, keyboardType = input.type,
            imeAction = if (lines > 1) ImeAction.Default else action,
        ),
        keyboardActions = if (onAction == null) KeyboardActions.Default else KeyboardActions { onAction() },
        singleLine = lines == 1, minLines = lines,
        shape = RoundedCornerShape(0.dp),
        colors = TextFieldDefaults.colors(
            focusedContainerColor = palette.surface, unfocusedContainerColor = palette.surface,
            disabledContainerColor = palette.surface, disabledTextColor = palette.secondary,
            disabledLabelColor = palette.secondary, focusedIndicatorColor = palette.accent,
            unfocusedIndicatorColor = Color.Transparent, disabledIndicatorColor = Color.Transparent,
        ),
    )
}

/** A button with a menu. */
@Composable
fun MenuButton(
    icon: ImageVector, label: String, modifier: Modifier = Modifier, items: @Composable ColumnScope.(close: () -> Unit) -> Unit,
) {
    var isOpen by remember { mutableStateOf(false) }
    Box {
        IconButton({ isOpen = true }, modifier) { Icon(icon, label) }
        DropdownMenu(isOpen, { isOpen = false }) { items { isOpen = false } }
    }
}

@Composable
fun MenuLine(title: String, icon: ImageVector?, isChosen: Boolean = false, isEnabled: Boolean = true, onClick: () -> Unit) =
    DropdownMenuItem(
        text = { Text(title, color = if (isChosen) LocalPalette.current.accent else Color.Unspecified) }, onClick = onClick,
        leadingIcon = icon?.let { { Icon(it, null, tint = LocalPalette.current.accent) } }, enabled = isEnabled,
        modifier = Modifier.semantics { if (isChosen) this[androidx.compose.ui.semantics.SemanticsProperties.Selected] = true },
    )

/** What a page says when it has nothing to show. */
@Composable
fun Empty(title: String, icon: ImageVector, text: String? = null, action: @Composable () -> Unit = {}) = Column(
    Modifier.fillMaxWidth().padding(vertical = 64.dp, horizontal = 24.dp), Arrangement.spacedBy(12.dp), Alignment.CenterHorizontally,
) {
    Icon(icon, null, Modifier.size(44.dp), LocalPalette.current.secondary)
    Text(title, textAlign = TextAlign.Center, style = MaterialTheme.typography.titleLarge)
    if (text != null) Text(text, color = LocalPalette.current.secondary, textAlign = TextAlign.Center)
    action()
}

@Composable
fun BrandMark(size: Dp) = Box(
    Modifier.size(size).clip(RoundedCornerShape(size * 0.225f)).background(Color(0xFF5B4482)), Alignment.Center,
) { Image(painterResource(R.drawable.brand_mark), null, Modifier.size(size * 0.74f)) }

/** A name for the walkthrough on the emulator. */
fun Modifier.tagged(name: String): Modifier = testTag(name)

/** Moves an entry of a page up to the one before it, unless it [isFirst] of its group. */
fun Modifier.joined(isFirst: Boolean): Modifier = if (isFirst) this else layout { measurable, limits ->
    val content = measurable.measure(limits)
    val gap = PAGE_GAP.roundToPx()
    layout(content.width, (content.height - gap).coerceAtLeast(0)) { content.place(0, -gap) }
}
