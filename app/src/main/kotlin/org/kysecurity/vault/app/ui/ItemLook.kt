package org.kysecurity.vault.app.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.CreditCard
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.QuestionMark
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.automirrored.rounded.StickyNote2
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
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
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.tools.OneTimeCode

val ItemKind.title: String get() = when (this) {
    ItemKind.LOGIN -> "Login"
    ItemKind.SECURE_NOTE -> "Note"
    ItemKind.CARD -> "Card"
    ItemKind.IDENTITY -> "Identity"
    ItemKind.SSH_KEY -> "SSH key"
    ItemKind.BANK_ACCOUNT -> "Bank account"
    ItemKind.DRIVERS_LICENSE -> "Driver's licence"
    ItemKind.PASSPORT -> "Passport"
}

val ItemKind.plural: String get() = when (this) {
    ItemKind.IDENTITY -> "Identities"
    ItemKind.DRIVERS_LICENSE -> "Driver's licences"
    else -> title + "s"
}

val ItemKind.icon: ImageVector get() = when (this) {
    ItemKind.LOGIN -> Icons.Rounded.Key
    ItemKind.SECURE_NOTE -> Icons.AutoMirrored.Rounded.StickyNote2
    ItemKind.CARD -> Icons.Rounded.CreditCard
    ItemKind.IDENTITY -> Icons.Rounded.Badge
    ItemKind.SSH_KEY -> Icons.Rounded.Terminal
    ItemKind.BANK_ACCOUNT -> Icons.Rounded.AccountBalance
    ItemKind.DRIVERS_LICENSE -> Icons.Rounded.DirectionsCar
    ItemKind.PASSPORT -> Icons.Rounded.Language
}

/** White on each of them reaches 4.5:1. */
private val tileColors = longArrayOf(
    0x5B4482, 0x2F5D8C, 0x1F6F6B, 0x4B6B37, 0x8A5A1C, 0xA04028, 0x882C5B, 0x4C42B3, 0x37617A, 0x7A4A3A,
)

/**
 * An item's tile: the first letter of a login in a colour of its own, a symbol for the rest. No website is asked for its
 * icon, because that would tell somebody which accounts a person has.
 */
@Composable
fun ItemTile(item: VaultItem, size: Dp = 42.dp) {
    val color = remember(item.name) {
        val sum = item.name.lowercase().codePoints().toArray().fold(7u) { sum, one -> sum * 31u + one.toUInt() }
        Color(0xFF000000 or tileColors[(sum % tileColors.size.toUInt()).toInt()])
    }
    val letter = item.name.firstOrNull(Char::isLetterOrDigit)
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.26f)).background(color).clearAndSetSemantics {}, Alignment.Center,
    ) {
        if (item.content == null) Icon(Icons.Rounded.QuestionMark, null, Modifier.size(size * 0.5f), Color.White)
        // Drawn in the size of the tile, which does not grow with the text.
        else if (item.kind == ItemKind.LOGIN && letter != null) Text(
            letter.uppercase(), color = Color.White, fontWeight = FontWeight.Bold,
            fontSize = with(LocalDensity.current) { (size * 0.48f).toSp() },
        )
        else Icon(item.kind.icon, null, Modifier.size(size * 0.5f), Color.White)
    }
}

/** Items that ask for a check first are copied from their own screen. */
val VaultItem.canCopyPassword: Boolean get() = canSeeSecrets && !needsCheck && content?.password.isNullOrEmpty().not()

/** An item in a list. Holding it offers to copy its parts. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ItemRow(item: VaultItem, model: AppModel, onClick: () -> Unit) {
    val palette = LocalPalette.current
    var isOpen by remember { mutableStateOf(false) }
    val content = item.content
    val code = if (item.canSeeSecrets && !item.needsCheck) content?.totp?.takeIf(String::isNotEmpty)?.let(OneTimeCode::parse) else null
    val hasMenu = item.kind == ItemKind.LOGIN && content != null &&
        (content.username.isNotEmpty() || item.canCopyPassword || code != null)
    Box(Modifier.fillMaxWidth().background(palette.surface)) {
        Row(
            Modifier.fillMaxWidth().combinedClickable(
                onLongClickLabel = if (hasMenu) "Copy" else null, onLongClick = if (hasMenu) ({ isOpen = true }) else null,
                onClick = onClick,
            ).heightIn(min = 66.dp).padding(horizontal = 16.dp, vertical = 10.dp),
            Arrangement.spacedBy(14.dp), Alignment.CenterVertically,
        ) {
            ItemTile(item)
            Column(Modifier.weight(1f), Arrangement.spacedBy(1.dp)) {
                Text(item.name, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                if (item.subtitle.isNotEmpty() && item.subtitle != item.name) Text(
                    item.subtitle, color = palette.secondary, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            if (item.organizationID != null) Icon(Icons.Rounded.Group, "From an organisation", Modifier.size(18.dp), palette.secondary)
            if (item.isFavorite) Icon(Icons.Rounded.Star, "Favourite", Modifier.size(18.dp), palette.accent)
        }
        DropdownMenu(isOpen, { isOpen = false }) {
            if (content != null && content.username.isNotEmpty()) {
                MenuLine("Copy username", null) { isOpen = false; model.copy(content.username, "Username") }
            }
            if (content != null && item.canCopyPassword) {
                MenuLine("Copy password", null) { isOpen = false; model.copy(content.password, "Password") }
            }
            if (code != null) MenuLine("Copy code", null) { isOpen = false; model.copy(code.code(), "Code") }
        }
    }
}
