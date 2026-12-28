package org.kysecurity.vault.app.ui

import androidx.activity.compose.BackHandler
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.app.Passkeys
import org.kysecurity.vault.model.FillTarget
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.adding
import org.kysecurity.vault.model.belongs
import org.kysecurity.vault.model.passkeys
import org.kysecurity.vault.tools.PasskeyCaller
import org.kysecurity.vault.tools.PasskeyCreation

@Composable
private fun Waiting() = Box(Modifier.fillMaxSize(), Alignment.Center) { CircularProgressIndicator() }

/** Shows [content] once it is sure who asks. */
@RequiresApi(34)
@Composable
fun PasskeyGate(
    model: AppModel, app: String, site: String, onClose: () -> Unit, check: suspend () -> Passkeys.Gate,
    content: @Composable (PasskeyCaller) -> Unit,
) {
    val label = remember { model.apps.label(app) }
    var tries by remember { mutableIntStateOf(0) }
    var gate by remember { mutableStateOf<Passkeys.Gate?>(null) }
    BackHandler(onBack = onClose)
    LaunchedEffect(tries) { gate = check() }
    when (val now = gate) {
        null -> Waiting()
        is Passkeys.Gate.Open -> content(now.caller)
        Passkeys.Gate.NewBrowser -> MarkPage(
            "Is $label a browser you trust?",
            "It asks for a passkey for $site. Only a real browser tells the truth about which site you are on. You are asked once.",
        ) {
            WideButton("Trust this browser", icon = Icons.Rounded.Language) {
                model.apps.approve(app, asBrowser = true)
                gate = null
                tries += 1
            }
            TextButton(onClose) { Text("Cancel") }
        }
        Passkeys.Gate.Closed -> MarkPage(
            "Passkey not used", "Krotri Vault could not make sure that $label may use passkeys of $site.",
        ) { WideButton("Close", icon = Icons.Rounded.Close, onClick = onClose) }
    }
}

/** Does [work] at once. What goes wrong is said before the screen closes. */
@Composable
fun PasskeyWork(model: AppModel, onClose: () -> Unit, work: suspend () -> Unit) {
    var problem by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        try {
            work()
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (error == VaultError.Cancelled) onClose() else problem = model.message(error)
        }
    }
    val text = problem ?: return Waiting()
    MarkPage("No sign-in", text) { WideButton("Close", icon = Icons.Rounded.Close, onClick = onClose) }
}

/** Where a new passkey goes: a login of the same site that has none, or one of its own. */
@Composable
fun SavePasskeyScreen(
    model: AppModel, creation: PasskeyCreation, onClose: () -> Unit, onKnown: () -> Unit, onSaved: (PasskeyCreation.Made) -> Unit,
) {
    val vault = model.vault ?: return
    val site = creation.site
    if (remember { vault.items.any { it.passkeys(site).any(creation::excludes) } }) {
        return MarkPage("You have a passkey here", "Your vault already holds a passkey for this account on $site.") {
            WideButton("Close", icon = Icons.Rounded.Close, onClick = onKnown)
        }
    }
    val made = remember { creation.make() }
    val fitting = remember(vault) { vault.items.filter { it.belongs(FillTarget.Site(site, true)) && vault.canTake(made.passkey, it) } }
    var replaces by remember { mutableStateOf<VaultItem?>(null) }
    var isBusy by remember { mutableStateOf(false) }

    fun save(item: VaultItem?) {
        if (isBusy) return
        isBusy = true
        model.scope.launch {
            try {
                if (item?.needsCheck == true || !model.wasJustUnlocked) model.presence.check("Save a passkey for $site")
                val content = item?.content ?: ItemContent(ItemKind.LOGIN, creation.siteName.ifBlank { site }, uris = listOf(LoginURI("https://$site")))
                    .with("username", creation.userName)
                // The site hears of the passkey only once the server has it, so that none is lost with this phone. That
                // this phone's copy may still lack it is no reason to turn it down: it would stay in the vault, unknown to the site.
                val outcome = model.save(
                    content.adding(made.passkey), item, item?.folderID, item?.isFavorite ?: false, item?.needsCheck ?: false,
                )
                if (outcome != AppModel.Outcome.FAILED) onSaved(made)
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                if (error != VaultError.Cancelled) model.problem = model.message(error)
            } finally {
                isBusy = false
            }
        }
    }

    Page("Save a passkey", onClose) {
        item(key = "what") {
            Group(footer = "With a passkey you sign in without a password. It is kept in your vault, so all your devices have it.") {
                FactLine("Site", site)
                if (creation.userName.isNotBlank()) FactLine("Account", creation.userName)
            }
        }
        item(key = "new") {
            WideButton("Save as a new login", icon = Icons.Rounded.Add, isBusy = isBusy, modifier = Modifier.tagged("new-login")) { save(null) }
        }
        section("Or add it to", fitting, model) { if (it.content?.hasPasskey == true) replaces = it else save(it) }
    }
    replaces?.let { item ->
        Question(
            "Replace the passkey?", "“${item.name}” already has a passkey for this account. The new one takes its place.",
            "Replace", { replaces = null },
        ) { save(item) }
    }
}
