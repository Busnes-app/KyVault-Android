package org.kysecurity.vault.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.app.FillForm
import org.kysecurity.vault.app.OtherApps.Trust
import org.kysecurity.vault.model.FillTarget
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.VaultItem
import org.kysecurity.vault.model.belongs
import org.kysecurity.vault.model.canAutoFill
import org.kysecurity.vault.model.valueFor
import org.kysecurity.vault.tools.SiteMatch

/**
 * The logins for one form: only those that surely belong there, and nothing to get around that. [site] is the page a
 * browser shows, null for an app. A single login is used at once.
 */
@Composable
fun FillScreen(model: AppModel, form: FillForm, site: FillTarget.Site?, onClose: () -> Unit, onFill: (ItemContent) -> Unit) {
    val vault = model.vault ?: return
    val apps = model.apps
    val asBrowser = site != null
    val label = remember { apps.label(form.app) }
    var trust by remember { mutableStateOf(apps.trust(form.app, asBrowser)) }
    val place = site?.host ?: label
    BackHandler(onBack = onClose)

    if (asBrowser && trust == Trust.NEW) return MarkPage("Is $label a browser you trust?", "It says that you are on $place. Only a real browser tells the truth about that. You are asked once.") {
        WideButton("Trust this browser", icon = Icons.Rounded.Language) {
            apps.approve(form.app, asBrowser = true)
            trust = apps.trust(form.app, asBrowser = true)
        }
        TextButton(onClose) { Text("Cancel") }
    }
    if (trust == null || trust == Trust.CHANGED) return MarkPage(
        "Not filled in", when {
            trust == null -> "Android does not say which app this is."
            asBrowser -> "$label is not signed by the same maker as the browser you know. If you trust it, forget the approved apps in the settings of Krotri Vault."
            else -> "$label is not signed by the same maker as the app you added before. If you trust it, add it to its login again."
        },
    ) { WideButton("Close", icon = Icons.Rounded.Close, onClick = onClose) }

    val usable = remember(vault) { vault.items.filter { item -> item.canAutoFill && form.fields.any { item.content?.valueFor(it.second) != null } } }
    val target by produceState<FillTarget?>(site, vault) { if (site == null) value = apps.target(form.app, usable, model.links) }
    val now = target ?: return Box(Modifier.fillMaxSize(), Alignment.Center) { CircularProgressIndicator() }
    val matching = remember(usable, now) { usable.filter { it.belongs(now) } }
    val hasPort = remember(usable, site) {
        site != null && usable.any { item -> item.content?.uris.orEmpty().any { SiteMatch.isOnAnotherPort(it, site.uri) } }
    }
    var isBusy by remember { mutableStateOf(false) }

    fun use(item: VaultItem) {
        val content = item.content ?: return
        if (isBusy) return
        isBusy = true
        model.scope.launch {
            try {
                if (item.needsCheck) model.presence.check("Fill in this item")
                onFill(content)
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                if (error != VaultError.Cancelled) model.problem = model.message(error)
            } finally {
                isBusy = false
            }
        }
    }

    LaunchedEffect(now) { matching.singleOrNull()?.let(::use) }

    Page("Fill in $place", onClose) {
        section("For $place", matching, model, ::use)
        if (matching.isEmpty()) item(key = "none") {
            Empty(
                "No login for $place", Icons.Rounded.Key,
                if (site != null) "Look at the address first: if you expected your login here, this may be an imitation of the real site. Only if you are sure, open Krotri Vault, edit the login and add ${site.uri} to its websites." +
                    if (hasPort) " A login saved with a port, such as :8443, needs that too, because Android does not say which port a page uses." else ""
                else "If you have one, open Krotri Vault, edit it and choose “Add app”. An app gets a login only after that, because any app can use the name of another one.",
            )
        }
    }
}
