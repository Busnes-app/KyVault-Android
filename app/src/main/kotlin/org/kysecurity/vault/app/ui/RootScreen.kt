package org.kysecurity.vault.app.ui

import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.withResumed
import kotlinx.coroutines.launch
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.Draft
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.VaultItem

/** The pages over the three tabs. */
sealed interface Route {
    /** [isChecked] goes with the page: opening the item again asks again. */
    class Item(val id: String) : Route { var isChecked by mutableStateOf(false) }

    /** [base] null is a new item. [draft]: what was begun before the vault was locked. */
    class Edit(val kind: ItemKind, val base: VaultItem?, val folderID: String?, val draft: Draft? = null) : Route
    class Text(val title: String, val resource: Int) : Route
    data object SignInAgain : Route
    data object Appearance : Route
    data object Folders : Route
    data object Files : Route
    data object About : Route
}

@Stable
class Navigator {
    val pages = mutableStateListOf<Route>()
    fun open(page: Route) { pages += page }
    fun back() { pages.removeLastOrNull() }

    /** Closes [page] if it is still open, whatever else has happened meanwhile. */
    fun close(page: Route) { pages -= page }
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun RootScreen(model: AppModel, opened: @Composable () -> Unit = { Opened(model) }) {
    val preferences = model.preferences
    VaultTheme(ThemePair.of(preferences.pair), Appearance.of(preferences.appearance)) {
        val palette = LocalPalette.current
        val activity = LocalActivity.current as? ComponentActivity
        LaunchedEffect(palette.isDark, activity) {
            // The system's own setting may be the other one.
            val clear = androidx.compose.ui.graphics.Color.Transparent.toArgb()
            val bars = if (palette.isDark) SystemBarStyle.dark(clear) else SystemBarStyle.light(clear, clear)
            activity?.enableEdgeToEdge(bars, bars)
        }
        Surface(Modifier.fillMaxSize().semantics { testTagsAsResourceId = true }, color = palette.background) {
            when (model.phase) {
                AppModel.Phase.STARTING -> Starting(model)
                AppModel.Phase.SIGNED_OUT -> SignedOut(model)
                AppModel.Phase.LOCKED -> Locked(model)
                // Nothing of what was open before a lock is shown after it.
                AppModel.Phase.OPEN -> key(model.openings) { opened() }
            }
            Toast(model.toast)
        }
        ProblemDialog(model.problem) { model.problem = null }
    }
}

@Composable
private fun Toast(text: String?) {
    // Keeps its words while it fades.
    var last by remember { mutableStateOf("") }
    if (text != null) last = text
    Box(Modifier.fillMaxSize().navigationBarsPadding().padding(bottom = 96.dp), Alignment.BottomCenter) {
        AnimatedVisibility(text != null, enter = fadeIn(), exit = fadeOut()) {
            Row(
                Modifier.background(LocalPalette.current.text, CircleShape).padding(horizontal = 18.dp, vertical = 12.dp)
                    .semantics { liveRegion = LiveRegionMode.Polite },
                Arrangement.spacedBy(10.dp), Alignment.CenterVertically,
            ) {
                Icon(Icons.Rounded.CheckCircle, null, Modifier.size(20.dp), LocalPalette.current.background)
                Text(last, color = LocalPalette.current.background, style = MaterialTheme.typography.titleSmall)
            }
        }
    }
}

/** A page with the mark in its middle and its buttons at the bottom. It scrolls when text is large. */
@Composable
fun MarkPage(title: String?, text: String?, buttons: @Composable ColumnScope.() -> Unit) = BoxWithConstraints(
    Modifier.fillMaxSize().safeDrawingPadding(), Alignment.TopCenter,
) {
    Column(
        Modifier.verticalScroll(rememberScrollState()).heightIn(min = maxHeight).widthIn(max = 460.dp).padding(24.dp),
        Arrangement.SpaceBetween, Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(1.dp))
        Column(Modifier.padding(vertical = 32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            BrandMark(108.dp)
            if (title != null) Text(
                title, Modifier.padding(top = 28.dp).semantics { heading() }, textAlign = TextAlign.Center,
                style = MaterialTheme.typography.headlineLarge,
            )
            if (text != null) Text(
                text, Modifier.padding(top = 8.dp), LocalPalette.current.secondary, textAlign = TextAlign.Center,
                style = MaterialTheme.typography.bodyLarge,
            )
        }
        Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp), Alignment.CenterHorizontally, buttons)
    }
}

@Composable
private fun Starting(model: AppModel) {
    if (!model.cannotStart) return Box(Modifier.fillMaxSize(), Alignment.Center) { BrandMark(96.dp) }
    var signsIn by remember { mutableStateOf(false) }
    if (signsIn) {
        BackHandler { signsIn = false }
        return SignInAgain(model) { signsIn = false }
    }
    MarkPage("Vault could not start", "Your vault is still on this phone. If trying again does not help, sign in again with the same account.") {
        WideButton("Try again", icon = Icons.Rounded.Refresh) { model.start() }
        WideButton("Sign in again", icon = Icons.Rounded.Key, isPlain = true, modifier = Modifier.tagged("sign-in-again")) { signsIn = true }
        SignOutButton(model)
    }
}

@Composable
private fun SignedOut(model: AppModel) {
    var usesOwnServer by remember { mutableStateOf(false) }
    if (usesOwnServer) {
        BackHandler { usesOwnServer = false }
        ServerSignIn(model) { usesOwnServer = false }
    } else MarkPage("Krotri Vault", "Your passwords, cards and notes. Only you hold the key.") {
        KrotriButton(model)
        if (!model.isSigningIn) WideButton("Use your own server", isPlain = true, modifier = Modifier.tagged("own-server")) {
            usesOwnServer = true
        }
        LegalLinks()
    }
}

@Composable
private fun Locked(model: AppModel) {
    var signsIn by remember { mutableStateOf(false) }
    if (signsIn && model.mayNeedSignIn) {
        BackHandler { signsIn = false }
        return SignInAgain(model) { signsIn = false }
    }
    val owner = LocalLifecycleOwner.current
    LaunchedEffect(owner) {
        if (model.lockedByHand || model.hasNoKey || model.cannotOpen) return@LaunchedEffect
        owner.lifecycle.withResumed {}
        model.scope.launch { model.unlock() }
    }
    MarkPage("Vault is locked", model.account?.email) {
        if (!model.hasNoKey) WideButton("Unlock", icon = Icons.Rounded.Fingerprint, isBusy = model.isUnlocking, modifier = Modifier.tagged("unlock")) {
            // Goes on when this screen gives way to the vault.
            model.scope.launch { model.unlock() }
        }
        if (model.mayNeedSignIn) WideButton(
            "Sign in again", icon = Icons.Rounded.Key, isPlain = !model.hasNoKey, modifier = Modifier.tagged("sign-in-again"),
        ) { signsIn = true }
        SignOutButton(model)
    }
}

@Composable
private fun SignOutButton(model: AppModel) {
    var asks by remember { mutableStateOf(false) }
    TextButton({ asks = true }) { Text("Sign out") }
    if (asks) SignOutQuestion(model) { asks = false }
}

@Composable
fun SignOutQuestion(model: AppModel, onClose: () -> Unit) = Question(
    "Sign out?", "This erases the vault from this phone. Everything stays on the server.", "Sign out", onClose, onYes = model::signOut,
)

private enum class Tab(val title: String) { VAULT("Vault"), GENERATOR("Generator"), SETTINGS("Settings") }

@Composable
private fun Opened(model: AppModel) {
    val navigator = remember {
        Navigator().apply {
            model.draft?.let { open(Route.Edit(it.content.kind, model.vault?.base(it), it.folderID, it)) }
        }
    }
    val list = remember { ListState() }
    val generator = remember { GeneratorState(model.preferences) }
    var tab by remember { mutableStateOf(Tab.VAULT) }
    val page = navigator.pages.lastOrNull()
    BackHandler(page != null || tab != Tab.VAULT) { if (page != null) navigator.back() else tab = Tab.VAULT }
    if (page != null) return key(page) {
        when (page) {
            is Route.Item -> ItemScreen(model, navigator, page)
            is Route.Edit -> EditScreen(model, navigator, page)
            is Route.Text -> TextScreen(page, navigator::back)
            Route.SignInAgain -> SignInAgain(model) { navigator.close(Route.SignInAgain) }
            Route.Appearance -> AppearanceScreen(model.preferences, navigator::back)
            Route.Folders -> FoldersScreen(model, navigator::back)
            Route.Files -> FilesScreen(model, navigator::back)
            Route.About -> AboutScreen(navigator)
        }
    }
    val palette = LocalPalette.current
    Column(Modifier.fillMaxSize()) {
        Box(Modifier.weight(1f)) {
            when (tab) {
                Tab.VAULT -> ListScreen(model, navigator, list)
                Tab.GENERATOR -> GeneratorScreen(model, generator)
                Tab.SETTINGS -> SettingsScreen(model, navigator)
            }
        }
        NavigationBar(containerColor = palette.surface) {
            for (one in Tab.entries) NavigationBarItem(
                one == tab, { tab = one }, label = {
                    // Three words side by side: they grow, but not until they break. TalkBack says them anyway.
                    val density = LocalDensity.current
                    CompositionLocalProvider(LocalDensity provides Density(density.density, density.fontScale.coerceAtMost(1.3f))) {
                        Text(one.title, maxLines = 1)
                    }
                },
                icon = {
                    Icon(when (one) {
                        Tab.VAULT -> Icons.Rounded.Lock
                        Tab.GENERATOR -> Icons.Rounded.AutoFixHigh
                        Tab.SETTINGS -> Icons.Rounded.Settings
                    }, null)
                },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = palette.accent, selectedTextColor = palette.text, indicatorColor = palette.accentSoft,
                    unselectedIconColor = palette.secondary, unselectedTextColor = palette.secondary,
                ),
            )
        }
    }
}
