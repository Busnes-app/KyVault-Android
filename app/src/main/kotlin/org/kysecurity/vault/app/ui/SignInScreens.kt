package org.kysecurity.vault.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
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
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.kysecurity.vault.account.PasswordSignIn
import org.kysecurity.vault.account.SecondFactor
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.AppModel

@Composable
fun LegalLinks() {
    val links = LocalUriHandler.current
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        TextButton({ runCatching { links.openUri("https://krotri.com/eula.html") } }) { Text("Terms") }
        TextButton({ runCatching { links.openUri("https://krotri.com/privacy.html") } }) { Text("Privacy") }
    }
}

@Composable
fun KrotriButton(model: AppModel) {
    WideButton(
        if (model.isSigningIn) "Continue in the browser" else "Sign in with Krotri", isBusy = model.isSigningIn,
        onClick = model::signInWithKrotri,
    )
    if (model.isSigningIn) {
        // The app can't see how far the page got.
        Text(
            "If the page asks for a passkey that this phone can't use, choose another way to sign in there. " +
                "If there is none, cancel here and sign in on a device that has your passkey.",
            color = LocalPalette.current.secondary, textAlign = TextAlign.Center,
        )
        TextButton(model::cancelSignIn) { Text("Cancel") }
    }
}

/** For a sign-in that the server ended or this phone lost. The vault on this phone stays until the same person has signed in again. */
@Composable
fun SignInAgain(model: AppModel, onClose: () -> Unit) {
    val account = model.account
    var usesOwnServer by remember { mutableStateOf(false) }
    LaunchedEffect(model.mayNeedSignIn) { if (!model.mayNeedSignIn) onClose() }
    if (account != null && !account.isKrotri) return ServerSignIn(model, account.server.name, account.email, onClose)
    if (usesOwnServer) {
        BackHandler { usesOwnServer = false }
        return ServerSignIn(model) { usesOwnServer = false }
    }
    MarkPage(null, if (model.needsSignIn) "Sign in again to sync your vault." else "Sign in again to open your vault.") {
        KrotriButton(model)
        // Which one it was got lost.
        if (account == null && !model.isSigningIn) WideButton(
            "Use your own server", isPlain = true, modifier = Modifier.tagged("own-server"),
        ) { usesOwnServer = true }
        if (!model.isSigningIn) TextButton(onClose) { Text("Cancel") }
    }
}

private val SecondFactor.title: String get() = when (this) {
    SecondFactor.AUTHENTICATOR -> "Authenticator app"
    SecondFactor.EMAIL -> "Email"
    SecondFactor.YUBI_KEY -> "YubiKey"
}

private val SecondFactor.hint: String get() = when (this) {
    SecondFactor.AUTHENTICATOR -> "Enter the 6-digit code from your authenticator app."
    SecondFactor.EMAIL -> "Send a code to your email address, then enter it here."
    SecondFactor.YUBI_KEY -> "Plug in your YubiKey and touch it."
}

/** Signing in with a master password. With an [email], it is the repeated sign-in of that account. */
@Composable
fun ServerSignIn(model: AppModel, server: String = "", email: String = "", onClose: () -> Unit) {
    var address by remember { mutableStateOf(server) }
    var name by remember { mutableStateOf(email) }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var ways by remember { mutableStateOf(emptyList<SecondFactor>()) }
    var way by remember { mutableStateOf(SecondFactor.AUTHENTICATOR) }
    var signIn by remember { mutableStateOf<PasswordSignIn?>(null) }
    var isBusy by remember { mutableStateOf(false) }
    var isSending by remember { mutableStateOf(false) }
    var emailSent by remember { mutableStateOf(false) }
    val isRepeat = email.isNotEmpty()
    val first = remember { FocusRequester() }
    val isComplete = !isBusy &&
        if (ways.isEmpty()) address.isNotBlank() && name.isNotBlank() && password.isNotEmpty() else code.isNotBlank()

    fun submit() {
        if (!isComplete) return
        isBusy = true
        // Not tied to this page: leaving the app for a code must not end it halfway.
        model.scope.launch {
            try {
                val started = signIn
                val result = if (started != null && ways.isNotEmpty()) started.finish(way to code.trim()) else {
                    val typed = ServerAddress.typed(address) ?: throw VaultError.NotAVault
                    val new = PasswordSignIn(typed, name.trim(), model.phone, model.account, model.knownStretching(), model.transport)
                    signIn = new
                    new.start(password)
                }
                model.finishSignIn(result)
                password = ""
                onClose()
            } catch (error: VaultError.NeedsCode) {
                val offered = error.ways.firstOrNull()
                if (offered == null) model.problem = error.text else {
                    ways = error.ways
                    way = offered
                    password = ""
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                code = ""
                if (error != VaultError.Cancelled) model.problem = model.message(error)
            } finally {
                isBusy = false
            }
        }
    }

    Page(if (ways.isEmpty()) "Sign in" else "Second step", onClose) {
        if (ways.isEmpty()) {
            item {
                Group("Server", "The address you use for the web vault. Works with Krotri Vault and Vaultwarden servers.") {
                    InputLine(
                        "Server", address, { address = it }, Modifier.focusRequester(first).tagged("server"), Input.ADDRESS,
                        "vault.example.com", !isRepeat && !isBusy,
                    )
                }
            }
            item {
                Group("Account", "Your master password never leaves this phone.") {
                    InputLine("Email", name, { name = it }, Modifier.tagged("email"), Input.EMAIL, isEnabled = !isRepeat && !isBusy)
                    InputLine(
                        "Master password", password, { password = it }, Modifier.tagged("password"), Input.SECRET, isEnabled = !isBusy,
                        action = ImeAction.Go, onAction = ::submit,
                    )
                }
            }
        } else item {
            Group(footer = way.hint) {
                if (ways.size > 1) ChoiceLine("Method", way, ways.map { it to it.title }) { way = it; code = "" }
                InputLine(
                    "Code", code, { code = it }, Modifier.focusRequester(first).tagged("code"),
                    if (way == SecondFactor.YUBI_KEY) Input.PLAIN else Input.DIGITS, isEnabled = !isBusy, action = ImeAction.Go,
                    onAction = ::submit,
                )
                if (way == SecondFactor.EMAIL) ActionLine(if (emailSent) "Send another code" else "Send a code", null) {
                    if (!isSending) model.scope.launch {
                        isSending = true
                        try {
                            signIn?.sendEmailCode()
                            emailSent = true
                            model.show("Code sent")
                        } catch (error: Exception) {
                            if (error is CancellationException) throw error
                            model.problem = model.message(error)
                        } finally {
                            isSending = false
                        }
                    }
                }
            }
            LaunchedEffect(Unit) { first.requestFocus() }
        }
        item {
            WideButton(
                if (ways.isEmpty()) "Sign in" else "Verify", isBusy = isBusy, isEnabled = isComplete,
                modifier = Modifier.tagged("submit"), onClick = ::submit,
            )
        }
    }
}
