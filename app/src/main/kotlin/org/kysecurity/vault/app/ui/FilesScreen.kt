package org.kysecurity.vault.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.LockedVaultFile
import org.kysecurity.vault.model.VaultFile

@Composable
fun FilesScreen(model: AppModel, onBack: () -> Unit) {
    var found by remember { mutableStateOf<VaultFile?>(null) }
    var locked by remember { mutableStateOf<LockedVaultFile?>(null) }
    val open = rememberLauncherForActivityResult(OpenDocument()) { file ->
        if (file != null) model.scope.launch {
            when (val opened = model.read(file)) {
                is VaultFile.Opened.Ready -> found = opened.file
                is VaultFile.Opened.NeedsPassword -> locked = opened.locked
                null -> Unit
            }
        }
    }
    val progress = model.importing
    Page("Import", onBack) {
        item {
            Group("From a file", "From another password manager or browser: a plain or encrypted JSON file, or a CSV file. What your vault already has is not added again. Delete any unencrypted file afterwards.") {
                if (progress == null) ActionLine("Choose a file", Icons.Rounded.Download) { model.chooseFile { open.launch(arrayOf("*/*")) } }
                else Line(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                    Text("Adding ${progress.second} items", Modifier.weight(1f))
                    Text("${progress.first}")
                }
            }
        }
    }
    locked?.let { encrypted ->
        EncryptedFileDialog(model, encrypted, onClose = { locked = null }) { unlocked ->
            locked = null
            found = unlocked
        }
    }
    found?.let { file ->
        val left = if (file.left == 0) "" else "\n\n${file.left} more can't be read by this app."
        Question("Import this file?", "It holds ${file.entries.size} items.$left", "Import items", { found = null }) {
            model.scope.launch { model.import(file) }
        }
    }
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun EncryptedFileDialog(
    model: AppModel,
    file: LockedVaultFile,
    onClose: () -> Unit,
    onOpen: (VaultFile) -> Unit,
) {
    var password by remember(file) { mutableStateOf("") }
    var error by remember(file) { mutableStateOf<String?>(null) }
    var isOpening by remember(file) { mutableStateOf(false) }
    val focus = remember { FocusRequester() }
    LaunchedEffect(file) { focus.requestFocus() }

    fun unlock() {
        if (isOpening || password.isEmpty()) return
        val tried = password
        isOpening = true
        error = null
        model.scope.launch {
            try {
                val opened = model.unlock(file, tried)
                password = ""
                onOpen(opened)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                if (e == VaultError.WrongFilePassword) error = VaultError.WrongFilePassword.text
                else {
                    password = ""
                    onClose()
                    model.problem = model.message(e)
                }
            } finally {
                isOpening = false
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isOpening) { password = ""; onClose() } },
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        title = { Text("Encrypted file") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Enter the password that protects this file.")
                Group {
                    InputLine(
                        "Password", password, { password = it; error = null },
                        Modifier.focusRequester(focus).tagged("file-password"),
                        Input.SECRET, isEnabled = !isOpening, action = ImeAction.Done, onAction = ::unlock,
                    )
                }
                error?.let { Text(it, color = LocalPalette.current.danger, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            TextButton(::unlock, Modifier.tagged("unlock-file"), enabled = !isOpening && password.isNotEmpty()) {
                if (isOpening) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text("Unlock")
            }
        },
        dismissButton = {
            TextButton({ password = ""; onClose() }, enabled = !isOpening) { Text("Cancel") }
        },
    )
}
