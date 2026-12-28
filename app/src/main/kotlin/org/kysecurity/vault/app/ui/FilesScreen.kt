package org.kysecurity.vault.app.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.ManagedActivityResultLauncher
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Upload
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import java.time.LocalDate
import kotlinx.coroutines.launch
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.VaultFile

@Composable
fun FilesScreen(model: AppModel, onBack: () -> Unit) {
    var found by remember { mutableStateOf<VaultFile?>(null) }
    var warns by remember { mutableStateOf(false) }
    val open = rememberLauncherForActivityResult(OpenDocument()) { file ->
        if (file != null) model.scope.launch { found = model.read(file) }
    }
    val create = rememberLauncherForActivityResult(CreateDocument("application/json")) { file ->
        if (file != null) model.scope.launch { model.export(file) }
    }
    fun <T> choose(launcher: ManagedActivityResultLauncher<T, *>, what: T) {
        model.isChoosingFile = true
        try {
            launcher.launch(what)
        } catch (_: ActivityNotFoundException) {
            model.isChoosingFile = false
            model.problem = "This phone has no app for choosing files."
        }
    }
    val progress = model.importing
    Page("Import and export", onBack) {
        item {
            Group("Import", "From another password manager or browser: a JSON or CSV file that is not encrypted. What your vault already has is not added again. Delete the file afterwards.") {
                if (progress == null) ActionLine("Choose a file", Icons.Rounded.Download) { choose(open, arrayOf("*/*")) }
                else Line(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                    Text("Adding ${progress.second} items", Modifier.weight(1f))
                    Text("${progress.first}")
                }
            }
        }
        item {
            Group("Export", "Your own items in one JSON file. Files, items in the trash and items of organisations are not in it.") {
                ActionLine("Export the vault", Icons.Rounded.Upload) { warns = true }
            }
        }
    }
    found?.let { file ->
        val left = if (file.left == 0) "" else "\n\n${file.left} more can't be read by this app."
        Question("Import this file?", "It holds ${file.entries.size} items.$left", "Import items", { found = null }) {
            model.scope.launch { model.import(file) }
        }
    }
    if (warns) Question(
        "Export without encryption?",
        "Anybody who gets the file can read all your passwords. Keep it only as long as you need it, and not in a place that others or a cloud can see.",
        "Export anyway", { warns = false },
    ) { choose(create, "krotri-vault-${LocalDate.now()}.json") }
}
