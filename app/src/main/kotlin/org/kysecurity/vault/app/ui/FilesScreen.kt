package org.kysecurity.vault.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Download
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
import kotlinx.coroutines.launch
import org.kysecurity.vault.app.AppModel
import org.kysecurity.vault.model.VaultFile

@Composable
fun FilesScreen(model: AppModel, onBack: () -> Unit) {
    var found by remember { mutableStateOf<VaultFile?>(null) }
    val open = rememberLauncherForActivityResult(OpenDocument()) { file ->
        if (file != null) model.scope.launch { found = model.read(file) }
    }
    val progress = model.importing
    Page("Import", onBack) {
        item {
            Group("From a file", "From another password manager or browser: a JSON or CSV file that is not encrypted. What your vault already has is not added again. Delete the file afterwards.") {
                if (progress == null) ActionLine("Choose a file", Icons.Rounded.Download) { model.chooseFile { open.launch(arrayOf("*/*")) } }
                else Line(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                    Text("Adding ${progress.second} items", Modifier.weight(1f))
                    Text("${progress.first}")
                }
            }
        }
    }
    found?.let { file ->
        val left = if (file.left == 0) "" else "\n\n${file.left} more can't be read by this app."
        Question("Import this file?", "It holds ${file.entries.size} items.$left", "Import items", { found = null }) {
            model.scope.launch { model.import(file) }
        }
    }
}
