package org.kysecurity.vault.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Copies a value and takes it back after a while. */
class Clipboard(private val context: Context, private val scope: CoroutineScope) {
    private val manager = context.getSystemService(ClipboardManager::class.java)
    private var clock: Job? = null

    /** False once this process has cleared its value. In a new process, only the job knows that there was one. */
    private var isWaiting = true

    fun copy(text: String, seconds: Int) {
        val clip = ClipData.newPlainText(LABEL, text)
        // Keeps it out of the preview Android shows and off other devices' keyboards. The name works on Android 12 too.
        clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
        manager.setPrimaryClip(clip)
        isWaiting = true
        LaterJob.schedule(context, LaterJob.CLEAR_CLIPBOARD, seconds)
        clock?.cancel()
        clock = scope.launch {
            delay(seconds * 1000L)
            clear()
        }
    }

    fun clear() {
        if (!isWaiting) return
        isWaiting = false
        clock = null
        LaterJob.cancel(context, LaterJob.CLEAR_CLIPBOARD)
        // Android tells only the app in front what was copied last. Without an answer, clearing is the safe choice.
        val current: ClipDescription? = manager.primaryClipDescription
        if (current == null || current.label == LABEL) manager.clearPrimaryClip()
    }

    private companion object { const val LABEL = "Krotri Vault" }
}
