package org.kysecurity.vault.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import org.kysecurity.vault.app.ui.RootScreen

class MainActivity : ComponentActivity() {
    private val model: AppModel get() = (application as VaultApp).model

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        enableEdgeToEdge()
        super.onCreate(null)
        setContent { RootScreen(model) }
    }

    /** Saved state is kept outside the app, so nothing at all goes into it. */
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.clear()
    }

    override fun onStart() {
        super.onStart()
        model.cameBack()
    }

    override fun onResume() {
        super.onResume()
        model.presence.front.value = this
    }

    override fun onPause() {
        if (model.presence.front.value === this) model.presence.front.value = null
        super.onPause()
    }

    override fun onStop() {
        model.left()
        super.onStop()
    }
}
