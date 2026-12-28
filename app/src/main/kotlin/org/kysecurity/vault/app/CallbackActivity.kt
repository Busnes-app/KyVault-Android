package org.kysecurity.vault.app

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity

/** Takes the address a Krotri sign-in ends at. It holds the sealed key, so it is wiped here before anything else. */
class CallbackActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        super.onCreate(savedInstanceState)
        take(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    private fun take(incoming: Intent) {
        val address = incoming.dataString
        incoming.data = null
        intent = Intent()
        if (address != null && (application as VaultApp).model.browser.deliver(address)) {
            // Also closes the browser's tab, which lies above the app's own screen.
            startActivity(Intent(this, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            ))
        }
        finish()
    }
}
