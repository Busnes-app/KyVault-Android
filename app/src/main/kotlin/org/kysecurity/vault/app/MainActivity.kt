package org.kysecurity.vault.app

import android.os.Bundle
import androidx.activity.compose.setContent
import org.kysecurity.vault.app.ui.RootScreen

class MainActivity : VaultActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { RootScreen(model) }
    }
}
