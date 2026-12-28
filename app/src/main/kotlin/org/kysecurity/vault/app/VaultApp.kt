package org.kysecurity.vault.app

import android.app.Application

class VaultApp : Application() {
    /** One for the whole process: the screens, autofill and passkeys open the same vault. */
    val model: AppModel by lazy { AppModel(this) }
}
