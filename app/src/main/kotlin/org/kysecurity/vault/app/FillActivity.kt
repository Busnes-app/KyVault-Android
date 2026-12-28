package org.kysecurity.vault.app

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.LaunchedEffect
import org.kysecurity.vault.app.ui.FillScreen
import org.kysecurity.vault.app.ui.RootScreen
import org.kysecurity.vault.model.FillTarget
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.valueFor
import org.kysecurity.vault.tools.FormFields

/** Opens the vault, finds the login for a form in another app and hands that one login to Android. */
class FillActivity : VaultActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        val form = intent.form() ?: return finish()
        val apps = model.apps
        // What another app says about a web page counts only if that app is a browser.
        val asBrowser = form.host != null && apps.isBrowser(form.app)
        val target = if (asBrowser) FillTarget.Site(form.host, form.scheme == "https") else FillTarget.App(form.app)
        setContent {
            // The question came from a phone with a sign-in; without one there is nothing to fill in.
            LaunchedEffect(model.phase) { if (model.phase == AppModel.Phase.SIGNED_OUT) finish() }
            RootScreen(model) {
                FillScreen(model, form, target, asBrowser, onClose = ::finish) { fill(form, it) }
            }
        }
    }

    private fun fill(form: FillForm, content: ItemContent) {
        val answer = FillService.dataset(this, form, content::valueFor).build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, answer))
        finish()
    }

    companion object {
        private const val APP = "app"
        private const val SCHEME = "scheme"
        private const val HOST = "host"
        private const val IDS = "ids"
        private const val ROLES = "roles"

        fun intent(context: Context, form: FillForm): Intent = Intent(context, FillActivity::class.java)
            .putExtra(APP, form.app).putExtra(SCHEME, form.scheme).putExtra(HOST, form.host)
            .putParcelableArrayListExtra(IDS, form.fields.mapTo(ArrayList()) { it.first })
            .putStringArrayListExtra(ROLES, form.fields.mapTo(ArrayList()) { it.second.name })

        private fun Intent.form(): FillForm? {
            @Suppress("DEPRECATION") // The replacement needs Android 13.
            val ids = getParcelableArrayListExtra<AutofillId>(IDS) ?: return null
            val roles = getStringArrayListExtra(ROLES)?.map(FormFields.Role::valueOf) ?: return null
            return FillForm(getStringExtra(APP) ?: return null, getStringExtra(SCHEME), getStringExtra(HOST), ids.zip(roles))
        }
    }
}
