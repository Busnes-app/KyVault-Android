package org.kysecurity.vault.app

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import java.util.concurrent.atomic.AtomicInteger
import org.kysecurity.vault.tools.FormFields.Role

/**
 * Offers one line, "Krotri Vault", below the fields of a sign-in form. It says nothing about what is in the vault, and
 * nothing is filled in before the person taps it: that opens [FillActivity], which finds the login.
 */
class FillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellation: CancellationSignal, callback: FillCallback) {
        // A form this app can't read is no reason to disturb the app it is in.
        callback.onSuccess(runCatching { answer(request) }.getOrNull())
    }

    private fun answer(request: FillRequest): FillResponse? {
        if ((application as VaultApp).model.phase == AppModel.Phase.SIGNED_OUT) return null
        val form = FillForm.read(request.fillContexts.last(), request.flags and FillRequest.FLAG_MANUAL_REQUEST != 0) ?: return null
        if (form.app == packageName) return null
        val opens = PendingIntent.getActivity(
            this, numbers.incrementAndGet(), FillActivity.intent(this, form),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
        )
        return FillResponse.Builder().addDataset(dataset(this, form) { null }.setAuthentication(opens.intentSender).build()).build()
    }

    /** Not offered: the fill screen and the app itself are where logins are changed. */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()

    companion object {
        private val numbers = AtomicInteger()

        @Suppress("DEPRECATION") // The replacement needs Android 13.
        fun dataset(context: Context, form: FillForm, value: (Role) -> String?): Dataset.Builder {
            val line = RemoteViews(context.packageName, R.layout.fill_line)
            val built = Dataset.Builder(line)
            for ((id, role) in form.fields) built.setValue(id, value(role)?.let(AutofillValue::forText))
            return built
        }
    }
}
