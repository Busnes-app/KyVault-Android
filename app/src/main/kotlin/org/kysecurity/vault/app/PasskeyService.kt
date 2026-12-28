package org.kysecurity.vault.app

import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** Android asks here for passkeys. The answers lead to [PasskeyActivity]; nothing is signed or made here. */
@RequiresApi(34)
class PasskeyService : CredentialProviderService() {
    private val model get() = (application as VaultApp).model

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) = answer(cancellationSignal, callback, GetCredentialUnknownException()) { model.passkeys.offer(request) }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) = answer(cancellationSignal, callback, CreateCredentialUnknownException()) { model.passkeys.offer(request) }

    /** This app remembers no choice that it could forget. */
    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) = callback.onResult(null)

    private fun <T : Any, E : Throwable> answer(
        cancelled: CancellationSignal, callback: OutcomeReceiver<T, E>, failure: E, work: suspend () -> T,
    ) {
        val job = model.scope.launch {
            try {
                callback.onResult(work())
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                callback.onError(failure)
            }
        }
        cancelled.setOnCancelListener(job::cancel)
    }
}
