package org.kysecurity.vault.app

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.suspendCancellableCoroutine
import org.kysecurity.vault.account.VaultError

/** Asks whether the phone's owner is there: with a fingerprint, a face or the phone's own PIN, pattern or password. */
class Presence(private val context: Context) {
    /** The screen in front. A question waits for one, for instance while the browser is still going away. */
    val front = MutableStateFlow<Activity?>(null)

    /** The phone's PIN screen covers the app, which then looks as if the person had left it. */
    var isAsking = false
        private set

    val hasScreenLock: Boolean get() = context.getSystemService(KeyguardManager::class.java).isDeviceSecure

    /** With [cipher], the answer is what makes its Keystore key work. */
    suspend fun check(title: String, cipher: Cipher): Cipher =
        ask(title, BiometricPrompt.CryptoObject(cipher))?.cipher ?: throw VaultError.KeyStorage

    suspend fun check(title: String) { ask(title, null) }

    private suspend fun ask(title: String, crypto: BiometricPrompt.CryptoObject?): BiometricPrompt.CryptoObject? {
        if (!hasScreenLock) throw VaultError.NoScreenLock
        val activity = front.filterNotNull().first()
        isAsking = true
        try {
            return suspendCancellableCoroutine { waiting ->
                val cancel = CancellationSignal()
                waiting.invokeOnCancellation { cancel.cancel() }
                val answer = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (waiting.isActive) waiting.resume(result.cryptoObject)
                    }

                    override fun onAuthenticationError(code: Int, text: CharSequence?) {
                        if (waiting.isActive) waiting.resumeWithException(when (code) {
                            BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED, BiometricPrompt.BIOMETRIC_ERROR_CANCELED ->
                                VaultError.Cancelled
                            BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL -> VaultError.NoScreenLock
                            else -> VaultError.Refused(text?.toString() ?: VaultError.Unfinished.text)
                        })
                    }
                }
                val prompt = BiometricPrompt.Builder(activity).setTitle(title)
                    .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL).setConfirmationRequired(false).build()
                if (crypto == null) prompt.authenticate(cancel, activity.mainExecutor, answer)
                else prompt.authenticate(crypto, cancel, activity.mainExecutor, answer)
            }
        } finally {
            isAsking = false
        }
    }
}
