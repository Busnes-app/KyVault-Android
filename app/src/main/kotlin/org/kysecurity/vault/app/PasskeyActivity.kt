package org.kysecurity.vault.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.app.ui.PasskeyGate
import org.kysecurity.vault.app.ui.PasskeyWork
import org.kysecurity.vault.app.ui.RootScreen
import org.kysecurity.vault.app.ui.SavePasskeyScreen
import org.kysecurity.vault.model.passkeys
import org.kysecurity.vault.tools.PasskeyCaller
import org.kysecurity.vault.tools.PasskeyCreation
import org.kysecurity.vault.tools.PasskeyRequest

/**
 * Opened from Android's own list of passkeys, for one of three things: to open the vault so that the list can show what
 * is in it, to sign in, or to save a new passkey. Who asks is checked again here, right before the answer.
 */
@RequiresApi(34)
class PasskeyActivity : VaultActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        val signIn = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val creation = if (signIn == null) PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) else null
        val list = if (signIn == null && creation == null) PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) else null
        val page: @Composable () -> Unit = when {
            signIn != null -> signIn(signIn)
            creation != null -> create(creation)
            list != null -> list(list)
            else -> null
        } ?: return finish()
        setContent {
            LaunchedEffect(model.phase) { if (model.phase == AppModel.Phase.SIGNED_OUT) finish() }
            RootScreen(model, page)
        }
    }

    private fun list(request: BeginGetCredentialRequest): (@Composable () -> Unit)? {
        val info = request.callingAppInfo ?: return null
        val option = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().firstOrNull() ?: return null
        val site = PasskeyRequest.parse(option.requestJson)?.site ?: return null
        return {
            Gate(info, site, option.clientDataHash) {
                PasskeyWork(model, ::finish) {
                    val answer = model.passkeys.offer(request)
                    done { PendingIntentHandler.setBeginGetCredentialResponse(it, answer) }
                }
            }
        }
    }

    private fun signIn(request: ProviderGetCredentialRequest): (@Composable () -> Unit)? {
        val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().singleOrNull() ?: return null
        val wanted = PasskeyRequest.parse(option.requestJson) ?: return null
        val itemID = intent.getStringExtra(Passkeys.ITEM) ?: return null
        val credentialID = intent.getStringExtra(Passkeys.CREDENTIAL) ?: return null
        return {
            Gate(request.callingAppInfo, wanted.site, option.clientDataHash) { caller ->
                PasskeyWork(model, ::finish) {
                    val item = model.vault?.items?.firstOrNull { it.id == itemID }
                    val passkey = item?.passkeys(wanted.site)?.firstOrNull { it.credentialID == credentialID && wanted.accepts(it) }
                        ?: throw VaultError.Refused("This passkey is no longer in your vault.")
                    if (item.needsCheck || !model.wasJustUnlocked) model.presence.check("Sign in to ${wanted.site}")
                    val answer = wanted.answer(passkey, caller)
                    done { PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(PublicKeyCredential(answer))) }
                }
            }
        }
    }

    private fun create(request: ProviderCreateCredentialRequest): (@Composable () -> Unit)? {
        val asked = request.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
        val wanted = PasskeyCreation.parse(asked.requestJson) ?: return null
        return {
            Gate(request.callingAppInfo, wanted.site, asked.clientDataHash) { caller ->
                SavePasskeyScreen(model, wanted, ::finish, onKnown = {
                    done { PendingIntentHandler.setCreateCredentialException(it, CreatePublicKeyCredentialDomException(InvalidStateError())) }
                }) { made ->
                    done { PendingIntentHandler.setCreateCredentialResponse(it, CreatePublicKeyCredentialResponse(made.answer(caller))) }
                }
            }
        }
    }

    @Composable
    private fun Gate(info: CallingAppInfo, site: String, hash: ByteArray?, content: @Composable (PasskeyCaller) -> Unit) =
        PasskeyGate(model, info.packageName, site, ::finish, { model.passkeys.gate(info, site, hash) }, content)

    private fun done(answer: (Intent) -> Unit) {
        setResult(RESULT_OK, Intent().also(answer))
        finish()
    }
}
