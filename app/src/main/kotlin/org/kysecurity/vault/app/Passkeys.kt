package org.kysecurity.vault.app

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.Signature
import androidx.annotation.RequiresApi
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger
import org.kysecurity.vault.app.OtherApps.Trust
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.passkeys
import org.kysecurity.vault.tools.AppLinks
import org.kysecurity.vault.tools.PasskeyCaller
import org.kysecurity.vault.tools.PasskeyCreation
import org.kysecurity.vault.tools.PasskeyRequest
import org.kysecurity.vault.tools.SiteMatch

/** What Android is told about passkeys, and who may use them. */
@RequiresApi(34)
class Passkeys(private val model: AppModel, private val context: Context) {
    sealed interface Gate {
        class Open(val caller: PasskeyCaller) : Gate

        /** A browser that the person has not been asked about. */
        data object NewBrowser : Gate
        data object Closed : Gate
    }

    private val links = AppLinks(model.transport)

    /**
     * Whether [info] may use passkeys of [site]. An app speaks for itself, and the site has to name it. Only a trusted
     * browser is believed about where its page is from, or may keep to itself what is signed ([hash]).
     */
    suspend fun gate(info: CallingAppInfo, site: String, hash: ByteArray?): Gate {
        val signing = info.signingInfo
        if (!info.isOriginPopulated()) {
            val signers = signing.apkContentsSigners?.toList().orEmpty()
            if (!links.allows(site, info.packageName, signers.map { it.fingerprint }.toSet())) return Gate.Closed
            return Gate.Open(PasskeyCaller.app(signers.first().toByteArray()))
        }
        if (!model.apps.isBrowser(info.packageName)) return Gate.Closed
        when (model.apps.trust(info.packageName, asBrowser = true)) {
            Trust.KNOWN -> Unit
            Trust.NEW -> return Gate.NewBrowser
            Trust.CHANGED, null -> return Gate.Closed
        }
        // The library gives the address only to an app that is on a list. The check above is the list.
        val signers = signing.signingCertificateHistory?.toList().orEmpty() + signing.apkContentsSigners?.toList().orEmpty()
        val list = JSON.of("apps" to JSON.Arr(listOf(JSON.of(
            "type" to JSON.Text("android"),
            "info" to JSON.of(
                "package_name" to JSON.Text(info.packageName),
                "signatures" to JSON.Arr(signers.map { it.fingerprint }.distinct().map {
                    JSON.of("build" to JSON.Text("release"), "cert_fingerprint_sha256" to JSON.Text(it))
                }),
            ),
        ))))
        val origin = runCatching { info.getOrigin(list.encoded) }.getOrNull()?.removeSuffix("/") ?: return Gate.Closed
        return if (SiteMatch.mayUsePasskeys(origin, site)) Gate.Open(PasskeyCaller(origin, hash)) else Gate.Closed
    }

    /** What can be chosen from. While the vault is locked that is one line that opens it. */
    suspend fun offer(request: BeginGetCredentialRequest): BeginGetCredentialResponse {
        val nothing = BeginGetCredentialResponse()
        model.started()
        val info = request.callingAppInfo ?: return nothing
        if (model.phase != AppModel.Phase.LOCKED && model.phase != AppModel.Phase.OPEN) return nothing
        var asks = false
        val entries = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().flatMap { option ->
            val wanted = PasskeyRequest.parse(option.requestJson) ?: return@flatMap emptyList()
            when (gate(info, wanted.site, option.clientDataHash)) {
                Gate.Closed -> return@flatMap emptyList()
                Gate.NewBrowser -> { asks = true; return@flatMap emptyList() }
                is Gate.Open -> Unit
            }
            val vault = model.vault
            if (vault == null) { asks = true; return@flatMap emptyList() }
            vault.items.flatMap { item ->
                item.passkeys(wanted.site).filter(wanted::accepts).map { passkey ->
                    val name = passkey.userName.ifBlank { passkey.displayName }.ifBlank { item.name }.ifBlank { wanted.site }
                    PublicKeyCredentialEntry.Builder(context, name, opens(item.id, passkey.credentialID), option)
                        .setDisplayName(item.name.ifBlank { wanted.site }).build()
                }
            }
        }
        if (!asks) return BeginGetCredentialResponse(entries)
        return BeginGetCredentialResponse(authenticationActions = listOf(AuthenticationAction(context.getString(R.string.app_name), opens())))
    }

    suspend fun offer(request: BeginCreateCredentialRequest): BeginCreateCredentialResponse {
        val nothing = BeginCreateCredentialResponse()
        model.started()
        val info = request.callingAppInfo ?: return nothing
        val account = model.account ?: return nothing
        if (request !is BeginCreatePublicKeyCredentialRequest || model.phase == AppModel.Phase.SIGNED_OUT) return nothing
        val wanted = PasskeyCreation.parse(request.requestJson) ?: return nothing
        if (gate(info, wanted.site, request.clientDataHash) == Gate.Closed) return nothing
        return BeginCreateCredentialResponse(listOf(CreateEntry(account.email, opens())))
    }

    /** Android adds the final request to it, so it can be changed. It names the one screen it opens. */
    private fun opens(item: String? = null, credential: String? = null): PendingIntent = PendingIntent.getActivity(
        context, numbers.incrementAndGet(),
        Intent(context, PasskeyActivity::class.java).putExtra(ITEM, item).putExtra(CREDENTIAL, credential),
        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    companion object {
        const val ITEM = "item"
        const val CREDENTIAL = "credential"
        private val numbers = AtomicInteger()

        private val Signature.fingerprint: String
            get() = MessageDigest.getInstance("SHA-256").digest(toByteArray()).joinToString(":") { "%02X".format(it) }
    }
}
