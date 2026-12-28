package org.kysecurity.vault.app

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import androidx.browser.customtabs.CustomTabsIntent
import androidx.browser.customtabs.CustomTabsService
import androidx.core.net.toUri
import java.security.MessageDigest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.krotri.HostedVault

/**
 * Shows the Krotri sign-in page and waits for the address it ends at, which carries the sealed vault key.
 * Only browsers known by their signing certificate see that page, and only Android's verified link brings it back here.
 */
class BrowserSignIn(private val context: Context, private val presence: Presence) {
    val vault: HostedVault =
        if (BuildConfig.IS_STAGING) HostedVault("vault.staging.krotri.app", "https://id.staging.krotri.app")
        else HostedVault("vault.krotri.app", "https://id.krotri.app")

    private class Waiting(val state: String, val address: CompletableDeferred<String>)

    private var waiting: Waiting? = null

    suspend fun open(page: String): String {
        checkLinks()
        val browser = browser() ?: throw VaultError.Refused(
            "Signing in with Krotri needs Chrome or Firefox on this phone. Install one of them and try again."
        )
        val mine = Waiting(page.toUri().getQueryParameter("state") ?: throw VaultError.Unfinished, CompletableDeferred())
        waiting = mine
        try {
            val tab = CustomTabsIntent.Builder().setShowTitle(true).setShareState(CustomTabsIntent.SHARE_STATE_OFF).build()
            tab.intent.setPackage(browser)
            try {
                tab.launchUrl(presence.front.filterNotNull().first(), page.toUri())
            } catch (_: ActivityNotFoundException) {
                throw VaultError.Unfinished
            }
            return withTimeoutOrNull(MINUTES * 60_000) { mine.address.await() } ?: throw VaultError.Unfinished
        } finally {
            if (waiting === mine) waiting = null
        }
    }

    /** False for anything but the answer waited for. Any app can call the screen that receives it. */
    fun deliver(address: String): Boolean {
        val waiting = waiting ?: return false
        if (!address.startsWith(vault.redirectURI + "?")) return false
        val state = address.substringBefore('#').toUri().getQueryParameters("state").singleOrNull() ?: return false
        if (!MessageDigest.isEqual(state.toByteArray(), waiting.state.toByteArray())) return false
        return waiting.address.complete(address)
    }

    /** Without the verified link the page's last step would open in the browser, so it is not even begun. */
    private fun checkLinks() {
        val links = context.getSystemService(DomainVerificationManager::class.java)
            .getDomainVerificationUserState(context.packageName)
        if (links == null || links.hostToStateMap[vault.host] != DomainVerificationUserState.DOMAIN_STATE_VERIFIED) {
            throw VaultError.Refused(
                "Android has not confirmed yet that Krotri sign-in belongs to this app. Check your connection and try again in a few minutes."
            )
        }
        if (!links.isLinkHandlingAllowed) throw VaultError.Refused(
            "Signing in needs this app to open its own links. Turn on “Open supported links” for Krotri Vault in the phone's settings, under Apps."
        )
    }

    /** The default browser if it is a known one, else another known one. */
    private fun browser(): String? {
        val known = BROWSERS.filter { (name, certificate) -> isGenuine(name, certificate) && hasCustomTabs(name) }.keys
        val page = Intent(Intent.ACTION_VIEW, "https://krotri.com/".toUri()).addCategory(Intent.CATEGORY_BROWSABLE)
        @Suppress("DEPRECATION") // The replacement needs Android 13.
        val usual = context.packageManager.resolveActivity(page, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
        return usual?.takeIf(known::contains) ?: known.firstOrNull()
    }

    private fun hasCustomTabs(name: String): Boolean {
        val service = Intent(CustomTabsService.ACTION_CUSTOM_TABS_CONNECTION).setPackage(name)
        @Suppress("DEPRECATION")
        return context.packageManager.queryIntentServices(service, 0).isNotEmpty()
    }

    private fun isGenuine(name: String, certificate: String): Boolean {
        @Suppress("DEPRECATION")
        val info = try {
            context.packageManager.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
        val signers = info?.apkContentsSigners.orEmpty()
        return signers.isNotEmpty() && signers.all { signer ->
            MessageDigest.getInstance("SHA-256").digest(signer.toByteArray()).joinToString("") { "%02X".format(it) } == certificate
        }
    }

    private companion object {
        /** The page may ask for a new account's email code first. */
        const val MINUTES = 18L

        /** Release certificates, SHA-256. */
        val BROWSERS = mapOf(
            "com.android.chrome" to "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
            "org.mozilla.firefox" to "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04",
        )
    }
}
