package org.kysecurity.vault.app

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.content.edit
import androidx.core.net.toUri
import java.security.MessageDigest

/**
 * Who another app is. Its name proves nothing, because any app may call itself what it likes where the real one is not
 * installed. Its signing certificate does.
 */
class OtherApps(private val context: Context) {
    enum class Trust { KNOWN, NEW, CHANGED }

    private val manager = context.packageManager

    /** Certificates of the apps the person agreed to. */
    private val approved = context.getSharedPreferences("approved-apps", Context.MODE_PRIVATE)

    fun label(name: String): String = try {
        manager.getApplicationLabel(manager.getApplicationInfo(name, 0)).toString().ifBlank { name }
    } catch (_: PackageManager.NameNotFoundException) {
        name
    }

    /** Says of itself that it opens any website. */
    fun isBrowser(name: String): Boolean {
        val page = Intent(Intent.ACTION_VIEW, "https://any-website.example/".toUri()).addCategory(Intent.CATEGORY_BROWSABLE).setPackage(name)
        return manager.queryIntentActivities(page, PackageManager.MATCH_ALL).isNotEmpty()
    }

    /** Null when Android does not show the app to this one, so nothing can be said about it. */
    fun trust(name: String, asBrowser: Boolean): Trust? {
        val now = certificate(name) ?: return null
        if (asBrowser && BROWSERS[name] == now) return Trust.KNOWN
        val before = approved.getString(entry(name, asBrowser), null)
            // A known browser signed by somebody else is not that browser.
            ?: return if (asBrowser && name in BROWSERS) Trust.CHANGED else Trust.NEW
        return if (before == now) Trust.KNOWN else Trust.CHANGED
    }

    fun approve(name: String, asBrowser: Boolean) {
        val now = certificate(name) ?: return
        approved.edit(commit = true) { putString(entry(name, asBrowser), now) }
    }

    val hasApproved: Boolean get() = approved.all.isNotEmpty()

    fun forgetApproved() = approved.edit(commit = true) { clear() }

    /** Known browsers on this phone, each the real one. */
    fun genuineBrowsers(): Set<String> = BROWSERS.filter { (name, certificate) -> certificate(name) == certificate }.keys

    private fun entry(name: String, asBrowser: Boolean) = (if (asBrowser) "browser:" else "app:") + name

    private fun certificate(name: String): String? {
        val info = try {
            manager.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
        return info?.apkContentsSigners.orEmpty().map { signer ->
            MessageDigest.getInstance("SHA-256").digest(signer.toByteArray()).joinToString("") { "%02X".format(it) }
        }.sorted().joinToString("+").ifEmpty { null }
    }

    companion object {
        const val CHROME = "com.android.chrome"

        /** Release certificates, SHA-256. */
        private val BROWSERS = mapOf(
            CHROME to "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
            "org.mozilla.firefox" to "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04",
        )
    }
}
