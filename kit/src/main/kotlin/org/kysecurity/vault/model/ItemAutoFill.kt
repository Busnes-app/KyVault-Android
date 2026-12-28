package org.kysecurity.vault.model

import org.kysecurity.vault.tools.FormFields
import org.kysecurity.vault.tools.OneTimeCode
import org.kysecurity.vault.tools.SiteMatch

/** Where a login would go: a page a browser shows, or an app's own form. */
sealed class FillTarget {
    /** How a login names it. */
    abstract val uri: String

    internal abstract fun matches(entry: LoginURI): Boolean

    /** [isSecure] is false for a page anybody on the way can change, and when the browser does not say. */
    data class Site(val host: String, val isSecure: Boolean) : FillTarget() {
        override val uri: String get() = (if (isSecure) "https://" else "http://") + host

        // A login saved without a scheme, or for https, is not for an open page.
        override fun matches(entry: LoginURI) =
            (isSecure || entry.uri.trim().startsWith("http://", ignoreCase = true)) && SiteMatch.matches(entry, uri)
    }

    /**
     * Android's name of an app, which alone proves nothing. [isKnown]: it is signed as when the person linked it with a
     * login. [sites]: those that say themselves that this very app is theirs.
     */
    data class App(val name: String, val isKnown: Boolean, val sites: Set<String> = emptySet()) : FillTarget() {
        override val uri: String get() = appURI(name)
        override fun matches(entry: LoginURI) = isKnown && entry.match != NEVER && entry.appName == name ||
            sites.any { Site(it, isSecure = true).matches(entry) }
    }

    companion object {
        private const val NEVER = 5
        fun appURI(name: String) = "androidapp://$name"
    }
}

/** The app this address stands for; null when it is a website's. */
val LoginURI.appName: String? get() = uri.trim().takeIf { it.startsWith("androidapp://") }?.removePrefix("androidapp://")?.removeSuffix("/")

val VaultItem.canAutoFill: Boolean
    get() = kind == ItemKind.LOGIN && content != null && !isDeleted && !isArchived && canSeeSecrets

fun VaultItem.belongs(target: FillTarget): Boolean = canAutoFill && content!!.uris.any(target::matches)

/** What goes into a field of that role; null when the login has nothing for it. */
fun ItemContent.valueFor(role: FormFields.Role): String? = when (role) {
    FormFields.Role.USERNAME -> username
    FormFields.Role.PASSWORD -> password
    FormFields.Role.CODE -> OneTimeCode.parse(totp)?.code()
}?.ifEmpty { null }
