package org.kysecurity.vault.model

import org.kysecurity.vault.tools.FormFields
import org.kysecurity.vault.tools.OneTimeCode
import org.kysecurity.vault.tools.SiteMatch

/** Where a login would go: a page a browser shows, or an app's own form. */
sealed class FillTarget {
    /** What is added to a login that the person wants to use here again. */
    abstract val uri: String

    internal abstract fun matches(entry: LoginURI): Boolean

    /** [isSecure] is false for a page anybody on the way can change, and when the browser does not say. */
    data class Site(val host: String, val isSecure: Boolean) : FillTarget() {
        override val uri: String get() = (if (isSecure) "https://" else "http://") + host

        // A login saved without a scheme, or for https, is not for an open page.
        override fun matches(entry: LoginURI) =
            (isSecure || entry.uri.trim().startsWith("http://", ignoreCase = true)) && SiteMatch.matches(entry, uri)
    }

    /** Android's name of an app. Whether it is the right one is up to its certificate, which the app checks. */
    data class App(val name: String) : FillTarget() {
        override val uri: String get() = "androidapp://$name"
        override fun matches(entry: LoginURI) = entry.match != NEVER && entry.uri.trim().removeSuffix("/") == uri
    }

    private companion object { const val NEVER = 5 }
}

val VaultItem.canAutoFill: Boolean
    get() = kind == ItemKind.LOGIN && content != null && !isDeleted && !isArchived && canSeeSecrets

fun VaultItem.belongs(target: FillTarget): Boolean = canAutoFill && content!!.uris.any(target::matches)

/** What goes into a field of that role; null when the login has nothing for it. */
fun ItemContent.valueFor(role: FormFields.Role): String? = when (role) {
    FormFields.Role.USERNAME -> username
    FormFields.Role.PASSWORD -> password
    FormFields.Role.CODE -> OneTimeCode.parse(totp)?.code()
}?.ifEmpty { null }
