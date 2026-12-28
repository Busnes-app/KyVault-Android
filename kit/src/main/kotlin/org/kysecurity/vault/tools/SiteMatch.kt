package org.kysecurity.vault.tools

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.defaultPort
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.kysecurity.vault.model.LoginURI

/**
 * Which logins belong to a website. Only the same host, or one below it, counts: a login saved for `bank.test` is
 * offered on `login.bank.test`, and one saved for `login.bank.test` is not offered on `evil.bank.test`. Another port is
 * another site.
 */
object SiteMatch {
    /** The host of an address as people save it, with or without a scheme. Names in other scripts come as `xn--…`. */
    fun host(address: String): String? = parse(address)?.host?.removeSuffix(".")?.removePrefix("www.")?.ifEmpty { null }

    /** `match` is how the person set the address to be compared; null is the usual way. */
    fun matches(entry: LoginURI, site: String): Boolean {
        val asked = site.trim()
        val visited = host(asked) ?: return false
        return when (entry.match) {
            null, 0, 1 -> {
                val saved = host(entry.uri) ?: return false
                val isExact = entry.match == 1
                if (port(entry.uri) != port(asked)) return false
                // The host "exactly" is what match 1 means. An IP address has nothing below it, and under a public
                // suffix such as `co.za` or `github.io` strangers have their own sites.
                saved == visited || !isExact && !isIP(saved) && visited.endsWith(".$saved") &&
                    saved.split('.').size > PublicSuffixes.length(visited)
            }
            2 -> asked.startsWith(entry.uri) && host(entry.uri) == visited && port(entry.uri) == port(asked)
            3 -> asked == entry.uri
            // Regular expressions come from the vault and could hang the phone; "never" means never.
            else -> false
        }
    }

    /** Whether only the port keeps a login from [site]. Android names the host of a page but never its port. */
    fun isOnAnotherPort(entry: LoginURI, site: String): Boolean =
        entry.match in setOf(null, 0, 1, 2) && host(entry.uri) == host(site) && port(entry.uri) != port(site)

    /**
     * Whether a page at [origin] may use passkeys of [site]: the same host or one below it, over https, and never the
     * whole of a public suffix (WebAuthn, "is a registrable domain suffix of or is equal to").
     */
    fun mayUsePasskeys(origin: String, site: String): Boolean {
        val page = origin.toHttpUrlOrNull() ?: return false
        return page.isHttps && isSite(site) && (page.host == site || page.host.endsWith(".$site"))
    }

    /** A plain name under which somebody has their own site. */
    fun isSite(name: String): Boolean =
        "https://$name/".toHttpUrlOrNull()?.host == name && !isIP(name) && name.split('.').size > PublicSuffixes.length(name)

    private fun parse(address: String): HttpUrl? {
        val text = address.trim()
        return (if ("://" in text) text else "https://$text").toHttpUrlOrNull()
    }

    /** Null when it is the usual one. */
    private fun port(address: String): Int? = parse(address)?.let { url -> url.port.takeIf { it != defaultPort(url.scheme) } }

    private fun isIP(host: String): Boolean = ':' in host || host.split('.').all { it.toUByteOrNull() != null }
}

/** The public suffix list: names under which anybody can get a site. `scripts/public-suffixes.py` renews it. */
internal object PublicSuffixes {
    val rules: Set<String> by lazy { resourceLines("public-suffixes.txt").filterTo(HashSet()) { !it.startsWith("//") } }

    /** How many labels of [host] are its public suffix. An unknown ending counts as one. */
    fun length(host: String): Int {
        val labels = host.split('.')
        for (count in labels.size downTo 1) {
            val name = labels.takeLast(count).joinToString(".")
            if ("!$name" in rules) return count - 1
            if (name in rules) return count
            if (count > 1 && "*." + labels.takeLast(count - 1).joinToString(".") in rules) return count
        }
        return 1
    }
}
