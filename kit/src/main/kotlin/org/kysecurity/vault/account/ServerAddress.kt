package org.kysecurity.vault.account

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/** The address of a vault server. Always HTTPS; a path before the API stays, for servers below one. */
@ConsistentCopyVisibility
data class ServerAddress internal constructor(val origin: String) {
    val name: String get() = origin.removePrefix("https://")

    companion object {
        /** Reads what a person typed: `vault.example.org`, or the whole address. */
        fun typed(typed: String): ServerAddress? {
            var text = typed.trim()
            if ("://" !in text) text = "https://$text"
            val url = text.toHttpUrlOrNull() ?: return null
            // Judged as typed: the parser tidies paths up, and a path that needs it is not a server's address.
            val authority = text.substringAfter("://").takeWhile { it !in "/\\?#" }
            val path = text.substringAfter("://").drop(authority.length).takeWhile { it !in "?#" }
            if (!url.isHttps || '@' in authority || '%' in path || ".." in path || '\\' in path) return null
            val host = if (':' in url.host) "[${url.host}]" else url.host
            val port = if (url.port == 443) "" else ":${url.port}"
            return ServerAddress("https://" + host + port + url.encodedPath.trimEnd('/'))
        }
    }
}
