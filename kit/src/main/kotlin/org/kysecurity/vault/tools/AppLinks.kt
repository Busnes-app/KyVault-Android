package org.kysecurity.vault.tools

import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration.Companion.minutes
import kotlin.time.TimeSource
import org.kysecurity.vault.account.HTTPRequest
import org.kysecurity.vault.account.Transport
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.model.JSON

/**
 * Whether a site says that an app is its own (Digital Asset Links). An app can claim any site, so the site is asked, and
 * no answer means no.
 */
class AppLinks(private val transport: Transport) {
    private data class Question(val site: String, val app: String, val certificates: Set<String>)

    private val agreed = ConcurrentHashMap<Question, TimeSource.Monotonic.ValueTimeMark>()

    /** [certificates]: SHA-256 of every certificate the app is signed with, in hex. */
    suspend fun allows(site: String, app: String, certificates: Set<String>): Boolean {
        if (!SiteMatch.isSite(site) || certificates.isEmpty()) return false
        val question = Question(site, app, certificates)
        if (agreed[question]?.let { it.elapsedNow() < 10.minutes } == true) return true
        val reply = try {
            transport(HTTPRequest("GET", "https://$site/.well-known/assetlinks.json", timeoutSeconds = 5))
        } catch (_: VaultError) {
            return false
        }
        val allows = reply.status == 200 && runCatching { says(JSON.parse(reply.body), question) }.getOrDefault(false)
        if (allows) agreed[question] = TimeSource.Monotonic.markNow() else agreed.remove(question)
        return allows
    }

    private fun says(list: JSON, question: Question): Boolean {
        val named = list.array.orEmpty().filter { statement ->
            val target = statement["target"]
            statement["relation"]?.array.orEmpty().any { it.string == SIGN_IN } && target?.get("namespace")?.string == "android_app" &&
                target["package_name"]?.string == question.app
        }.flatMap { it["target"]!!["sha256_cert_fingerprints"]?.array.orEmpty() }.mapNotNull { it.string?.let(::plain) }
        return named.containsAll(question.certificates.map(::plain))
    }

    private fun plain(fingerprint: String) = fingerprint.replace(":", "").lowercase()

    private companion object { const val SIGN_IN = "delegate_permission/common.get_login_creds" }
}
