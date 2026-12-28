package org.kysecurity.vault.krotri

import org.kysecurity.vault.account.PasswordSignIn
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.account.Session
import org.kysecurity.vault.account.Transport
import org.kysecurity.vault.account.VaultAPI
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.JSON

/**
 * Signing in to the hosted vault with a Krotri account. The page in the browser gives this phone the person's vault
 * subkey, sealed to a key made for this one attempt; the vault server never sees it.
 */
class KrotriSignIn(private val vault: HostedVault, private val phone: PhoneInfo, private val transport: Transport) {
    /** [openPage] shows the sign-in page and returns the address it ended at. */
    suspend fun signIn(openPage: suspend (String) -> String): Pair<Session, VaultKey> {
        val server = ServerAddress.typed(vault.origin) ?: throw VaultError.Unfinished
        val attempt = KeyringAttempt(vault)
        val start = post("/identity/connect/native/start", JSON.of(
            "platform" to JSON.Text("android"), "keyring_pk" to JSON.Text(attempt.publicKey),
            "state" to JSON.Text(attempt.state),
            "code_challenge" to JSON.Text(KeyringAttempt.challenge(attempt.verifier)),
            "vault_code_challenge" to JSON.Text(KeyringAttempt.challenge(attempt.vaultVerifier)),
        ))
        val page = start["authorize_url"]?.string
        val nonce = page?.let { KeyringHandoff.checkAuthorizeURL(it, attempt) }
        if (start["redirect_uri"]?.string != vault.redirectURI || nonce == null) throw VaultError.Unfinished

        val callback = KeyringHandoff.parseCallback(openPage(page), attempt) as? KeyringHandoff.Callback.Code
            ?: throw VaultError.Unfinished
        val exchanged = post("/identity/connect/native/exchange", JSON.of(
            "platform" to JSON.Text("android"), "code" to JSON.Text(callback.code), "state" to JSON.Text(attempt.state),
            "code_verifier" to JSON.Text(attempt.verifier), "keyring_pk" to JSON.Text(attempt.publicKey),
        ))
        val vaultCode = exchanged["code"]?.string
        if (exchanged["state"]?.string != attempt.state || vaultCode == null) throw VaultError.Unfinished

        val reply = transport(VaultAPI.form(server.origin + "/identity/connect/token", listOf(
            "grant_type" to "authorization_code", "client_id" to "mobile", "scope" to "api offline_access",
            "code" to vaultCode, "code_verifier" to attempt.vaultVerifier, "redirect_uri" to vault.redirectURI,
            "device_identifier" to phone.id, "device_name" to phone.name,
            "device_type" to VaultAPI.DEVICE_TYPE.toString(),
        )))
        if (!reply.isSuccess) throw PasswordSignIn.refusal(reply)
        val api = VaultAPI(Session.new(server, "", phone, isKrotri = true).takingTokens(reply.json), transport) {}

        val binding = KeyringBinding.read(api.call("POST", "/api/tenancy/keyring/binding", "{}".utf8).json)
        val sealed = callback.key
        if (binding == null || !KeyringHandoff.isOwn(binding, attempt, callback.code, nonce) ||
            !(if (sealed == null) !binding.delivered else binding.handoffExpected)
        ) throw VaultError.Unfinished
        if (sealed == null) throw VaultError.NoKeyring
        val subkey = KeyringHandoff.open(sealed, binding, attempt.seed)

        val stored = try {
            api.call("GET", "/api/tenancy/keyring").json
        } catch (_: VaultError.Refused) {
            throw VaultError.NoKeyring
        }
        val wrapped = stored["keyringUserKey"]?.string
        if (stored["keyVersion"]?.int != sealed.keyVersion || wrapped == null) throw VaultError.NoKeyring
        val key = KeyringHandoff.openUserKey(wrapped, subkey, binding, sealed.keyVersion)
        // The calls above may have renewed the tokens.
        return api.session to key
    }

    private suspend fun post(path: String, body: JSON): JSON {
        val reply = transport(VaultAPI.request("POST", vault.origin + path).body("application/json", body.data))
        if (!reply.isSuccess) throw PasswordSignIn.refusal(reply)
        return reply.json
    }
}
