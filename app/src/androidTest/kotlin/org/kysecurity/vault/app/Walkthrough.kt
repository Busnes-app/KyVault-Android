package org.kysecurity.vault.app

import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.kysecurity.vault.account.HTTPRequest
import org.kysecurity.vault.account.PasswordSignIn
import org.kysecurity.vault.account.PhoneInfo
import org.kysecurity.vault.account.ServerAddress
import org.kysecurity.vault.tools.OneTimeCode

/**
 * The app from the first sign-in to the last sign-out. `scripts/walkthrough.sh` runs each part in a process of its own,
 * in the order of their names, so each begins with a cold start and finds what the one before left on the phone.
 */
class Walkthrough {
    @get:Rule val phone = Phone()

    private val arguments = InstrumentationRegistry.getArguments()
    private val server = arguments.getString("server")!!

    private fun fillIn(address: String?, email: String?, password: String) {
        address?.let { phone.type("server", it) }
        email?.let { phone.type("email", it) }
        phone.type("password", password)
        phone.tap(By.res("submit"))
    }

    private fun unlock() {
        phone.launch()
        phone.pin()
        phone.find(By.res("search"))
    }

    @Test fun a_signIn() {
        phone.launch()
        phone.find(By.text("Krotri Vault"))
        phone.picture("welcome")
        phone.tap(By.res("own-server"))
        fillIn(server, "walker@example.test", "not the password")
        phone.tap("OK")
        fillIn(null, null, PASSWORD)
        phone.pin()
        phone.find(By.text("Fern Mail"))
        phone.find(By.text("Favourites"))
        phone.picture("list")
    }

    @Test fun b_findAndShow() {
        unlock()
        phone.type("search", "rail")
        phone.gone(By.text("Fern Mail"))
        phone.tap("Harbour Rail")
        phone.find(By.text("Travel"))
        phone.find(By.text("ada.l"))
        assertFalse("The password is on screen", phone.sees(By.text("ticket-Lantern-7"), 1000))
        phone.tap(By.desc("Show"))
        phone.find(By.text("ticket-Lantern-7"))
        phone.tap(By.desc("Back"))
        phone.tap(By.desc("Clear the search"))
        phone.tap("Fern Mail")
        phone.find(By.descStartsWith("Verification code "))
        phone.picture("item")
        phone.tap(By.desc("Back"))
        phone.tap("Locked Drawer")
        phone.find(By.textContains("asks for another check"))
        phone.tap("Show")
        phone.pin()
        phone.find(By.text("ada"))
    }

    @Test fun c_addAndChange() {
        unlock()
        phone.tap(By.res("add"))
        phone.tap("Login")
        phone.type("name", "Garden Club")
        phone.type("username", "ada")
        phone.tap(By.desc("Generate a password"))
        phone.picture("generator")
        val password = phone.find(By.res("generated")).text
        assertTrue(password.length >= 12)
        phone.tap(By.res("use"))
        phone.type("website", "garden.example.test")
        phone.tap(By.res("save"))
        phone.tap("Garden Club")
        phone.tap(By.desc("Show"))
        assertEquals(password, phone.find(By.text(password)).text)
        phone.tap(By.res("edit"))
        phone.type("username", "ada-lovelace")
        phone.picture("edit")
        phone.tap(By.res("save"))
        phone.find(By.text("ada-lovelace"))
        phone.tap(By.desc("Add to favourites"))
        phone.find(By.desc("Remove from favourites"))
        phone.tap(By.desc("More"))
        phone.tap("Move to trash")
        phone.gone(By.desc("Remove from favourites"))
        phone.tap("Move to trash")
        phone.gone(By.text("ada-lovelace"))
        phone.find(By.res("search"))
        phone.tap(By.desc("Show"))
        phone.tap("Trash")
        phone.tap("Garden Club")
        phone.tap("Restore")
        phone.gone(By.text("Garden Club"))
    }

    @Test fun d_lockAndLook() {
        unlock()
        phone.tap("Settings")
        phone.picture("settings")
        phone.tap("Appearance")
        phone.tap("Dark")
        phone.picture("appearance-dark")
        phone.tap(By.desc("Back"))
        phone.tap("Vault")
        phone.picture("list-dark")
        phone.tap("Settings")
        phone.tap("Lock now")
        phone.find(By.text("Vault is locked"))
        phone.picture("locked-dark")
        assertFalse("An item is on screen", phone.sees(By.text("Fern Mail"), 1000))
        phone.tap(By.res("unlock"))
        phone.pin()
        phone.find(By.res("search"))
        phone.tap("Settings")
        phone.tap("Appearance")
        phone.tap("Light")
    }

    /** `walkthrough.sh` turns the network off before this and on after it. */
    @Test fun e_offline() {
        unlock()
        phone.tap("Fern Mail")
        phone.tap(By.desc("Show"))
        phone.find(By.text("Quiet-Harbour-52"))
        phone.tap(By.res("edit"))
        phone.type("username", "nobody")
        phone.tap(By.res("save"))
        // Not saved, said so, and still in the form.
        phone.find(By.textStartsWith("Could not reach the server"))
        phone.tap("OK")
        phone.find(By.text("nobody"))
    }

    /** The server ends every sign-in, as it does when the person asks for that in the web vault. */
    @Test fun f_signInAgain() {
        endSignIns()
        unlock()
        phone.find(By.text("Fern Mail"))
        phone.tap("Sign in again to sync")
        fillIn(null, null, PASSWORD)
        phone.pin()
        phone.find(By.res("search"))
        phone.gone(By.text("Sign in again to sync"))
        phone.find(By.text("Fern Mail"))
    }

    @Test fun g_signOut() {
        unlock()
        phone.tap("Settings")
        phone.tap("Sign out")
        phone.find(By.text("Sign out?"))
        phone.device.findObjects(By.text("Sign out")).last().click()
        phone.find(By.res("own-server"))
    }

    @Test fun h_secondStep() {
        phone.launch()
        phone.tap(By.res("own-server"))
        fillIn(server, "second@example.test", PASSWORD)
        phone.find(By.text("Second step"))
        phone.picture("second-step")
        phone.type("code", OneTimeCode.parse(arguments.getString("codes")!!)!!.code())
        phone.tap(By.res("submit"))
        phone.pin()
        phone.find(By.text("Only Item"))
        assertFalse("An item of the other account", phone.sees(By.text("Fern Mail"), 1000))
    }

    private fun endSignIns() = runBlocking {
        val model = (phone.context.applicationContext as VaultApp).model
        val email = "walker@example.test"
        val (session, _) = PasswordSignIn(
            ServerAddress.typed(server)!!, email, PhoneInfo("5d0c8f0e-7f0b-4d5e-9d4f-3b1f0c0a7e11", "Another device"), null, model.transport,
        ).start(PASSWORD)
        val master = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(PASSWORD.toCharArray(), email.toByteArray(), 600_000, 256)).encoded
        val hash = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(master, "HmacSHA256"))
            doFinal(PASSWORD.toByteArray() + ByteBuffer.allocate(4).putInt(1).array())
        }
        val body = """{"masterPasswordHash":"${java.util.Base64.getEncoder().encodeToString(hash)}"}"""
        val reply = model.transport(
            HTTPRequest("POST", "https://$server/api/accounts/security-stamp", mapOf("Authorization" to "Bearer ${session.accessToken}"))
                .body("application/json", body.toByteArray()),
        )
        assertTrue("The server answered ${reply.status}", reply.isSuccess)
    }

    private companion object {
        const val PASSWORD = "correct horse battery"
    }
}
