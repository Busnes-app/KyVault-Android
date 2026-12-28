package org.kysecurity.vault.app

import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.Until
import java.io.File
import java.nio.ByteBuffer
import java.util.regex.Pattern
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
import org.kysecurity.vault.model.VaultFile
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

    private fun saveInFiles() =
        phone.find(By.pkg(FILES).text(Pattern.compile("save", Pattern.CASE_INSENSITIVE)).enabled(true)).click()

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
        phone.tap("Season-ticket.txt")
        phone.find(By.text("Save without encryption?"))
        phone.tap("Choose a place")
        saveInFiles()
        phone.find(By.text("File saved"))
        phone.picture("file")
        phone.find(By.text("Done")).click()
        assertEquals("Coach 7, seat 52", phone.shell("cat /sdcard/Download/Season-ticket.txt"))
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
        val password = phone.find(By.res("generated")).text
        phone.picture("generator")
        assertTrue(password.length >= 12)
        phone.tap(By.res("use"))
        phone.type("website", "garden.example.test")
        phone.tap(By.res("save"))
        phone.find(By.res("search"))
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
        phone.tap(By.desc("Filter"))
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

    /** With the largest text Android offers. */
    @Test fun db_largeText() {
        phone.shell("settings put system font_scale 2.0")
        try {
            fun look(name: String) { phone.picture("large-$name"); phone.everythingHasWords() }
            unlock()
            look("list")
            phone.tap("Fern Mail")
            phone.find(By.descStartsWith("Verification code "))
            look("item")
            phone.reach(By.text("Created"))
            look("item-end")
            phone.tap(By.res("edit"))
            look("edit")
            phone.tap(By.desc("Back"))
            phone.tap(By.desc("Back"))
            phone.tap("Generator")
            look("generator")
            phone.tap("Settings")
            look("settings")
            phone.tap("Appearance")
            look("appearance")
            phone.tap(By.desc("Back"))
            phone.tap("Import and export")
            look("files")
            phone.tap(By.desc("Back"))
            phone.reach(By.text("Lock now")).click()
            phone.find(By.text("Vault is locked"))
            look("locked")
        } finally {
            phone.shell("settings put system font_scale 1.0")
        }
    }

    /** A phone without room for its copy: the change is on the server, and nobody is told that it is saved here too. */
    @Test fun ca_withoutRoom() {
        val copy = phone.context.noBackupFilesDir
        val block = File(copy, "vault.sealed.next")
        fun change(name: String) {
            phone.tap(By.res("edit"))
            phone.type("username", name)
            phone.tap(By.res("save"))
        }
        unlock()
        phone.tap("Garden Club")
        phone.find(By.res("edit"))
        SystemClock.sleep(3000)
        assertTrue(block.mkdir() && File(block, "in the way").createNewFile())
        try {
            for (name in listOf("no-room-1", "no-room-2")) {
                change(name)
                phone.find(By.textContains("on the server, but"))
                assertFalse("It says saved", phone.sees(By.text("Changes saved"), 1000))
                phone.tap("OK")
                phone.find(By.text(name))
            }
        } finally {
            block.deleteRecursively()
        }
        change("ada-lovelace")
        phone.find(By.text("Changes saved"))
        phone.find(By.text("ada-lovelace"))
    }

    @Test fun da_filesAndArchive() {
        unlock()
        phone.tap("Bicycle lock")
        phone.tap(By.desc("More"))
        phone.tap("Archive")
        phone.find(By.desc("Add to favourites"))
        phone.tap(By.desc("Back"))
        phone.gone(By.text("Bicycle lock"))
        phone.tap(By.desc("Filter"))
        phone.tap("Archive")
        phone.tap("Bicycle lock")
        phone.tap(By.desc("More"))
        phone.tap("Take out of the archive")
        phone.tap(By.desc("Back"))
        phone.gone(By.text("Bicycle lock"))
        phone.tap(By.desc("Filter"))
        phone.tap("All items")
        phone.find(By.text("Bicycle lock"))

        phone.tap("Settings")
        phone.tap("Import and export")
        phone.picture("files")
        phone.tap("Export the vault")
        phone.find(By.text("Export without encryption?"))
        phone.picture("export")
        phone.find(By.text("Export anyway")).click()
        phone.pin()
        saveInFiles()
        phone.find(By.text("Import and export"))
        SystemClock.sleep(2000)
        val name = phone.shell("ls /sdcard/Download").lines().single { it.startsWith("krotri-vault-") }
        val file = VaultFile.read(phone.shell("cat /sdcard/Download/$name").toByteArray())
        phone.shell("rm /sdcard/Download/$name")
        assertEquals(0, file.left)
        assertEquals("ada@fernmail.test", file.entries.single { it.content.name == "Fern Mail" }.content.username)
        assertEquals("Travel", file.entries.single { it.content.name == "Harbour Rail" }.folder)

        for (result in listOf("2 items were added.", "Everything in this file is already in your vault.")) {
            phone.tap("Choose a file")
            phone.find(By.pkg(FILES).text("import.csv")).click()
            phone.find(By.text("It holds 2 items."))
            phone.find(By.text("Import items")).click()
            phone.find(By.text(result))
            phone.picture("import")
            phone.find(By.text("OK")).click()
        }
        phone.tap(By.desc("Back"))
        phone.tap("Vault")
        phone.type("search", "lighthouse")
        phone.gone(By.text("Fern Mail"))
        phone.tap("Lighthouse, north")
        phone.find(By.text("keeper"))
        phone.find(By.text("Coast"))
    }

    @Test fun e_fillInAnApp() {
        useForFilling()
        openForm("AppForm")
        fillFrom("Name")
        // A login names this app, but nobody has said yet that this is the real one.
        phone.find(By.text("No login for Test Form App"))
        assertFalse("A login is offered", phone.sees(By.text("Test Form"), 1000))
        phone.picture("fill-app-unknown")
        phone.find(By.desc("Back")).click()
        phone.find(By.text("Nobody is signed in"))

        phone.launch()
        phone.pinIfAsked()
        phone.type("search", "form-person")
        phone.tap("Test Form")
        phone.tap(By.res("edit"))
        phone.tap(By.res("add-app"))
        phone.type("search", "test form")
        phone.find(By.text("Test Form App")).click()
        phone.find(By.text("Is “Test Form App” the real app?"))
        phone.picture("add-app")
        phone.device.findObjects(By.text("Add app")).last().click()
        phone.find(By.res("save"))

        openForm("AppForm")
        fillFrom("Name")
        signedIn("form-person")
        phone.picture("filled-app")

        openForm("AppForm")
        fillFrom("Password")
        signedIn("form-person")
    }

    @Test fun f_fillInABrowser() {
        useForFilling()
        openForm("PageForm", "https://form.example.test/login")
        fillFrom("Name")
        phone.find(By.textStartsWith("Is Test Form App a browser"))
        phone.picture("fill-new-browser")
        phone.find(By.text("Trust this browser")).click()
        signedIn("web-person")
        phone.picture("filled-page")

        openForm("PageForm", "https://form.example.test.other.example/")
        fillFrom("Name")
        phone.find(By.textStartsWith("No login for form.example.test"))
        assertFalse("A login is offered", phone.sees(By.text("Web Form"), 1000))
        assertFalse("There is a way around it", phone.sees(By.res("search"), 1000))
        phone.picture("fill-other-site")
        phone.find(By.desc("Back")).click()
        phone.find(By.text("Nobody is signed in"))
    }

    @Test fun fa_passkeys() {
        for (setting in listOf("credential_service", "credential_service_primary")) {
            phone.shell("settings put secure $setting ${phone.context.packageName}/org.kysecurity.vault.app.PasskeyService")
        }
        phone.device.waitForIdle()
        openForm("PasskeyForm", "https://form.example.test")
        phone.find(By.text("Make a passkey")).click()
        android("passkey-android-make")
        phone.pin()
        phone.find(By.text("Save a passkey"))
        phone.find(By.text("Web Form"))
        phone.picture("passkey-save")
        phone.find(By.text("Web Form")).click()
        phone.pinIfAsked()
        phone.find(By.text("Passkey made"))

        phone.find(By.text("Use a passkey")).click()
        android("passkey-android-use")
        phone.pinIfAsked()
        phone.find(By.text("Signed in as person"))
        phone.picture("passkey-signed-in")

        // For a page of another site there is nothing.
        openForm("PasskeyForm", "https://form.example.test.other.example")
        phone.find(By.text("Use a passkey")).click()
        phone.find(By.textStartsWith("Not signed in"))
    }

    /** Android's own sheet, with one thing to choose from. */
    private fun android(picture: String) {
        phone.find(By.pkg("com.android.credentialmanager").depth(0))
        val yes = By.pkg("com.android.credentialmanager").text(Pattern.compile("Continue|Create|Sign in|Save"))
        assertTrue("No button on Android's sheet", phone.sees(yes))
        phone.picture(picture)
        phone.find(yes).click()
    }

    /** Android forgets the choice whenever the app is stopped by force, as before each part. */
    private fun useForFilling() {
        phone.shell("settings put secure autofill_service ${phone.context.packageName}/org.kysecurity.vault.app.FillService")
        phone.device.waitForIdle()
    }

    private fun openForm(name: String, address: String? = null) {
        // A new task, emptied first.
        val said = phone.shell(
            "am start -W -f 0x10008000 -n ${phone.context.packageName}.test/org.kysecurity.vault.forms.$name" +
                address?.let { " --es address $it" }.orEmpty(),
        )
        assertTrue("The form did not start: $said", "Status: ok" in said)
        phone.find(By.text("Nobody is signed in"))
    }

    private fun fillFrom(field: String) {
        phone.device.wait(Until.findObjects(By.clazz("android.widget.EditText")), Phone.WAIT)[if (field == "Name") 0 else 1].click()
        phone.find(By.text("Fill in with Krotri Vault")).click()
        phone.pinIfAsked()
    }

    private fun signedIn(name: String) {
        phone.find(By.pkg("${phone.context.packageName}.test").depth(0))
        phone.find(By.text("Sign in")).click()
        phone.find(By.text("Signed in as $name"))
    }

    /** `walkthrough.sh` turns the network off before this and on after it. */
    @Test fun g_offline() {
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
        SystemClock.sleep(1000)
    }

    /** The app was ended in the middle of the edit. */
    @Test fun ga_draft() {
        phone.launch()
        phone.pin()
        phone.find(By.text("nobody"))
        phone.picture("draft")
        val preferences = (phone.context.applicationContext as VaultApp).model.preferences
        val usual = preferences.lockAfter
        preferences.lockAfter = 0
        try {
            phone.device.pressHome()
            phone.gone(By.pkg(phone.context.packageName).depth(0))
            phone.launch()
            phone.pin()
            phone.find(By.text("nobody"))
        } finally {
            preferences.lockAfter = usual
        }
        phone.tap(By.res("save"))
        // A restored edit has no page under it but the list.
        phone.find(By.res("search"))
        phone.find(By.text("nobody"))
    }

    /** The server ends every sign-in, as it does when the person asks for that in the web vault. */
    @Test fun h_signInAgain() {
        endSignIns()
        unlock()
        phone.find(By.text("Fern Mail"))
        phone.tap("Sign in again to sync")
        fillIn(null, null, PASSWORD)
        phone.pin()
        phone.find(By.res("search"))
        phone.gone(By.text("Sign in again to sync"))
        phone.find(By.text("Fern Mail"))
        assertTrue(File(keys, "session.sealed").delete())
    }

    private val keys get() = File(phone.context.noBackupFilesDir, "keys")

    /** A phone that lost who is signed in still has the vault. */
    @Test fun ha_withoutSession() {
        phone.launch()
        phone.find(By.text("Vault could not start"))
        phone.picture("no-session")
        phone.tap(By.res("sign-in-again"))
        phone.tap(By.res("own-server"))
        untilServed(phone.question) { fillIn(server, "walker@example.test", PASSWORD) }
        phone.pin()
        phone.find(By.text("Fern Mail"))
        keys.listFiles()!!.single { it.name.endsWith(".key") }.writeBytes(byteArrayOf(1, 2, 3))
    }

    @Test fun hb_damagedKey() {
        phone.launch()
        phone.tap("OK")
        phone.picture("damaged-key")
        phone.tap(By.res("sign-in-again"))
        untilServed(phone.question) { fillIn(null, null, PASSWORD) }
        phone.pin()
        phone.find(By.text("Fern Mail"))
    }

    @Test fun i_signOut() {
        unlock()
        phone.tap("Settings")
        phone.tap("Sign out")
        phone.find(By.text("Sign out?"))
        phone.device.findObjects(By.text("Sign out")).last().click()
        phone.find(By.res("own-server"))
    }

    @Test fun j_secondStep() {
        phone.launch()
        phone.tap(By.res("own-server"))
        untilServed(By.text("Second step")) { fillIn(server, "second@example.test", PASSWORD) }
        phone.picture("second-step")
        untilServed(phone.question) {
            phone.type("code", OneTimeCode.parse(arguments.getString("codes")!!)!!.code())
            phone.tap(By.res("submit"))
        }
        phone.pin()
        phone.find(By.text("Only Item"))
        assertFalse("An item of the other account", phone.sees(By.text("Fern Mail"), 1000))
    }

    /** The server takes only so many sign-ins a minute, and the parts before have used them. The app says so, and it can be tried again. */
    private fun untilServed(next: BySelector, submit: () -> Unit) {
        val busy = By.textStartsWith("The server is busy")
        repeat(6) {
            submit()
            phone.device.wait({ it.hasObject(next) || it.hasObject(busy) }, Phone.WAIT)
            if (!phone.device.hasObject(busy)) return phone.find(next).let {}
            phone.tap("OK")
            SystemClock.sleep(15_000)
        }
        throw AssertionError("The server stayed busy")
    }

    private fun endSignIns() = runBlocking {
        val model = (phone.context.applicationContext as VaultApp).model
        val email = "walker@example.test"
        val (session, _) = PasswordSignIn(
            ServerAddress.typed(server)!!, email, PhoneInfo("5d0c8f0e-7f0b-4d5e-9d4f-3b1f0c0a7e11", "Another device"), transport = model.transport,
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
        const val FILES = "com.google.android.documentsui"
        const val PASSWORD = "correct horse battery"
    }
}
