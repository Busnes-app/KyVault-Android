package org.kysecurity.vault.app

import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import androidx.browser.customtabs.CustomTabsIntent
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Until
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.kysecurity.vault.account.ServerAddress

/**
 * The app on a real phone that other people's things are on. `scripts/phone-try.sh` runs the parts, each in a process of its
 * own, and does what concerns the phone: settings, routes, the PIN. Nothing here changes a setting or knows the PIN.
 */
class PhoneTry {
    @get:Rule val phone = Phone()

    private val arguments = InstrumentationRegistry.getArguments()
    private val server = argument("server")
    private val email = argument("email")

    /** Not an argument: Android writes those in its log. */
    private val password by lazy { phone.shell("cat ${argument("answers")}/password").trim().ifEmpty { error("Without password") } }
    private val file = argument("file")

    private fun argument(name: String) = arguments.getString(name) ?: error("Without $name")

    private fun unlock() {
        phone.launch()
        phone.pin()
        phone.find(By.res("search"))
    }

    /** Not a check of the app: fills the test server. */
    @Test fun a_prepare() = runBlocking {
        val transport = (phone.context.applicationContext as VaultApp).model.transport
        val account = TestAccount(ServerAddress.typed(server)!!, transport, email, password)
        account.make()
        account.addLogin("Fern Mail", "ada@fernmail.test", "Quiet-Harbour-52", "https://fernmail.test")
        val rail = account.addLogin("Harbour Rail", "ada.l", "ticket-Lantern-7", "https://rail.example.test")
        account.attach(rail, file, "Coach 7, seat 52".toByteArray())
        account.addLogin("Test Form", "form-person", "form-Secret-1", "androidapp://${phone.context.packageName}.test")
        account.addLogin("Web Form", "web-person", "web-Secret-1", "https://form.example.test")
        account.addLogin("Local Page", "local-person", "web-Secret-1", "http://localhost")
        Unit
    }

    @Test fun b_firstStart() {
        phone.launch()
        phone.find(By.text("Krotri Vault"))
        phone.picture("welcome")
        phone.tap(By.res("own-server"))
        phone.type("server", server)
        phone.type("email", email)
        phone.type("password", "not the password")
        phone.tap(By.res("submit"))
        phone.tap("OK")
        phone.type("password", password)
        phone.tap(By.res("submit"))
        phone.pin()
        phone.find(By.text("Fern Mail"))
        phone.picture("list")
    }

    @Test fun c_restartAndUnlock() {
        unlock()
        phone.tap("Fern Mail")
        assertFalse("The password is on screen", phone.sees(By.text("Quiet-Harbour-52"), 1000))
        phone.tap(By.desc("Show"))
        phone.find(By.text("Quiet-Harbour-52"))
        phone.tap(By.desc("Back"))
        phone.tap("Settings")
        phone.tap("Lock now")
        phone.find(By.text("Vault is locked"))
        assertFalse("An item is on screen", phone.sees(By.text("Fern Mail"), 1000))
        phone.picture("locked")
        phone.tap(By.res("unlock"))
        phone.pin()
        phone.find(By.res("search"))
    }

    @Test fun d_attachedFile() {
        unlock()
        phone.tap("Harbour Rail")
        phone.tap(file)
        phone.find(By.text("Save without encryption?"))
        phone.tap("Choose a place")
        phone.saveInFiles()
        phone.find(By.text("File saved"))
        phone.picture("file")
        phone.find(By.text("Done")).click()
        val places = phone.shell("find /sdcard/ -path /sdcard/Android -prune -o -type f -name $file -print").lines().filter(String::isNotBlank)
        assertEquals("Saved in $places", 1, places.size)
        assertEquals("Coach 7, seat 52", phone.shell("cat ${places.single().trim()}"))
    }

    @Test fun e_fillInAnApp() {
        phone.openForm("AppForm")
        phone.fillFrom("Name")
        // A login names this app, but nobody has said yet that this is the real one.
        phone.find(By.text("No login for Test Form App"))
        assertFalse("A login is offered", phone.sees(By.text("Test Form"), 1000))
        phone.find(By.desc("Back")).click()
        phone.find(By.text("Nobody is signed in"))

        phone.launch()
        phone.pinIfAsked()
        phone.type("search", "form-person")
        phone.find(By.text("1 item")) // Before that the list still moves.
        phone.tap("Test Form")
        phone.tap(By.res("edit"))
        phone.tap(By.res("add-app"))
        phone.type("search", "test form")
        phone.find(By.text("Test Form App")).click()
        phone.find(By.text("Is “Test Form App” the real app?"))
        phone.device.findObjects(By.text("Add app")).last().click()
        // The login named the app before, so there is nothing to save: what is new is that this phone knows the app.
        phone.find(By.res("save"))

        phone.openForm("AppForm")
        phone.fillFrom("Name")
        phone.signedIn("form-person")
        phone.picture("filled-app")
    }

    @Test fun f_fillInATestBrowser() {
        phone.openForm("PageForm", "https://form.example.test/login")
        phone.fillFrom("Name")
        phone.find(By.textStartsWith("Is Test Form App a browser"))
        phone.find(By.text("Trust this browser")).click()
        phone.signedIn("web-person")
        phone.picture("filled-page")

        phone.openForm("PageForm", "https://form.example.test.other.example/")
        phone.fillFrom("Name")
        phone.find(By.textStartsWith("No login for form.example.test"))
        assertFalse("A login is offered", phone.sees(By.text("Web Form"), 1000))
    }

    /** The page opens over the test, in a tab that goes away with it: nothing stays behind in the person's browser. */
    @Test fun g_fillInFirefox() = fillInBrowser("org.mozilla.firefox", "firefox")

    /** Chrome needs "Autofill using another service" turned on in Chrome settings. */
    @Test fun g2_fillInChrome() = fillInBrowser("com.android.chrome", "chrome")

    private fun fillInBrowser(browser: String, label: String) {
        val tab = CustomTabsIntent.Builder().setShowTitle(true).build().intent.setPackage(browser)
        phone.context.startActivity(tab.setData(Uri.parse(argument("page"))).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        phone.find(By.pkg(browser).textContains("Nobody is signed in"), Phone.WAIT * 2)
        try {
            val fields = By.pkg(browser).clazz("android.widget.EditText")
            phone.device.wait(Until.findObjects(fields), Phone.WAIT).first().click()
            phone.find(By.text("Fill in with Krotri Vault"))
            phone.picture("$label-line")
            phone.find(By.text("Fill in with Krotri Vault")).click()
            phone.pinIfAsked()
            phone.find(By.pkg(browser).depth(0))
            phone.closeKeyboard()
            phone.find(By.pkg(browser).text("Sign in")).click()
            phone.find(By.pkg(browser).textContains("Signed in as local-person"))
            phone.picture("$label-filled")
        } finally {
            // The first may only close the keyboard.
            repeat(3) {
                if (phone.device.currentPackageName == browser) phone.device.pressBack()
                SystemClock.sleep(1000)
            }
        }
        assertTrue("$browser is still in front", phone.device.currentPackageName != browser)
    }

    @Test fun h_passkeys() {
        phone.openForm("PasskeyForm", "https://form.example.test")
        phone.find(By.text("Make a passkey")).click()
        phone.android("passkey-android-make")
        phone.pin()
        phone.find(By.text("Save a passkey"))
        phone.picture("passkey-save")
        phone.find(By.text("Web Form")).click()
        phone.pinIfAsked()
        phone.find(By.text("Passkey made"))

        phone.find(By.text("Use a passkey")).click()
        phone.android("passkey-android-use")
        phone.pinIfAsked()
        phone.find(By.text("Signed in as person"))
        phone.picture("passkey-signed-in")

        phone.openForm("PasskeyForm", "https://form.example.test.other.example")
        phone.find(By.text("Use a passkey")).click()
        // Android may offer another device by itself. Nothing of this vault may be among that.
        val sheet = By.pkg(Phone.CREDENTIAL_SHEET).depth(0)
        val refused = By.textStartsWith("Not signed in")
        assertTrue("No answer", phone.device.wait({ it.hasObject(refused) || it.hasObject(sheet) }, Phone.WAIT))
        if (phone.sees(refused, 1000)) return
        phone.device.findObject(By.text("View options"))?.click()
        phone.picture("passkey-other-site")
        for (word in listOf("Krotri Vault", "passkey-person", "Web Form")) {
            assertFalse("$word is offered to another site", phone.sees(By.textContains(word), 1000))
        }
        phone.device.pressBack()
        phone.find(refused)
    }

    /** The script has taken away the route to the server. */
    @Test fun i_withoutServer() {
        unlock()
        phone.tap("Fern Mail")
        phone.tap(By.desc("Show"))
        phone.find(By.text("Quiet-Harbour-52"))
        phone.tap(By.res("edit"))
        phone.type("username", "changed-offline")
        phone.tap(By.res("save"))
        phone.find(By.textStartsWith("Could not reach the server. Your changes are kept on this phone"))
        phone.picture("without-server")
        phone.tap("OK")
        phone.find(By.text("changed-offline"))
        SystemClock.sleep(1000)
    }

    /** The route is back, and the app was ended in the middle of the edit. */
    @Test fun j_unsavedEdit() {
        phone.launch()
        phone.pin()
        phone.find(By.text("changed-offline"))
        phone.tap(By.res("save"))
        phone.find(By.res("search"))
        phone.find(By.text("changed-offline"))
    }

    @Test fun k_signOut() {
        unlock()
        phone.tap("Settings")
        phone.tap("Sign out")
        phone.find(By.text("Sign out?"))
        phone.device.findObjects(By.text("Sign out")).last().click()
        phone.find(By.res("own-server"))
    }
}
