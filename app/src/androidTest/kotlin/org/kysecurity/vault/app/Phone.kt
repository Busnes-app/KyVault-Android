package org.kysecurity.vault.app

import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Build
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.Direction
import androidx.test.uiautomator.StaleObjectException
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import java.io.File
import java.util.regex.Pattern
import org.junit.Assert.assertTrue
import org.junit.rules.TestWatcher
import org.junit.runner.Description

/**
 * An emulator with the PIN 1234, used the way a person does: by what is on screen. On somebody's phone nothing here knows
 * the PIN: `scripts/phone-try.sh` answers the question, and names a folder where both sides say how far they are.
 */
class Phone : TestWatcher() {
    val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    val device: UiDevice = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
    private val pictures = File(context.getExternalFilesDir(null), "pictures").apply { mkdirs() }

    private val answers = InstrumentationRegistry.getArguments().getString("answers")
    private var isAnswering = false

    override fun failed(error: Throwable, description: Description) {
        if (answers != null) {
            // Nothing is looked at while a PIN may be on its way, and no picture is taken of somebody's other apps.
            if (isAnswering) return
            val front = device.currentPackageName
            if (front !in OURS && front !in InstrumentationRegistry.getArguments().getString("pictured").orEmpty().split(",")) {
                return File(pictures, "failed-${description.methodName}.txt").writeText("In front: $front")
            }
        }
        picture("failed-${description.methodName}")
        runCatching { device.dumpWindowHierarchy(File(pictures, "failed-${description.methodName}.xml")) }
    }

    fun picture(name: String) {
        device.waitForIdle()
        SystemClock.sleep(500) // One page fades into the next.
        device.takeScreenshot(File(pictures, "$name.png"))
    }

    fun shell(command: String): String = device.executeShellCommand(command)

    /** A vault that is locked asks for the PIN at once, so what comes up may be the phone's question instead of the app. */
    fun launch() {
        val intent = context.packageManager.getLaunchIntentForPackage(context.packageName)!!
        context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val app = By.pkg(context.packageName).depth(0)
        assertTrue("The app did not come up", device.wait({ it.hasObject(app) || it.hasObject(question) }, WAIT))
    }

    /**
     * UiAutomator remembers what it saw until the app reports a change. Compose reports changes only to services such as
     * TalkBack, so what is remembered can be old: a list that has moved shows none of its new lines. This forgets it.
     */
    private fun lookAfresh() {
        if (Build.VERSION.SDK_INT >= 34) InstrumentationRegistry.getInstrumentation().uiAutomation.clearCache()
    }

    fun find(what: BySelector, wait: Long = WAIT): UiObject2 =
        (if (sees(what, wait)) device.findObject(what) else null) ?: throw AssertionError("Not on screen: $what")

    fun sees(what: BySelector, wait: Long = WAIT): Boolean {
        if (device.wait(Until.hasObject(what), wait) == true) return true
        lookAfresh()
        return device.hasObject(what)
    }

    fun gone(what: BySelector) {
        if (device.wait(Until.gone(what), WAIT) == true) return
        lookAfresh()
        assertTrue("Still on screen: $what", !device.hasObject(what))
    }

    /** Scrolls the page until [what] is there. When it never comes, `scroll.txt` beside the pictures has every step. */
    fun reach(what: BySelector): UiObject2 {
        if (sees(what, 2000)) return find(what)
        val steps = StringBuilder("$what\n")
        for (direction in listOf(Direction.DOWN, Direction.UP)) {
            var before = words()
            var same = 0
            for (step in 1..12) {
                // A page can hold a row that scrolls sideways, and either may be found first.
                val page = device.findObjects(By.pkg(context.packageName).scrollable(true)).maxByOrNull { it.visibleBounds.height() }
                    ?: return find(what)
                page.setGestureMargin(page.visibleBounds.height() / 5)
                // What it answers about the end of the page comes from the reports that Compose does not send.
                page.scroll(direction, 0.6f)
                device.waitForIdle()
                lookAfresh()
                if (sees(what, 500)) return find(what)
                val now = words()
                steps.append("$direction: $now\n")
                same = if (now == before) same + 1 else 0
                before = now
                if (same == 2) break
            }
        }
        File(pictures, "scroll.txt").appendText(steps.toString())
        return find(what)
    }

    private fun words(): List<String> = device.findObjects(By.pkg(context.packageName).text(Pattern.compile(".+")))
        .mapNotNull { try { it.text } catch (_: StaleObjectException) { null } }

    /** What is on screen may be drawn again between finding and touching it. */
    private fun <T> steady(work: () -> T): T {
        repeat(4) {
            try { return work() } catch (_: StaleObjectException) { SystemClock.sleep(300) }
        }
        return work()
    }

    fun tap(what: BySelector) = steady { reach(what).click() }
    fun tap(text: String) = tap(By.text(text))
    fun type(tag: String, text: String) = steady { reach(By.res(tag)).text = text }

    /** Just past the edge of its page a line is still listed, but without the words in it. */
    private fun isScrolledAway(thing: UiObject2): Boolean {
        val page = generateSequence(thing.parent) { it.parent }.firstOrNull { it.isScrollable } ?: return false
        return !Rect.intersects(page.visibleBounds, thing.visibleBounds)
    }

    /** TalkBack can only name what has words: every button, line and field on screen must have some. */
    fun everythingHasWords() = steady {
        device.waitForIdle()
        val words = Pattern.compile(".*\\S.*", Pattern.DOTALL)
        val silent = device.findObjects(By.pkg(context.packageName).clickable(true)).filterNot {
            !it.text.isNullOrBlank() || !it.contentDescription.isNullOrBlank() || !it.hint.isNullOrBlank() ||
                it.hasObject(By.text(words)) || it.hasObject(By.desc(words)) || isScrolledAway(it)
        }
        assertTrue("Without words: ${silent.map { "${it.className} ${it.visibleBounds}" }}", silent.isEmpty())
    }

    /** Answers the phone's own question for the PIN. */
    fun pin() {
        assertTrue("The phone did not ask for its PIN", sees(question))
        device.waitForIdle()
        if (answers != null) return waitForAnswer(answers)
        shell("input text 1234")
        shell("input keyevent 66")
        gone(question)
    }

    /** Says that the question is there, and does not look at the screen again before it is said to be gone. */
    private fun waitForAnswer(folder: String) {
        val number = System.currentTimeMillis()
        isAnswering = true
        shell("touch $folder/asked-$number")
        val end = SystemClock.uptimeMillis() + 60_000
        while (shell("ls $folder").lines().none { it.trim() == "done-$number" }) {
            if (SystemClock.uptimeMillis() > end) throw AssertionError("Nobody answered the phone's question")
            SystemClock.sleep(300)
        }
        isAnswering = false
        gone(question)
    }

    fun pinIfAsked() { if (sees(question, WAIT / 4)) pin() }

    /** The button of Android's file app, found by its ID: its word depends on the language of the phone. */
    fun saveInFiles() = find(By.pkg(FILES).res("android", "button1").enabled(true)).click()

    /** Android's own sheet, with one thing to choose from. */
    fun android(picture: String) {
        find(By.pkg(CREDENTIAL_SHEET).depth(0))
        val yes = By.pkg(CREDENTIAL_SHEET).text(Pattern.compile("Continue|Create|Sign in|Save"))
        assertTrue("No button on Android's sheet", sees(yes))
        picture(picture)
        find(yes).click()
        // Before somebody's first passkey, Android 14 explains what one is, with a button of the same name.
        if (!sees(question, 5000)) steady { device.findObject(yes)?.click() }
    }

    fun openForm(name: String, address: String? = null) {
        // A new task, emptied first.
        val said = shell(
            "am start -W -f 0x10008000 -n ${context.packageName}.test/org.kysecurity.vault.forms.$name" +
                address?.let { " --es address $it" }.orEmpty(),
        )
        assertTrue("The form did not start: $said", "Status: ok" in said)
        find(By.text("Nobody is signed in"))
    }

    fun fillFrom(field: String) {
        device.wait(Until.findObjects(By.clazz("android.widget.EditText")), WAIT)[if (field == "Name") 0 else 1].click()
        find(By.text("Fill in with Krotri Vault")).click()
        pinIfAsked()
    }

    fun signedIn(name: String) {
        find(By.pkg("${context.packageName}.test").depth(0))
        closeKeyboard()
        find(By.text("Sign in")).click()
        find(By.text("Signed in as $name"))
    }

    /** On a small screen it covers the button. Without a keyboard "back" would leave the page. */
    fun closeKeyboard() {
        SystemClock.sleep(1000) // It comes up again after the login is filled in.
        if ("mInputShown=true" in shell("dumpsys input_method")) device.pressBack()
        device.waitForIdle()
    }

    val question = By.pkg("com.android.systemui").clazz("android.widget.EditText")

    companion object {
        private val OURS = InstrumentationRegistry.getInstrumentation().run { listOf(targetContext.packageName, context.packageName) }
        const val FILES = "com.google.android.documentsui"
        val CREDENTIAL_SHEET: Pattern = Pattern.compile("com\\.android\\.credentialmanager|com\\.google\\.android\\.gms")

        /** Milliseconds; a slow phone may need more than an emulator. */
        val WAIT = InstrumentationRegistry.getArguments().getString("wait")?.toLong() ?: 20_000L
    }
}
