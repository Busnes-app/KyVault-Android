package org.kysecurity.vault.app

import android.content.Context
import android.content.Intent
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

/** An emulator with the PIN 1234, used the way a person does: by what is on screen. */
class Phone : TestWatcher() {
    val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    val device: UiDevice = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
    private val pictures = File(context.getExternalFilesDir(null), "pictures").apply { mkdirs() }

    override fun failed(error: Throwable, description: Description) {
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

    fun find(what: BySelector, wait: Long = WAIT): UiObject2 =
        device.wait(Until.findObject(what), wait) ?: throw AssertionError("Not on screen: $what")

    fun sees(what: BySelector, wait: Long = WAIT): Boolean = device.wait(Until.hasObject(what), wait) == true

    fun gone(what: BySelector) = assertTrue("Still on screen: $what", device.wait(Until.gone(what), WAIT))

    /** Scrolls the page until [what] is there. */
    fun reach(what: BySelector): UiObject2 {
        if (sees(what, 2000)) return find(what)
        for (direction in listOf(Direction.DOWN, Direction.UP)) repeat(12) {
            val page = device.findObject(By.pkg(context.packageName).scrollable(true)) ?: return find(what)
            page.setGestureMargin(page.visibleBounds.height() / 5)
            val goesOn = page.scroll(direction, 0.6f)
            device.waitForIdle()
            device.findObject(what)?.let { return it }
            if (!goesOn) return@repeat
        }
        return find(what)
    }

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

    /** TalkBack can only name what has words: every button, line and field on screen must have some. */
    fun everythingHasWords() = steady {
        device.waitForIdle()
        val words = Pattern.compile(".*\\S.*", Pattern.DOTALL)
        val silent = device.findObjects(By.pkg(context.packageName).clickable(true)).filterNot {
            !it.text.isNullOrBlank() || !it.contentDescription.isNullOrBlank() || !it.hint.isNullOrBlank() ||
                it.hasObject(By.text(words)) || it.hasObject(By.desc(words))
        }
        assertTrue("Without words: ${silent.map { "${it.className} ${it.visibleBounds}" }}", silent.isEmpty())
    }

    /** Answers the phone's own question for the PIN. */
    fun pin() {
        assertTrue("The phone did not ask for its PIN", sees(question))
        device.waitForIdle()
        shell("input text 1234")
        shell("input keyevent 66")
        gone(question)
    }

    fun pinIfAsked() { if (sees(question, 5000)) pin() }

    val question = By.pkg("com.android.systemui").clazz("android.widget.EditText")

    companion object {
        const val WAIT = 20_000L
    }
}
