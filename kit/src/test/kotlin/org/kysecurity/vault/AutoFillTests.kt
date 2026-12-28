package org.kysecurity.vault

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.vault.model.FillTarget
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.tools.FormField
import org.kysecurity.vault.tools.FormFields
import org.kysecurity.vault.tools.FormFields.Role.CODE
import org.kysecurity.vault.tools.FormFields.Role.PASSWORD
import org.kysecurity.vault.tools.FormFields.Role.USERNAME

class AutoFillTests {
    private fun web(type: String, vararg names: String, says: String = "") = FormField(says.split(' '), type, names.toList())
    private fun roles(vararg fields: FormField) = FormFields.roles(fields.toList())

    @Test fun signInForms() {
        assertEquals(listOf(USERNAME, PASSWORD), roles(web("email", "loginEmail"), web("password", "pw")))
        assertEquals(listOf(USERNAME, PASSWORD), roles(web("text", "Email address"), web("password", "pw")))
        assertEquals(listOf(USERNAME, PASSWORD), roles(web("text", says = "username webauthn"), web("password", says = "current-password")))
        // Android's own words, and no words at all.
        assertEquals(listOf(USERNAME, PASSWORD), roles(FormField(listOf("emailAddress")), FormField(listOf("password"))))
        assertEquals(listOf(USERNAME, PASSWORD), roles(FormField(names = listOf("field_1")), FormField(hidesText = true)))
        // What Android adds by itself to every field that hides its text.
        fun hidden(name: String) = FormField(listOf("passwordAuto"), names = listOf(name), hidesText = true)
        assertEquals(listOf(USERNAME, PASSWORD), roles(FormField(names = listOf("Email or user name")), hidden("Password")))
        assertEquals(listOf(null, null), roles(hidden("cvv"), hidden("new_password")))
        assertEquals(listOf(null, USERNAME, PASSWORD), roles(web("search", "q"), web("text", "x17"), web("password", "x18")))
        // The name on one page, the password on the next.
        assertEquals(listOf(USERNAME), roles(web("text", "user_name")))
        assertEquals(listOf(PASSWORD), roles(web("password", "Password")))
        assertEquals(listOf(CODE), roles(web("text", says = "one-time-code")))
        assertEquals(listOf(CODE), roles(web("tel", "verificationCode")))
        assertEquals(listOf(CODE), roles(web("password", "otp")))
    }

    @Test fun nothingGoesIntoOtherFields() {
        assertEquals(listOf<Any?>(null), roles(web("search", "user")))
        assertEquals(listOf<Any?>(null), roles(web("text", "searchUser")))
        assertEquals(listOf<Any?>(null), roles(web("text", "street")))
        assertEquals(listOf<Any?>(null), roles(web("text", "zipCode")))
        assertEquals(listOf<Any?>(null), roles(web("password", "cvv")))
        assertEquals(listOf<Any?>(null), roles(web("checkbox", "login")))
        assertEquals(listOf<Any?>(null, null), roles(web("password", says = "new-password"), web("password", "confirmPassword")))
        assertEquals(listOf<Any?>(null), roles(web("text", "user", says = "cc-name")))
        // The search field above a password alone is not its name.
        assertEquals(listOf(null, PASSWORD), roles(web("text", "search"), web("password", "pw")))
        assertNull(roles(web("text", "given", says = "given-name"), web("password", "pw"))[0])
    }

    @Test fun byHand() {
        assertEquals(PASSWORD, FormFields.roleAskedFor(FormField(hidesText = true, names = listOf("newPassword"))))
        assertEquals(USERNAME, FormFields.roleAskedFor(FormField(names = listOf("street"))))
    }

    @Test fun whereALoginBelongs() {
        fun fits(saved: String, target: FillTarget, match: Int? = null) = target.matches(LoginURI(saved, match))
        val secure = FillTarget.Site("login.bank.test", isSecure = true)
        val open = FillTarget.Site("login.bank.test", isSecure = false)
        assertTrue(fits("https://bank.test", secure))
        assertTrue(fits("bank.test", secure))
        assertFalse(fits("https://bank.test.evil.example", secure))
        assertFalse(fits("https://bank.test", secure, match = 5))
        // The phone does not say which port a page uses.
        assertFalse(fits("https://login.bank.test:8443", secure))
        // A page that anybody on the way can change gets only what was saved for such a page.
        assertFalse(fits("https://bank.test", open))
        assertFalse(fits("bank.test", open))
        assertTrue(fits("http://bank.test", open))

        val app = FillTarget.App("test.bank.app", isKnown = true)
        assertTrue(fits("androidapp://test.bank.app", app))
        assertFalse(fits("androidapp://test.bank.app", app, match = 5))
        assertFalse(fits("androidapp://test.bank", app))
        assertFalse(fits("androidapp://test.bank.app.evil", app))
        assertFalse(fits("https://app.bank.test", app))
        assertFalse(fits("test.bank.app", app))
        assertFalse(fits("androidapp://test.bank.app", FillTarget.Site("test.bank.app", isSecure = true)))
        for (target in listOf(secure, open, app)) assertTrue(fits(target.uri, target))

        // The name alone proves nothing. A site that vouches for the app opens only its own logins.
        val stranger = FillTarget.App("test.bank.app", isKnown = false)
        val vouched = FillTarget.App("test.bank.app", isKnown = false, sites = setOf("bank.test"))
        assertFalse(fits("androidapp://test.bank.app", stranger))
        assertFalse(fits("https://bank.test", stranger))
        assertFalse(fits("androidapp://test.bank.app", vouched))
        assertTrue(fits("https://bank.test", vouched))
        assertFalse(fits("https://other.test", vouched))
    }
}
