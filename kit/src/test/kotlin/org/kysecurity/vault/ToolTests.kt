package org.kysecurity.vault

import java.time.Instant
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.tools.OneTimeCode
import org.kysecurity.vault.tools.PasswordRecipe
import org.kysecurity.vault.tools.PublicSuffixes
import org.kysecurity.vault.tools.SiteMatch

class ToolTests {
    /** RFC 6238, appendix B. */
    @Test fun publishedCodes() {
        val digits = "GEZDGNBVGY3TQOJQ"
        for ((hash, secret, codes) in listOf(
            Triple("SHA1", digits.repeat(2), listOf("94287082", "07081804", "65353130")),
            Triple("SHA256", digits.repeat(3) + "GEZA", listOf("46119246", "68084774", "77737706")),
            Triple("SHA512", digits.repeat(6) + "GEZDGNA", listOf("90693936", "25091201", "47863826")),
        )) {
            val code = OneTimeCode.parse("otpauth://totp/a?secret=$secret&digits=8&algorithm=$hash")!!
            assertEquals(codes, listOf(59L, 1_111_111_109, 20_000_000_000).map { code.code(Instant.ofEpochSecond(it)) }, hash)
        }
    }

    @Test fun readsKeysAsPeopleTypeThem() {
        val now = Instant.ofEpochSecond(59)
        assertEquals(OneTimeCode.parse("JBSWY3DPEHPK3PXP")!!.code(now), OneTimeCode.parse("jbsw y3dp-ehpk 3pxp")!!.code(now))
        assertEquals(5, OneTimeCode.parse("steam://JBSWY3DPEHPK3PXP")!!.code().length)
        assertEquals(1, OneTimeCode.parse("JBSWY3DPEHPK3PXP")!!.secondsLeft(now))
        for (bad in listOf("", "not a key!", "otpauth://hotp/a?secret=JBSWY3DP", "otpauth://totp/a?secret=JBSWY3DP&digits=99",
            "otpauth://totp/a?secret=JBSWY3DP&period=0", "otpauth://totp/a")) assertNull(OneTimeCode.parse(bad), bad)
        assertEquals("123 456", OneTimeCode.grouped("123456"))
    }

    @Test fun passwordsFollowTheRecipe() {
        assertEquals(7776, PasswordRecipe.WORDS.size)
        for (length in listOf(8, 20, 64)) {
            val recipe = PasswordRecipe(length = length)
            val password = recipe.generate()
            assertEquals(length, password.length)
            assertTrue(recipe.groups.all { group -> password.any { it in group } })
            assertFalse(password.any { it in "lIO01" })
        }
        val words = PasswordRecipe(style = PasswordRecipe.Style.WORDS)
        assertTrue(words.generate().split("-").size >= 5)
        assertTrue(words.strength > 60)
        assertEquals(100, List(100) { words.generate() }.toSet().size)
    }

    @Test fun offersLoginsOnlyWhereTheyBelong() {
        fun yes(saved: String, site: String, match: Int? = null) =
            assertTrue(SiteMatch.matches(LoginURI(saved, match), site), "$saved $site")
        fun no(saved: String, site: String, match: Int? = null) =
            assertFalse(SiteMatch.matches(LoginURI(saved, match), site), "$saved $site")
        yes("bank.test", "https://login.bank.test/a")
        yes("https://www.bank.test/login", "https://bank.test")
        yes("http://192.168.1.5", "192.168.1.5")
        no("login.bank.test", "https://evil.bank.test")
        no("login.bank.test", "https://bank.test")
        no("bank.test", "https://notbank.test")
        no("bank.test", "https://bank.test.evil.example")
        no("bank.test", "https://bank.test@evil.example")
        no("co.uk", "https://shop.co.uk")
        no("github.io", "https://somebody.github.io")
        yes("github.io", "https://github.io")
        yes("somebody.github.io", "https://a.somebody.github.io")
        no("co.za", "https://shop.co.za")
        yes("shop.co.za", "https://www.shop.co.za")
        // `*.ck` with the exception `www.ck`, and a name above a longer suffix.
        no("co.ck", "https://shop.co.ck")
        yes("city.kobe.jp", "https://a.city.kobe.jp")
        no("other.kobe.jp", "https://a.other.kobe.jp")
        no("compute.amazonaws.com", "https://x.compute.amazonaws.com")
        no("公司.cn", "https://shop.公司.cn")
        yes("shop.公司.cn", "https://a.shop.xn--55qx5d.cn")
        assertTrue(PublicSuffixes.rules.size > 9_000)
        no("test", "https://bank.test")
        no("bank.test", "https://login.bank.test", 1)
        yes("https://bank.test/a", "https://bank.test/a", 3)
        no("https://bank.test/a", "https://bank.test/b", 3)
        no("https://bank.test", "https://bank.test.evil.example", 2)
        no("bank.test", "https://bank.test", 5)
        no(".*", "https://bank.test", 4)
        no("", "https://bank.test")
        // Another port is another site.
        for (match in listOf(null, 0, 1)) {
            yes("https://bank.test:8443", "https://bank.test:8443/a", match)
            no("https://bank.test:8443", "https://bank.test:9443", match)
            no("https://bank.test:8443", "https://bank.test", match)
            no("https://bank.test", "https://bank.test:8443", match)
            yes("https://bank.test:443", "https://bank.test", match)
            yes("http://bank.test", "https://bank.test", match)
        }
        yes("bank.test:8443", "https://login.bank.test:8443")
        no("bank.test:8443", "https://login.bank.test:9443")
        yes("https://bank.test:8443", "https://bank.test:8443/a", 2)
        no("https://bank.test:84", "https://bank.test:8443", 2)
        no("https://bank.test", "https://bank.test:8443", 2)
        fun hint(saved: String, match: Int? = null) = SiteMatch.isOnAnotherPort(LoginURI(saved, match), "https://bank.test")
        assertTrue(hint("https://bank.test:8443"))
        assertFalse(hint("https://bank.test"))
        assertFalse(hint("https://other.test:8443"))
        assertFalse(hint("https://bank.test:8443", 5))
        no("androidapp://com.bank", "https://bank.test")
    }
}
