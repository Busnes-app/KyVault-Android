package org.kysecurity.vault

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.CustomField
import org.kysecurity.vault.model.ItemContent
import org.kysecurity.vault.model.ItemKind
import org.kysecurity.vault.model.JSON
import org.kysecurity.vault.model.LoginURI
import org.kysecurity.vault.model.OldPassword
import org.kysecurity.vault.model.Passkey
import org.kysecurity.vault.model.Vault
import org.kysecurity.vault.model.VaultFile
import org.kysecurity.vault.model.plain

class VaultFileTests {
    private val passkey = Passkey(
        "7f3c1f8e-6a0b-4f0e-9a57-0f4f6a1b2c3d", byteArrayOf(1, 2, 3).base64URL, "bank.test", "Bank", "dXNlcg", "ada", "Ada",
        created = "2026-12-28T10:00:00.000Z",
    )
    private val login = ItemContent(
        ItemKind.LOGIN, "Bank, \"main\"", "Two\nlines", mapOf("username" to "ada", "password" to "p,1", "totp" to "JBSWY3DPEHPK3PXP"),
        listOf(LoginURI("https://bank.test"), LoginURI("https://bank.example", 3)),
        listOf(CustomField("PIN", "0000", CustomField.Kind.HIDDEN), CustomField("On", "true", CustomField.Kind.BOOLEAN)),
        listOf(OldPassword("older", "2026-01-01T00:00:00.000Z")), true, listOf(passkey),
    )

    private fun table(text: String) = VaultFile.read(text.utf8)

    @Test fun everythingComesBack() {
        val others = ItemKind.creatable.filter { it != ItemKind.LOGIN }.map { kind ->
            ItemContent(kind, kind.name, values = kind.fields.associate { it.id to "1${it.id}" })
        }
        val entries = listOf(VaultFile.Entry(login, "Money", favorite = true, needsCheck = true, isArchived = true)) +
            others.map { VaultFile.Entry(it) }
        val data = VaultFile(entries, 0).write()
        assertFalse("uriChecksum" in data.decodeToString())
        val read = VaultFile.read(data)
        assertEquals(0, read.left)
        assertEquals(entries.map { it.content }, read.entries.map { it.content })
        read.entries.first().let {
            assertEquals("Money", it.folder)
            assertTrue(it.favorite && it.needsCheck && it.isArchived)
        }
        assertTrue(read.entries.drop(1).none { it.folder != null || it.favorite || it.needsCheck || it.isArchived })
    }

    /** From a vault of either format into one of either format, where items read before may not leave their places behind. */
    @Test fun betweenVaults() {
        for (from in listOf("v1", "v2")) {
            val file = VaultFile.of(Vectors.vault(from))
            assertTrue(file.entries.isNotEmpty())
            val read = VaultFile.read(file.write())
            assertEquals(file.entries.map { it.content.plain() }, read.entries.map { it.content })
            for (key in listOf(randomKey(), Vectors.userKey(Vectors.load("v2")))) {
                val empty = Vault.open("""{"profile":{"id":"u","email":"v@example.test"},"ciphers":[],"folders":[]}""".utf8, key)
                for (content in (read.entries + file.entries).map { it.content } + login) for (part in empty.parts(content)) {
                    val body = JSON.parse(empty.saveRequest(part, null, null, false, false))
                    val saved = body.with("id", JSON.Text("i")).with("revisionDate", JSON.Text("2026-12-01T10:00:00Z"))
                    assertEquals(part.plain(), empty.replacing(saved.data).second.content!!.plain())
                }
            }
        }
    }

    @Test fun whatStaysOut() {
        val vault = Vectors.vault("v1")
        val out = vault.items.filter { it.organizationID != null || it.isDeleted }.mapNotNull { it.content?.name }
        val names = VaultFile.of(vault).entries.map { it.content.name }
        assertTrue(names.none { it in out })
    }

    @Test fun tables() {
        val own = table(
            "\uFEFFfolder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n" +
                "Money,1,login,\"Bank, main\",\"a \"\"b\"\"\r\nc\",\"PIN: 0000\nSite: a: b\",1,\"https://a.test,https://b.test\",ada,\" p \",CODE\r\n" +
                ",,note,Tides,High,,,,,,\r\n",
        )
        val (bank, tides) = own.entries
        assertEquals(
            ItemContent(
                ItemKind.LOGIN, "Bank, main", "a \"b\"\r\nc", mapOf("username" to "ada", "password" to " p ", "totp" to "CODE"),
                listOf(LoginURI("https://a.test"), LoginURI("https://b.test")), listOf(CustomField("PIN", "0000"), CustomField("Site", "a: b")),
            ),
            bank.content,
        )
        assertTrue(bank.favorite && bank.needsCheck && bank.folder == "Money")
        assertEquals(ItemContent(ItemKind.SECURE_NOTE, "Tides", "High"), tides.content)

        val chrome = table("name,url,username,password,note\n,https://www.shop.test/a?b=1,ada,p,\nshort,row\n").also { assertEquals(1, it.left) }
        assertEquals("www.shop.test", chrome.entries.single().content.name)
        assertEquals("https://www.shop.test/a?b=1", chrome.entries.single().content.uris.single().uri)
        val apple = table("Title,URL,Username,Password,Notes,OTPAuth\nShop,https://shop.test/,ada,p,,otpauth://totp/a?secret=JBSWY3DP\n")
        assertEquals("otpauth://totp/a?secret=JBSWY3DP", apple.entries.single().content.totp)
        val firefox = table("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\"https://shop.test\",\"ada\",\"p\",,\"\",\"{1}\"")
        assertEquals("shop.test", firefox.entries.single().content.name)
        val lastPass = table("url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,Words,Diary,Home,0\n").entries.single()
        assertEquals(ItemContent(ItemKind.SECURE_NOTE, "Diary", "Words"), lastPass.content)
        assertEquals("Home", lastPass.folder)
    }

    @Test fun otherFiles() {
        fun refused(data: ByteArray) =
            assertTrue(runCatching { VaultFile.read(data) }.exceptionOrNull() is VaultError.Refused, data.decodeToString())
        for (text in listOf(
            "", "hello", "{", "{}", """{"encrypted":true,"data":"2.a|b|c"}""", """{"items":[]}""", "a,b\n1,2\n",
            "name,password\n", "name,url,password\na,\"open,p\n",
        )) refused(text.utf8)
        refused(byteArrayOf(-1, -2, 0, 1))
        // An encrypted export that names its items would come in as gibberish.
        refused("""{"encrypted":true,"items":[{"type":1,"name":"2.a|b|c","login":{}}]}""".utf8)

        val odd = VaultFile.read("""{"items":[{"type":1,"name":"A","login":{}},{"type":99,"name":"B"},{"type":1,"name":"C"},7]}""".utf8)
        assertEquals("A", odd.entries.single().content.name)
        assertEquals(3, odd.left)
        for (value in listOf(odd, odd.entries.first())) assertFalse("A" in value.toString().removePrefix("VaultFile"))
    }
}
