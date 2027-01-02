package org.kysecurity.vault

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.vault.account.VaultError
import org.kysecurity.vault.crypto.EncString
import org.kysecurity.vault.crypto.HKDF
import org.kysecurity.vault.crypto.KDF
import org.kysecurity.vault.crypto.VaultKey
import org.kysecurity.vault.crypto.base64
import org.kysecurity.vault.crypto.base64URL
import org.kysecurity.vault.crypto.derive
import org.kysecurity.vault.crypto.fromBase64
import org.kysecurity.vault.crypto.randomBytes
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
            val file = fileOf(Vectors.vault(from))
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

    @Test fun passwordProtectedEncryptedJSON() {
        val entries = listOf(VaultFile.Entry(login, "Money", favorite = true, needsCheck = true, isArchived = true))
        val plain = VaultFile(entries, 0).write().decodeToString()
        fun sealExport(password: String, kdf: KDF, payload: String = plain): ByteArray {
            val salt = randomBytes(16).base64
            val master = kdf.derive(password.utf8, salt.utf8)
            val key = VaultKey.AesHmac(HKDF.expand(master, "enc".utf8), HKDF.expand(master, "mac".utf8))
            var body = JSON.of(
                "encrypted" to JSON.Bool(true),
                "passwordProtected" to JSON.Bool(true),
                "salt" to JSON.Text(salt),
                "encKeyValidation_DO_NOT_EDIT" to JSON.Text(EncString.encrypt("validation-guid", key)),
                "data" to JSON.Text(EncString.encrypt(payload, key)),
            )
            body = when (kdf) {
                is KDF.PBKDF2 -> body.with("kdfType", JSON.Num(0)).with("kdfIterations", JSON.Num(kdf.iterations.toLong()))
                is KDF.Argon2id -> body.with("kdfType", JSON.Num(1)).with("kdfIterations", JSON.Num(kdf.iterations.toLong()))
                    .with("kdfMemory", JSON.Num(kdf.memoryMiB.toLong())).with("kdfParallelism", JSON.Num(kdf.parallelism.toLong()))
            }
            return body.data
        }

        for (kdf in listOf(KDF.PBKDF2(100_000), KDF.Argon2id(2, 16, 1))) {
            val file = sealExport("export-secret", kdf)
            val opened = VaultFile.inspect(file)
            assertTrue(opened is VaultFile.Opened.NeedsPassword)
            val locked = (opened as VaultFile.Opened.NeedsPassword).locked
            assertEquals("LockedVaultFile", locked.toString())
            refuses(VaultError.WrongFilePassword) { locked.open("wrong-password") }
            val decrypted = locked.open("export-secret")
            assertEquals(0, decrypted.left)
            assertEquals(login, decrypted.entries.single().content)
            assertEquals("Money", decrypted.entries.single().folder)
            assertTrue(decrypted.entries.single().favorite && decrypted.entries.single().needsCheck && decrypted.entries.single().isArchived)
        }

        // Rejects weak or unknown KDF settings and nested encrypted payloads.
        for (bad in listOf(
            """{"encrypted":true,"passwordProtected":true,"salt":"abc","kdfType":0,"kdfIterations":100,"data":"2.a|b|c"}""",
            """{"encrypted":true,"passwordProtected":true,"salt":"abc","kdfType":1,"kdfIterations":1,"kdfMemory":1,"kdfParallelism":1,"data":"2.a|b|c"}""",
            """{"encrypted":true,"passwordProtected":true,"salt":"abc","kdfType":9,"kdfIterations":600000,"data":"2.a|b|c"}""",
            """{"encrypted":true,"passwordProtected":true,"salt":"","kdfType":0,"kdfIterations":600000,"data":"2.a|b|c"}""",
        )) {
            assertTrue(runCatching { VaultFile.inspect(bad.utf8) }.exceptionOrNull() is VaultError.Refused, bad)
        }
        val nested = sealExport("pw", KDF.PBKDF2(100_000), """{"encrypted":true,"items":[]}""")
        val nestedLocked = (VaultFile.inspect(nested) as VaultFile.Opened.NeedsPassword).locked
        assertTrue(runCatching { nestedLocked.open("pw") }.exceptionOrNull() is VaultError.Refused)
    }

    /** Black-box exports captured from a throwaway vaultwarden/server:1.38.0 web vault (PBKDF2, Argon2id, and account-restricted). */
    @Test fun encryptedExportsFromAWebVault() {
        val pbkdf2Export = """
            {
              "encrypted": true,
              "passwordProtected": true,
              "salt": "0+YM4YVm3Dqs4H0kyJnmiQ==",
              "kdfType": 0,
              "kdfIterations": 600000,
              "encKeyValidation_DO_NOT_EDIT": "2.NLTudZbVMouUdgmNZdAeUA==|htzDxA2La/VL7dAr/AilQ5em9grvC5IWFsqMRUkWZ5h/q8fAdTNDHtZbKg3bW2DO|zT73cZL33Tr4dfscQ1AVY4nh1kFI/FsHOFo8NQb871A=",
              "data": "2.pdkE2fN7mSy6Zl2o959V3g==|UJsMugvoulLwEYiGPUr5hejAwymCjrmoG7vg45AWSWNzMrm6By0HKwdgpTh5z8+9+bfQMpIRy0a0QETdy0C5ra1uFf3RRg93iMQP5+g7gLyuKZd0cO2ibqFg01ASvE56GDrliz3V8AtzkBnhJoUIf0MbXYFDrAmVnS8DH8j6gDgTd6ndWFzcsHxCv+G9QC8idVquh4PKUqx/eam+QSHswiWsMvCtqM67mg8QmsgPSk522uMIe9V4iaTRg7eLT8styaiVNXYWjpeOqLmgA5HN5ysJ1pnswZimqb9IsmV/cTp+6/ebfynw//TaaKxaTySwXZ4Yrbp3wPDDZAobPt53N2O+mU9+7r88HtQciNM1Emfedw3MVouPdXrKIpGYnr3b6/KeXrFEal1vR93IunAxpzRZX/RtnK6Fy4xG6pEoQzvHHF6xD/3n4psi2M9jfT0Ftfcz/k0j2h/sEGsr3iaW3HVddwUGoe5X7Qxv0leTpMnD3qwt/AGrdIKgSwf8vQKzfeZtrunV695qIKYeE8T409CmmRWXXRPuQzlZuwdnACDOJuS+c/e6ciMVQVMD1Roc+yFcxj+aP8CbqkQPwUhJGbKLTjZNFM+Grvpf/rUV2B8ekWBqcNGCnQLp0gfetD0PcCaX85ZlY3cueBNunVgt++vEBllmrStl2aQLJc1kEbzhN4suEvuJ1B0/KUlUqMEzb4meSgWl6AgLsflHg4Haq+Rmt2m3WSrPOD78ZbfzvxATP+3yNBtwT2sv2SbadTWVkJkHqe0XHN+pZcWz4It8tPSxdeWYn2DLnG41jd+HGgdVB3WhD7gzQVO+yKJCAgt4o1SC72k5FjKEIKu0/s7ndEKIu6/r310yDEkoEjkV19VNNpijxwqbYy4d+hEjp3rFAD93dxjMVIRc0FdFUFRoVDd7WTkBfMTcbKqZ4R7y4gVDziMxcth4yhB/LOgTru/O1t4VEkp41NL1+9egb3knwBSaFylyF3lhLSki3oEgJN83neebDBpqBoJPB9dsSRxfHEWnU4oqwvnS2T/6n4hHtz4Cp20K4df+rZcz01807r0=|uvRnlbZBbcNuyp8G3v/VjcA32zx4N0uQHj5yWvEPzok="
            }
        """.trimIndent().utf8
        val pbkdf2Locked = (VaultFile.inspect(pbkdf2Export) as VaultFile.Opened.NeedsPassword).locked
        refuses(VaultError.WrongFilePassword) { pbkdf2Locked.open("wrong") }
        val pbkdf2Opened = pbkdf2Locked.open("export-pass-123")
        assertEquals(1, pbkdf2Opened.entries.size)
        assertEquals("Fern Mail", pbkdf2Opened.entries.single().content.name)
        assertEquals("ada", pbkdf2Opened.entries.single().content.username)
        assertEquals("Quiet-Harbour-52", pbkdf2Opened.entries.single().content.password)
        assertEquals("Work", pbkdf2Opened.entries.single().folder)
        assertTrue(pbkdf2Opened.entries.single().favorite)

        val argonExport = """
            {
              "encrypted": true,
              "passwordProtected": true,
              "salt": "pKWmJmjnSMYN1s5buiZ+tQ==",
              "kdfType": 1,
              "kdfIterations": 3,
              "kdfMemory": 64,
              "kdfParallelism": 4,
              "encKeyValidation_DO_NOT_EDIT": "2.dx20E/ky8SsUhdGU/I/iXw==|VFE1qQUiEasi+dibpx3C7UMk3DlLaxqYoA0cQ5uOrjhninzEHdk8IZjDT5OLgk7j|VpHHotV6zoieFZeuuMchf5rr2jl1GGIfxok1+rj7u3E=",
              "data": "2.1KRObUyumtAn5TPnOIctww==|poxUPGE2TpppTRZs5maIyPhg3n5gDkl/WIaIvyx0D0btc3fPlkg70UgrcWtLNmairE4/ioWkvmbq9Ik0LTbwNg==|trC3KsDo1GpqBwdtzGPdL0T0QcAjZHMRduKyTGPigaw="
            }
        """.trimIndent().utf8
        val argonLocked = (VaultFile.inspect(argonExport) as VaultFile.Opened.NeedsPassword).locked
        refuses(VaultError.WrongFilePassword) { argonLocked.open("wrong") }
        assertEquals(
            VaultError.Refused("There is nothing in this file."),
            runCatching { argonLocked.open("export-pass-123") }.exceptionOrNull(),
        )

        val accountExport = """
            {
              "encrypted": true,
              "encKeyValidation_DO_NOT_EDIT": "2.wzHemVO7bSMAT4yjTmpQxQ==|CZeiWTPezpf97FIPQBcyarBjf7iI/vm0OyxIhRfGfVTjT2NsS/fHevhbPB2ZRzOe|tbQiig4SKa2oIbejtctAvRRQZDmXQ3YVafeQPjiDWE4=",
              "folders": [
                {
                  "name": "2.igSnpA9xIKql61KGmfqz0w==|IsqJsUQ8igfH//s6d5lwLg==|5ouE8Bep54YDCDVvfHxHPmESPbw7/kq8Z7tBJYOYLpk=",
                  "id": "4792d29f-31a9-4459-bbdd-c94d92206641"
                }
              ],
              "items": [
                {
                  "type": 1,
                  "favorite": true,
                  "reprompt": 0,
                  "id": "94f485e7-e39c-4a7a-b8b2-a47cb8ee994e",
                  "collectionIds": null,
                  "organizationId": null,
                  "folderId": "4792d29f-31a9-4459-bbdd-c94d92206641",
                  "name": "2.e6utKEBfDtXqM+gd2y8fUg==|75b5mWYlqCCyqDGmF/fgEA==|8A9dSqlVYTGmqXqrKXxmixICR0eQOTr1NTGlDm8LNFo=",
                  "notes": "2.LUsaNctt5cxPoYIewdTsPA==|3cMngm8YnD9RdpyuJrqVdQ==|D48us1AvlSw5aHzt9oc91XqLXg4Z25FOrc7ULsStpYs=",
                  "login": {
                    "uris": [
                      {
                        "uri": "2.6qni6UGvCaFRSgz/Pmc5Kg==|TJGSlONKfUw1RjvHWCqbIcYYKNcP0hlOARcuyoOA2bA=|hJY08xRWjj++xgTm+fMGgLj6FZJ8quB9FxGbSD1KtB0="
                      }
                    ],
                    "username": "2.ZPb5rGQ3j6217B20SdJSHQ==|TDHyWlwI3l3t8FzjRK7QkA==|rO5EYIXfGMJMEGzhmBsGAQCCCK0GgqPcx+lED8POtcQ=",
                    "password": "2.I39Mpiq/t7s9Taf+/XX/lQ==|CS1yTVti3ubsykcojQLN/+jUlvepiEvErIt49MWuM6Y=|eD4pKX9cNyzqC75D5ACP43AiU19Hu/0J2umE9chWB/A="
                  }
                }
              ]
            }
        """.trimIndent().utf8
        val matchingKey = VaultKey.decode("zOzeAw80HPaYoBLOB6VQua4BnbQUlnPKt+rFI2skvmclqcpoaNllTSwO8/mFSAWna46nUdbJT76YscycwdlyCw==".fromBase64()!!)
        val matchingVault = Vault.open("""{"profile":{"id":"u","email":"v@example.test"},"ciphers":[],"folders":[]}""".utf8, matchingKey)
        val opened = (matchingVault.readFile(accountExport) as VaultFile.Opened.Ready).file
        assertEquals(0, opened.left)
        assertEquals("Fern Mail", opened.entries.single().content.name)
        assertEquals("ada", opened.entries.single().content.username)
        assertEquals("Quiet-Harbour-52", opened.entries.single().content.password)
        assertEquals("Backup note", opened.entries.single().content.notes)
        assertEquals("Work", opened.entries.single().folder)
        assertTrue(opened.entries.single().favorite)

        // Another account's vault refuses the account-restricted file clearly.
        val otherVault = Vault.open("""{"profile":{"id":"u2","email":"other@example.test"},"ciphers":[],"folders":[]}""".utf8, randomKey())
        val error = runCatching { otherVault.readFile(accountExport) }.exceptionOrNull()
        assertTrue(error is VaultError.Refused && "another account" in error.text, "$error")
    }
}
