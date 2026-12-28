package org.kysecurity.vault

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.kysecurity.vault.crypto.CBOR
import org.kysecurity.vault.crypto.CryptoError
import org.kysecurity.vault.crypto.XAES256GCM
import org.kysecurity.vault.crypto.XChaCha20Poly1305
import org.kysecurity.vault.crypto.hex
import org.kysecurity.vault.crypto.utf8
import org.kysecurity.vault.model.JSON

/** Published values for the ciphers written here. */
class CipherTests {
    /** draft-irtf-cfrg-xchacha-03, A.3.1. */
    @Test fun xChaCha20Poly1305() {
        val sealed = XChaCha20Poly1305.seal(
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8,
            bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
            bytes("404142434445464748494a4b4c4d4e4f5051525354555657"), bytes("50515253c0c1c2c3c4c5c6c7"),
        )
        assertEquals("c0875924c1c7987947deafd8780acf49", sealed.takeLast(16).toByteArray().hex)
    }

    /** C2SP XAES-256-GCM, both vectors. */
    @Test fun xAES256GCM() {
        val nonce = "ABCDEFGHIJKLMNOPQRSTUVWX".utf8
        val plain = "XAES-256-GCM".utf8
        assertEquals(
            "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            XAES256GCM.seal(plain, ByteArray(32) { 1 }, nonce, ByteArray(0)).hex,
        )
        assertEquals(
            "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            XAES256GCM.seal(plain, ByteArray(32) { 3 }, nonce, "c2sp.org/XAES-256-GCM".utf8).hex,
        )
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "5f", "9affffffff", "bb7fffffffffffffff", "62ff", "61ff", "0000",
        "81818181818181818181818181818181818181818181818181818181818181818181818181818181"])
    fun cborRefusesDamage(hex: String) {
        assertThrows(CryptoError::class.java) { CBOR.decode(bytes(hex)) }
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "{", "[1,]", "{\"a\":1,}", "01", "1.", "+1", "\"\\x\"", "\"\n\"", "\"\\ud8\"", "nul", "1 2", "{a:1}", "\"a"])
    fun jsonRefusesDamage(text: String) {
        assertThrows(CryptoError::class.java) { JSON.parse(text) }
    }

    @Test fun jsonSurvivesTheRoundTrip() {
        for (text in listOf("""{"a":[1,-2,null,true,false,"x\"\\\u0001é😀\ud800"],"b":{}}""", "[]", "9007199254740993", "1.5", "\"\\u2028\"")) {
            assertEquals(text, JSON.parse(text).encoded)
        }
    }
}
