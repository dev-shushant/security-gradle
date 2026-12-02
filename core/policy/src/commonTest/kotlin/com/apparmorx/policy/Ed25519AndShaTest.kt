package com.apparmorx.policy

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class Ed25519AndShaTest {
    @Test
    fun sha256MatchesNistVectors() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            CryptoPrimitives.sha256Hex(ByteArray(0)),
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            CryptoPrimitives.sha256Hex("abc".encodeToByteArray()),
        )
        assertEquals(
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            CryptoPrimitives.sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".encodeToByteArray()),
        )
    }

    @Test
    fun sha512MatchesNistVectors() {
        assertEquals(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
                "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            CryptoPrimitives.sha512(ByteArray(0)).toHexLower(),
        )
        assertEquals(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            CryptoPrimitives.sha512("abc".encodeToByteArray()).toHexLower(),
        )
    }

    @Test
    fun ed25519VerifiesRfc8032Vectors() {
        // TV1: empty message
        val pk1 = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val sig1 = hexToBytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        assertTrue(Ed25519Verifier.verifyRaw(pk1, ByteArray(0), sig1))

        // TV2: 1-byte message 0x72
        val pk2 = hexToBytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        val sig2 = hexToBytes(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        assertTrue(Ed25519Verifier.verifyRaw(pk2, byteArrayOf(0x72), sig2))

        // TV3: 2-byte message 0xaf82
        val pk3 = hexToBytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
        val sig3 = hexToBytes(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        assertTrue(Ed25519Verifier.verifyRaw(pk3, byteArrayOf(0xaf.toByte(), 0x82.toByte()), sig3))
    }

    @Test
    fun ed25519RejectsTamperingMalleabilityAndBadSpki() {
        val pk1 = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val sig1 = hexToBytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )

        // Wrong message
        assertFalse(Ed25519Verifier.verifyRaw(pk1, byteArrayOf(0x01), sig1))

        // Tampered R and tampered S
        assertFalse(Ed25519Verifier.verifyRaw(pk1, ByteArray(0), sig1.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }))
        assertFalse(Ed25519Verifier.verifyRaw(pk1, ByteArray(0), sig1.copyOf().also { it[40] = (it[40].toInt() xor 1).toByte() }))

        // Non-canonical S >= L (set top bit of S high so S >= 2^255 > L)
        val highS = sig1.copyOf().also { it[63] = (it[63].toInt() or 0x80).toByte() }
        assertFalse(Ed25519Verifier.verifyRaw(pk1, ByteArray(0), highS))

        // Invalid signature size
        assertFalse(Ed25519Verifier.verifyRaw(pk1, ByteArray(0), ByteArray(63)))

        // X.509 SPKI DER wrapping works and malformed SPKI header fails
        val spkiPrefix = hexToBytes("302a300506032b6570032100")
        val validSpki = Base64.encode(spkiPrefix + pk1)
        assertTrue(Ed25519Verifier.verifySpkiBase64(validSpki, ByteArray(0), sig1))

        val badSpki = Base64.encode(spkiPrefix.copyOf().also { it[0] = 0x31 } + pk1)
        assertFalse(Ed25519Verifier.verifySpkiBase64(badSpki, ByteArray(0), sig1))
    }

    private fun hexToBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { i ->
        hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }

    private fun ByteArray.toHexLower(): String = joinToString("") { b ->
        val v = b.toInt() and 0xFF
        "${HEX_CHARS[v ushr 4]}${HEX_CHARS[v and 0x0F]}"
    }

    private companion object {
        private const val HEX_CHARS = "0123456789abcdef"
    }
}
