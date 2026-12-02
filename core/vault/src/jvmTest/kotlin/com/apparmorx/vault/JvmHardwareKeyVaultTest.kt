package com.apparmorx.vault

import kotlinx.coroutines.test.runTest
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class JvmHardwareKeyVaultTest {
    @Test
    fun strictAndPreferredHardwareModesFailClosedOnJvmWithoutHardwareModule() = runTest {
        val vault = JvmHardwareKeyVault()
        for (level in listOf(
            KeyProtectionLevel.HARDWARE_PREFERRED,
            KeyProtectionLevel.HARDWARE_STRICT,
            KeyProtectionLevel.BIOMETRY_CURRENT_SET,
        )) {
            val res = vault.ensureKeyPair("k-$level", protection = level)
            assertTrue(res.isFailure)
            assertIs<VaultException.KeyUnavailableException>(res.exceptionOrNull())
        }
    }

    @Test
    fun softwareAllowedGeneratesValidSpkiDerSignsVerifiablyAndDeletes() = runTest {
        val vault = JvmHardwareKeyVault()
        val alias = "jvm-signing-key"
        val meta = vault.ensureKeyPair(alias, protection = KeyProtectionLevel.SOFTWARE_ALLOWED).getOrThrow()
        assertEquals(HardwareSecurityLevel.SOFTWARE, meta.securityLevel)
        assertFalse(meta.hardwareBacked)

        val payload = "apparmorx-vault-challenge".encodeToByteArray()
        val sig = vault.sign(alias, payload).getOrThrow()
        assertEquals(HardwareSecurityLevel.SOFTWARE, sig.securityLevel)

        val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(meta.publicKeyDer))
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(pubKey)
            update(payload)
            verify(sig.signatureDer)
        }
        assertTrue(verified)

        vault.deleteKey(alias).getOrThrow()
        assertTrue(vault.exportPublicKeyDer(alias).isFailure)
        assertTrue(vault.sign(alias, payload).isFailure)
    }

    @Test
    fun aesGcmEncryptDecryptRoundTripsAndRejectsTamperedCiphertextOrAad() = runTest {
        val vault = JvmHardwareKeyVault()
        val alias = "jvm-aes-key"
        val plaintext = "sensitive-refresh-token".encodeToByteArray()
        val aad = "user:42".encodeToByteArray()

        assertTrue(vault.encrypt(alias, plaintext, aad, KeyProtectionLevel.HARDWARE_STRICT).isFailure)

        val encrypted = vault.encrypt(alias, plaintext, aad, KeyProtectionLevel.SOFTWARE_ALLOWED).getOrThrow()
        assertEquals(HardwareSecurityLevel.SOFTWARE, encrypted.securityLevel)
        assertEquals(0x01.toByte(), encrypted.ciphertext[0])

        val decrypted = vault.decrypt(alias, encrypted.ciphertext, aad).getOrThrow()
        assertEquals(plaintext.decodeToString(), decrypted.decodeToString())

        // Wrong AAD must fail authentication
        assertTrue(vault.decrypt(alias, encrypted.ciphertext, "user:99".encodeToByteArray()).isFailure)

        // Tampered tag/ciphertext byte must fail authentication
        val tampered = encrypted.ciphertext.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        assertTrue(vault.decrypt(alias, tampered, aad).isFailure)

        vault.deleteKey(alias).getOrThrow()
        assertTrue(vault.decrypt(alias, encrypted.ciphertext, aad).isFailure)
    }
}
