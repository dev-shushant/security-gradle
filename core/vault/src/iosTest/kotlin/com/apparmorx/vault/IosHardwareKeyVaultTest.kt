package com.apparmorx.vault

import kotlinx.coroutines.test.runTest
import platform.Foundation.NSDate
import platform.Foundation.timeIntervalSince1970
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class IosHardwareKeyVaultTest {
    @Test
    fun simulatorReportsKeyUnavailableForStrictHardwareOrSecureEnclaveWhenAbsent() = runTest {
        val vault = AppleHardwareKeyVault(serviceTag = "com.apparmorx.vault.test")
        val alias = "se-strict-${NSDate().timeIntervalSince1970.toLong()}"
        val res = vault.ensureKeyPair(alias, protection = KeyProtectionLevel.HARDWARE_STRICT)
        // On iOS Simulator without Secure Enclave, HARDWARE_STRICT must either succeed with real SE
        // or fail cleanly with KeyUnavailableException — never silently claim software is SE.
        if (res.isSuccess) {
            assertEquals(HardwareSecurityLevel.SECURE_ENCLAVE, res.getOrThrow().securityLevel)
            vault.deleteKey(alias)
        } else {
            assertIs<VaultException.KeyUnavailableException>(res.exceptionOrNull())
        }
    }

    @Test
    fun softwareAllowedGeneratesSpkiDerSignsAndDeletesOnIosSimulator() = runTest {
        val vault = AppleHardwareKeyVault(serviceTag = "com.apparmorx.vault.test", persistentKeys = false)
        val alias = "ios-soft-${NSDate().timeIntervalSince1970.toLong()}"
        try {
            val meta = vault.ensureKeyPair(alias, protection = KeyProtectionLevel.SOFTWARE_ALLOWED).getOrThrow()
            assertEquals(91, meta.publicKeyDer.size)
            assertEquals(0x30.toByte(), meta.publicKeyDer[0])
            assertEquals(0x59.toByte(), meta.publicKeyDer[1])

            val sig = vault.sign(alias, "ios-vault-payload".encodeToByteArray()).getOrThrow()
            assertTrue(sig.signatureDer.isNotEmpty())

            val aad = "ios-session:1".encodeToByteArray()
            val secret = "apple-hardware-vault-secret".encodeToByteArray()
            val encrypted = vault.encrypt(alias, secret, aad, KeyProtectionLevel.SOFTWARE_ALLOWED).getOrThrow()
            val decrypted = vault.decrypt(alias, encrypted.ciphertext, aad).getOrThrow()
            assertEquals(secret.decodeToString(), decrypted.decodeToString())
            assertTrue(vault.decrypt(alias, encrypted.ciphertext, "wrong-aad".encodeToByteArray()).isFailure)
        } finally {
            vault.deleteKey(alias)
        }
    }
}
