package com.apparmorx.vault

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AndroidVaultPolicyTest {
    @Test
    fun mapsStrongBoxFallbackAndBiometricInvalidationAccurately() {
        assertEquals(
            HardwareSecurityLevel.TEE,
            AndroidHardwareKeyVault.resolveSecurityLevel(
                isStrongBox = false,
                isInsideSecureHardware = true,
            ),
        )
        assertEquals(
            HardwareSecurityLevel.STRONGBOX,
            AndroidHardwareKeyVault.resolveSecurityLevel(
                isStrongBox = true,
                isInsideSecureHardware = true,
            ),
        )
        assertEquals(
            HardwareSecurityLevel.SOFTWARE,
            AndroidHardwareKeyVault.resolveSecurityLevel(
                isStrongBox = false,
                isInsideSecureHardware = false,
            ),
        )

        // Api 24-27 cannot request StrongBox
        assertFalse(AndroidHardwareKeyVault.shouldAttemptStrongBox(sdkInt = 24, protection = KeyProtectionLevel.HARDWARE_PREFERRED))
        assertTrue(AndroidHardwareKeyVault.shouldAttemptStrongBox(sdkInt = 28, protection = KeyProtectionLevel.HARDWARE_PREFERRED))
        assertFalse(AndroidHardwareKeyVault.shouldAttemptStrongBox(sdkInt = 34, protection = KeyProtectionLevel.SOFTWARE_ALLOWED))

        // SPKI wrapper validates 65-byte uncompressed P-256 points strictly
        val validPoint = ByteArray(65) { 0x01 }.apply { this[0] = 0x04 }
        val spki = EcP256SpkiCodec.wrapUncompressedPointToSpkiDer(validPoint)
        assertNotNull(spki)
        assertEquals(91, spki.size)
        assertNull(EcP256SpkiCodec.wrapUncompressedPointToSpkiDer(ByteArray(64)))

        val mapped = AndroidHardwareKeyVault.mapVaultFailure(
            IllegalStateException("key invalidated"),
            isBiometricInvalidated = true,
        )
        assertIs<VaultException.BiometricInvalidatedException>(mapped)

        val iv = ByteArray(12) { 0x11 }
        val body = ByteArray(24) { 0x22 }
        val framed = AndroidHardwareKeyVault.frameAesGcm(iv, body)
        val parsed = AndroidHardwareKeyVault.parseAesGcmFrame(framed)
        assertNotNull(parsed)
        assertEquals(iv.toList(), parsed.first.toList())
        assertEquals(body.toList(), parsed.second.toList())
        assertNull(AndroidHardwareKeyVault.parseAesGcmFrame(ByteArray(10)))
        assertNull(AndroidHardwareKeyVault.parseAesGcmFrame(framed.copyOf().apply { this[0] = 0x02 }))
    }
}
