package com.apparmorx.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class Api24CompatibilityTest {
    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun api24To27UsesLegacySignerPathAndNeverReturnsClearWhenEmpty() {
        val certBytes = "trusted-release-cert".toByteArray()
        val trustedHex = setOf(sha256Hex(certBytes))
        var invokedApi28Path = false

        val clearLegacy = RuntimeScanner.evaluateSignersForApi(
            sdkInt = 24,
            trusted = trustedHex,
            readModernSigners = {
                invokedApi28Path = true
                emptyList()
            },
            readLegacySigners = { listOf(certBytes) },
        )
        assertFalse("API 24 must not invoke API 28+ signingInfo lookup", invokedApi28Path)
        assertEquals(Status.CLEAR, clearLegacy.status)

        val tamperedLegacy = RuntimeScanner.evaluateSignersForApi(
            sdkInt = 27,
            trusted = trustedHex,
            readModernSigners = { emptyList() },
            readLegacySigners = { listOf("attacker-cert".toByteArray()) },
        )
        assertEquals(Status.DETECTED, tamperedLegacy.status)

        // Missing/empty legacy signatures must NEVER report CLEAR
        val emptyLegacy = RuntimeScanner.evaluateSignersForApi(
            sdkInt = 25,
            trusted = trustedHex,
            readModernSigners = { emptyList() },
            readLegacySigners = { emptyList() },
        )
        assertEquals(Status.UNAVAILABLE, emptyLegacy.status)
    }

    @Test
    fun api28PlusUsesModernSigningInfoPathAndReportsUnavailableOnFailure() {
        val certBytes = "modern-signer".toByteArray()
        val trustedHex = setOf(sha256Hex(certBytes))
        var invokedLegacyPath = false

        val clearModern = RuntimeScanner.evaluateSignersForApi(
            sdkInt = 28,
            trusted = trustedHex,
            readModernSigners = { listOf(certBytes) },
            readLegacySigners = {
                invokedLegacyPath = true
                emptyList()
            },
        )
        assertFalse("API 28+ must not rely on legacy GET_SIGNATURES", invokedLegacyPath)
        assertEquals(Status.CLEAR, clearModern.status)

        val throwingModern = RuntimeScanner.evaluateSignersForApi(
            sdkInt = 34,
            trusted = trustedHex,
            readModernSigners = { error("PackageManager binder failure") },
            readLegacySigners = { listOf(certBytes) },
        )
        assertEquals(Status.UNAVAILABLE, throwingModern.status)
    }

    @Test
    fun dependencyFirewallGetImeiAvoidsApi26MethodOnApi24And25() {
        var calledApi26Imei = false
        var calledLegacyDeviceId = false

        val api24Result = DependencyFirewall.resolveImeiForSdk(
            sdkInt = 24,
            firewallEnabled = false,
            readLegacyDeviceId = {
                calledLegacyDeviceId = true
                "legacy-id-24"
            },
            readModernImei = {
                calledApi26Imei = true
                "modern-imei"
            },
        )
        assertTrue(calledLegacyDeviceId)
        assertFalse("API 24-25 must never call TelephonyManager.getImei (API 26+)", calledApi26Imei)
        assertEquals("legacy-id-24", api24Result)

        // When firewall is enabled on API 24-25 or 26+, returns null and calls neither getter
        calledLegacyDeviceId = false
        calledApi26Imei = false
        val blocked = DependencyFirewall.resolveImeiForSdk(
            sdkInt = 24,
            firewallEnabled = true,
            readLegacyDeviceId = {
                calledLegacyDeviceId = true
                "leak"
            },
            readModernImei = {
                calledApi26Imei = true
                "leak"
            },
        )
        assertNull(blocked)
        assertFalse(calledLegacyDeviceId)
        assertFalse(calledApi26Imei)
    }
}
