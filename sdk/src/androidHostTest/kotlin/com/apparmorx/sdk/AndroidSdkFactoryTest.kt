package com.apparmorx.sdk

import com.apparmorx.core.model.EnforcementAction
import com.apparmorx.core.model.TelemetryDetail
import java.util.Properties
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AndroidSdkFactoryTest {
    @Test
    fun parsesFullBundledPolicyPropertiesAndEnforcesDebuggableGuards() {
        val props = Properties().apply {
            setProperty("applicationId", "com.apparmorx.sample")
            setProperty("certificates", "aabbcc, 112233")
            setProperty("markers", "frida-agent,liblsposed")
            setProperty("payloadDigests", "classes.dex:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            setProperty("restrictedAction", "BLOCK_SCREEN")
            setProperty("enforceIndeterminate", "true")
            setProperty("antiPtraceHardening", "true")
            setProperty("killOnConfirmedHooking", "true")
            setProperty("secureScreen", "true")
            setProperty("filterTouches", "true")
            setProperty("telemetryUrl", "https://otel.example.com/v1/logs")
            setProperty("telemetryHmacKey", "hmac-key")
            setProperty("telemetryDetail", "EXTENDED")
            setProperty("telemetryHeader.X-Env", "prod")
            setProperty("telemetryHeader.X-AppArmorX-Signature", "forged")
        }

        // Release build retains opt-in flags and parses telemetry + UI settings
        val releaseCfg = AppArmorXConfig().apply {
            applyBundledPolicyPropertiesForTesting(props, isDebuggable = false)
        }
        assertEquals("com.apparmorx.sample", releaseCfg.raspConfig.expectedApplicationId)
        assertEquals(setOf("aabbcc", "112233"), releaseCfg.raspConfig.trustedSignerSha256Hex)
        assertEquals(listOf("frida-agent", "liblsposed"), releaseCfg.raspConfig.markers)
        assertEquals(EnforcementAction.BLOCK_SCREEN, releaseCfg.raspConfig.enforcement.restrictedAction)
        assertTrue(releaseCfg.raspConfig.enforcement.enforceIndeterminate)
        assertTrue(releaseCfg.raspConfig.enforcement.antiPtraceHardening)
        assertTrue(releaseCfg.raspConfig.enforcement.killOnConfirmedHooking)
        assertTrue(releaseCfg.secureScreen)
        assertTrue(releaseCfg.filterTouches)
        assertEquals("https://otel.example.com/v1/logs", releaseCfg.telemetryEndpoint)
        assertEquals("hmac-key", releaseCfg.telemetryHmacKey)
        assertEquals(TelemetryDetail.EXTENDED, releaseCfg.telemetryDetail)
        assertEquals(mapOf("X-Env" to "prod"), releaseCfg.telemetryHeaders)

        // Debuggable build forces both antiPtraceHardening and killOnConfirmedHooking false
        val debugCfg = AppArmorXConfig().apply {
            applyBundledPolicyPropertiesForTesting(props, isDebuggable = true)
        }
        assertFalse(debugCfg.raspConfig.enforcement.antiPtraceHardening)
        assertFalse(debugCfg.raspConfig.enforcement.killOnConfirmedHooking)

        // Non-HTTPS telemetryUrl in policy.properties is ignored safely rather than crashing startup
        val badTelemetryProps = Properties().apply {
            setProperty("telemetryUrl", "http://insecure.example.com/logs")
        }
        val safeCfg = AppArmorXConfig().apply {
            applyBundledPolicyPropertiesForTesting(badTelemetryProps, isDebuggable = false)
        }
        assertEquals("", safeCfg.telemetryEndpoint)
    }

    @Test
    fun antiPtraceInvokerRunsOnlyWhenEnabledAndNonDebuggable() {
        var calls = 0
        invokeOptInPtraceIfAllowed(antiPtraceEnabled = false, isDebuggable = false) { calls++ }
        invokeOptInPtraceIfAllowed(antiPtraceEnabled = true, isDebuggable = true) { calls++ }
        assertEquals(0, calls)

        invokeOptInPtraceIfAllowed(antiPtraceEnabled = true, isDebuggable = false) { calls++ }
        assertEquals(1, calls)
    }
}
