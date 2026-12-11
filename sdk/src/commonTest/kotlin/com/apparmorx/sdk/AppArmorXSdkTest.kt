package com.apparmorx.sdk

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResilienceMode
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.CanonicalRequestBinding
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.Status
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.apparmorx.rasp.PostureDetector
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.vault.BiometricPromptConfig
import com.apparmorx.vault.HardwareKeyVault
import com.apparmorx.vault.HardwareSecurityLevel
import com.apparmorx.vault.KeyAlgorithm
import com.apparmorx.vault.KeyMetadata
import com.apparmorx.vault.KeyProtectionLevel
import com.apparmorx.vault.SignatureResult
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respondOk
import io.ktor.client.request.post
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class AppArmorXSdkTest {
    @Test
    fun unifiedSdkWiresPostureScanManifestAndAttestedHttpClient() = runTest {
        var threatDetected = false
        val detector = object : PostureDetector {
            override val id: String = "probe"
            override fun detect(): List<EvidenceItem> = listOf(
                EvidenceItem(
                    checkId = "native-engine",
                    status = if (threatDetected) Status.DETECTED else Status.CLEAR,
                ),
            )
        }
        val dummyVault = object : HardwareKeyVault {
            override suspend fun ensureKeyPair(alias: String, algorithm: KeyAlgorithm, protection: KeyProtectionLevel) =
                Result.success(KeyMetadata(alias, algorithm, protection, HardwareSecurityLevel.TEE, true, byteArrayOf(1)))
            override suspend fun sign(alias: String, payload: ByteArray, promptConfig: BiometricPromptConfig?) =
                Result.success(SignatureResult(alias, byteArrayOf(2), HardwareSecurityLevel.TEE))
            override suspend fun encrypt(
                alias: String,
                plaintext: ByteArray,
                associatedData: ByteArray,
                protection: KeyProtectionLevel,
                promptConfig: BiometricPromptConfig?,
            ) = Result.success(com.apparmorx.vault.EncryptedPayload(alias, plaintext, HardwareSecurityLevel.TEE))
            override suspend fun decrypt(
                alias: String,
                ciphertext: ByteArray,
                associatedData: ByteArray,
                promptConfig: BiometricPromptConfig?,
            ) = Result.success(ciphertext)
            override suspend fun exportPublicKeyDer(alias: String) = Result.success(byteArrayOf(1))
            override suspend fun deleteKey(alias: String) = Result.success(Unit)
        }
        val provider = object : AttestationProvider {
            override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_KEY_ATTEST
            override suspend fun attestRequest(context: CanonicalRequestBinding) =
                AttestationResult.Success(platformId, "signed-chain", "k1", context)
        }

        val client = AppArmorX.createCustom(
            detectors = listOf(detector),
            vault = dummyVault,
            attestation = provider,
        ) {
            raspConfig = RaspConfig(requiredChecks = setOf("native-engine"))
            initialPinManifest = PinManifest(
                schemaVersion = 1,
                sequence = 5L,
                issuedAtEpochSec = 100L,
                expiresAtEpochSec = 10_000L,
                rules = listOf(PinRule("api.example.com", listOf("pinA=", "pinB="))),
            )
            pinFailureMode = PinFailureMode.FAIL_CLOSED
            attestationResilienceMode = AttestationResilienceMode.FAIL_CLOSED_ON_HIGH_RISK
            clockMillis = { 1_750_000_000_000L }
        }

        assertEquals(ProtectionState.READY, client.scan().state)
        assertEquals(ProtectionState.READY, client.posture.value.state)

        var sawAttestHeader: String? = null
        val http = client.createHttpClient(
            engineOverride = MockEngine { req ->
                sawAttestHeader = req.headers[AttestationHeaders.ATTEST]
                respondOk("ok")
            },
        )
        http.post("https://api.example.com/v1/submit")
        assertNotNull(sawAttestHeader)

        threatDetected = true
        assertEquals(ProtectionState.RESTRICTED, client.scan().state)
        assertEquals(ProtectionState.RESTRICTED, client.posture.value.state)

        // Zero-boilerplate singleton registration
        try {
            var sinkEvents = 0
            val singleton = AppArmorX.registerShared(
                AppArmorX.createCustom(
                    detectors = listOf(detector),
                    vault = dummyVault,
                    attestation = provider,
                ) {
                    raspConfig = RaspConfig(requiredChecks = setOf("native-engine"))
                    manifestCachePersistence = com.apparmorx.pinning.InMemoryPinManifestPersistence()
                    telemetrySink = object : com.apparmorx.telemetry.TelemetrySink {
                        override fun onPosture(posture: com.apparmorx.core.model.SecurityPosture) {
                            sinkEvents++
                        }

                        override fun onEvent(event: com.apparmorx.telemetry.SecurityEvent) {}
                    }
                    clockMillis = { 1_750_000_000_000L }
                },
            )
            assertEquals(singleton, AppArmorX.requireCurrent())
            assertEquals(ProtectionState.RESTRICTED, AppArmorX.scan().state)
            assertEquals(1, sinkEvents)
        } finally {
            AppArmorX.resetShared()
        }
    }

    @Test
    fun optInTelemetryAutoWiringMonitoringAndStrictHookingKillGatesWork() = runTest {
        var currentEvidence = listOf(
            EvidenceItem(checkId = "native-engine", status = Status.CLEAR),
        )
        val detector = object : PostureDetector {
            override val id: String = "test-probe"
            override fun detect(): List<EvidenceItem> = currentEvidence
        }
        val dummyVault = object : HardwareKeyVault {
            override suspend fun ensureKeyPair(alias: String, algorithm: KeyAlgorithm, protection: KeyProtectionLevel) =
                Result.success(KeyMetadata(alias, algorithm, protection, com.apparmorx.vault.HardwareSecurityLevel.TEE, true, byteArrayOf(1)))
            override suspend fun sign(alias: String, payload: ByteArray, promptConfig: BiometricPromptConfig?) =
                Result.success(SignatureResult(alias, byteArrayOf(2), com.apparmorx.vault.HardwareSecurityLevel.TEE))
            override suspend fun encrypt(
                alias: String,
                plaintext: ByteArray,
                associatedData: ByteArray,
                protection: KeyProtectionLevel,
                promptConfig: BiometricPromptConfig?,
            ) = Result.success(com.apparmorx.vault.EncryptedPayload(alias, plaintext, com.apparmorx.vault.HardwareSecurityLevel.TEE))
            override suspend fun decrypt(
                alias: String,
                ciphertext: ByteArray,
                associatedData: ByteArray,
                promptConfig: BiometricPromptConfig?,
            ) = Result.success(ciphertext)
            override suspend fun exportPublicKeyDer(alias: String) = Result.success(byteArrayOf(1))
            override suspend fun deleteKey(alias: String) = Result.success(Unit)
        }
        val provider = object : AttestationProvider {
            override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_KEY_ATTEST
            override suspend fun attestRequest(context: CanonicalRequestBinding) =
                AttestationResult.Unavailable(platformId, "test", binding = context)
        }

        // 1. Default telemetry is strictly disabled even on RESTRICTED scan
        val quietClient = AppArmorX.createCustom(listOf(detector), dummyVault, provider) {
            raspConfig = RaspConfig(requiredChecks = setOf("native-engine"))
            customTelemetryTransport = com.apparmorx.telemetry.TelemetryTransport { _, _, _, _ ->
                error("Telemetry transport must not be called when telemetryEndpoint is blank")
            }
            clockMillis = { 1_750_000_000_000L }
        }
        currentEvidence = listOf(
            EvidenceItem(checkId = "native-engine", status = Status.CLEAR),
            EvidenceItem(checkId = "root-path", status = Status.DETECTED),
        )
        assertEquals(ProtectionState.RESTRICTED, quietClient.scan().state)
        quietClient.flushTelemetry()
        quietClient.close()

        // 2. Reject insecure non-HTTPS explicit endpoint or reserved header
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            AppArmorX.createCustom(listOf(detector), dummyVault, provider) {
                telemetryEndpoint = "http://insecure.example.com/v1/logs"
            }
        }
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            AppArmorX.createCustom(listOf(detector), dummyVault, provider) {
                telemetryEndpoint = "https://otel.example.com/v1/logs"
                telemetryHeaders = mapOf("X-AppArmorX-Signature" to "forged")
            }
        }

        // 3. Explicit HTTPS telemetry + confirmed hooking termination hook gating
        val delivered = mutableListOf<Triple<String, String, Map<String, String>>>()
        var killCalls = 0
        val killingClient = AppArmorX.createCustom(listOf(detector), dummyVault, provider) {
            telemetryEndpoint = "https://otel.example.com/v1/logs"
            telemetryHmacKey = "hmac-secret"
            telemetryServiceName = "checkout-app"
            telemetryApplicationId = "com.apparmorx.checkout"
            telemetryHeaders = mapOf("X-Tenant" to "prod")
            customTelemetryTransport = com.apparmorx.telemetry.TelemetryTransport { url, body, key, hdrs ->
                delivered += Triple(url, "$key|$body", hdrs)
            }
            debuggable = false
            raspConfig = RaspConfig(
                requiredChecks = setOf("native-engine"),
                enforcement = com.apparmorx.core.model.EnforcementPolicy.DEFAULT.copy(killOnConfirmedHooking = true),
            )
            onConfirmedHookingTerminate = { killCalls++ }
            clockMillis = { 1_750_000_000_000L }
        }
        // root-path DETECTED is NOT a hooking indicator -> must NEVER invoke kill handler
        currentEvidence = listOf(
            EvidenceItem(checkId = "native-engine", status = Status.CLEAR),
            EvidenceItem(checkId = "root-path", status = Status.DETECTED),
        )
        killingClient.scan()
        assertEquals(0, killCalls)

        // UNAVAILABLE hook probe must NEVER invoke kill handler
        currentEvidence = listOf(
            EvidenceItem(checkId = "native-engine", status = Status.CLEAR),
            EvidenceItem(checkId = "native-hook-trampoline", status = Status.UNAVAILABLE),
        )
        killingClient.scan()
        assertEquals(0, killCalls)

        // Confirmed hooking indicator when !debuggable -> invokes kill handler exactly as requested
        currentEvidence = listOf(
            EvidenceItem(checkId = "native-engine", status = Status.CLEAR),
            EvidenceItem(checkId = "native-hook-trampoline", status = Status.DETECTED),
        )
        killingClient.scan()
        assertEquals(1, killCalls)

        killingClient.flushTelemetry()
        assertEquals(3, delivered.size)
        kotlin.test.assertTrue(delivered.last().second.contains("native-hook-trampoline"))
        kotlin.test.assertTrue(delivered.last().second.startsWith("hmac-secret|"))
        assertEquals(mapOf("X-Tenant" to "prod"), delivered.last().third)
        killingClient.close()

        // 4. Debuggable build forces killOnConfirmedHooking false even if enabled
        var debugKillCalls = 0
        val debugClient = AppArmorX.createCustom(listOf(detector), dummyVault, provider) {
            debuggable = true
            raspConfig = RaspConfig(
                requiredChecks = setOf("native-engine"),
                enforcement = com.apparmorx.core.model.EnforcementPolicy.DEFAULT.copy(killOnConfirmedHooking = true),
            )
            onConfirmedHookingTerminate = { debugKillCalls++ }
            clockMillis = { 1_750_000_000_000L }
        }
        debugClient.scan()
        assertEquals(0, debugKillCalls)
        debugClient.close()
    }
}
