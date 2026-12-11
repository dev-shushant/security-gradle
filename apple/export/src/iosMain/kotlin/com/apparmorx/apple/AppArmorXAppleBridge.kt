package com.apparmorx.apple

import com.apparmorx.attest.AppleAppAttestProvider
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.RequestBinding
import com.apparmorx.attest.currentEpochSeconds
import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.pinning.PinManifestStore
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.apparmorx.rasp.ApplePostureDetector
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.rasp.RaspEngine
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.AppArmorXClient
import com.apparmorx.sdk.apple
import com.apparmorx.vault.BiometricPromptConfig
import com.apparmorx.vault.EncryptedPayload
import com.apparmorx.vault.HardwareKeyVault
import com.apparmorx.vault.KeyAlgorithm
import com.apparmorx.vault.KeyMetadata
import com.apparmorx.vault.KeyProtectionLevel
import com.apparmorx.vault.SignatureResult

public data class AppleEvidenceSummary(
    val checkId: String,
    val status: String,
    val reasonCode: String?,
    val isAdvisory: Boolean,
    val timestampEpochMs: Long,
)

public data class ApplePostureSummary(
    val state: String,
    val policySequence: Long,
    val generatedAtEpochMs: Long,
    val evidence: List<AppleEvidenceSummary>,
)

public data class AppleAttestEnvelope(
    val outcome: String,
    val platform: String,
    val tokenOrAssertion: String?,
    val keyId: String?,
    val timestamp: String,
    val nonce: String,
    val requestHash: String,
    val errorReason: String?,
)

public data class AppleBootstrapAttestResult(
    val keyId: String,
    val attestationObjectBase64Url: String,
)

/**
 * Swift- and ObjC-ergonomic facade exported inside `AppArmorXCore.xcframework` for Native iOS,
 * Flutter iOS (`apparmorx_flutter`), and React Native iOS (`@apparmorx/react-native`).
 */
public class AppArmorXApple(
    ed25519PublicKey: String = "",
    expectedBundleId: String? = null,
    expectedTeamId: String? = null,
    remoteManifestUrl: String = "",
    public val clientIdentityLabel: String? = null,
    persistentKeychain: Boolean = true,
    antiPtraceHardening: Boolean = false,
    killOnConfirmedHooking: Boolean = false,
    debuggable: Boolean = false,
    telemetryEndpoint: String = "",
    telemetryHmacKey: String = "",
) {
    private val required: Set<String> = buildSet {
        add("ios-dyld-injection")
        add("ios-native-debugger")
        if (!expectedBundleId.isNullOrBlank()) add("ios-bundle-id")
        if (!expectedTeamId.isNullOrBlank()) add("ios-signature")
    }

    private val client: AppArmorXClient = AppArmorX.apple {
        this.ed25519PublicKey = ed25519PublicKey
        this.remoteManifestUrl = remoteManifestUrl
        this.clientIdentityAlias = clientIdentityLabel
        this.debuggable = debuggable
        this.telemetryEndpoint = telemetryEndpoint
        this.telemetryHmacKey = telemetryHmacKey
        this.raspConfig = RaspConfig(
            expectedBundleId = expectedBundleId,
            expectedAppleTeamId = expectedTeamId,
            requiredChecks = required,
            enforcement = EnforcementPolicy.DEFAULT.copy(
                antiPtraceHardening = antiPtraceHardening && !debuggable,
                killOnConfirmedHooking = killOnConfirmedHooking && !debuggable,
            ),
        )
        this.applePersistentKeychain = persistentKeychain
    }

    private val vault: HardwareKeyVault
        get() = client.vault

    private val appAttest: com.apparmorx.attest.AttestationProvider
        get() = client.attestation

    public fun scanPosture(): ApplePostureSummary {
        val posture = client.scan()
        return ApplePostureSummary(
            state = posture.state.name,
            policySequence = posture.policySequence,
            generatedAtEpochMs = posture.generatedAtEpochMs,
            evidence = posture.evidence.map { item ->
                AppleEvidenceSummary(
                    checkId = item.checkId,
                    status = item.status.name,
                    reasonCode = item.reasonCode,
                    isAdvisory = item.isAdvisory,
                    timestampEpochMs = item.timestampEpochMs,
                )
            },
        )
    }

    public suspend fun flushTelemetry() {
        client.flushTelemetry()
    }

    public fun close() {
        client.close()
    }

    public fun applySignedPinManifest(envelopeBytes: ByteArray): Boolean {
        val res = client.applySignedPinManifest(envelopeBytes, currentEpochSeconds())
        return res is ManifestVerificationResult.Verified
    }

    public suspend fun refreshPins(force: Boolean): Boolean {
        val res = client.refreshPins(force = force)
        return res is ManifestVerificationResult.Verified
    }

    public fun applySignedPolicy(envelopeBytes: ByteArray): Boolean {
        val res = client.applySignedPolicy(envelopeBytes, currentEpochSeconds())
        return res is ManifestVerificationResult.Verified
    }

    public fun activePinsForHost(host: String): List<String> {
        val manifest = effectiveManifest() ?: return emptyList()
        if (manifest.emergencyBypassAllPins) return emptyList()
        return manifest.rules
            .filter { rule -> hostMatches(rule.hostPattern, rule.includeSubdomains, host) }
            .flatMap { it.spkiSha256Pins }
    }

    public fun setDevelopmentPinRules(rules: Map<String, List<String>>, sequence: Long = 1L) {
        val pinRules = rules.map { (host, pins) -> PinRule(hostPattern = host, spkiSha256Pins = pins) }
        val manifest = PinManifest(
            schemaVersion = 1,
            sequence = sequence,
            issuedAtEpochSec = currentEpochSeconds(),
            expiresAtEpochSec = currentEpochSeconds() + 86_400L * 47L,
            rules = pinRules,
        )
        if (sequence >= client.pinManifestStore.minimumSequence()) {
            devRulesOverride = manifest
        }
    }

    private var devRulesOverride: PinManifest? = null

    public fun effectiveManifest(): PinManifest? = client.pinManifestStore.currentManifest() ?: devRulesOverride

    public suspend fun ensureKey(alias: String, protectionName: String): KeyMetadata {
        val level = KeyProtectionLevel.entries.firstOrNull { it.name == protectionName }
            ?: KeyProtectionLevel.HARDWARE_PREFERRED
        return vault.ensureKeyPair(alias, KeyAlgorithm.EC_P256, level).getOrThrow()
    }

    public suspend fun sign(alias: String, payload: ByteArray, promptTitle: String? = null): SignatureResult =
        vault.sign(alias, payload, promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) }).getOrThrow()

    public suspend fun encrypt(
        alias: String,
        plaintext: ByteArray,
        associatedData: ByteArray,
        protectionName: String,
        promptTitle: String? = null,
    ): EncryptedPayload {
        val level = KeyProtectionLevel.entries.firstOrNull { it.name == protectionName }
            ?: KeyProtectionLevel.HARDWARE_PREFERRED
        return vault.encrypt(
            alias = alias,
            plaintext = plaintext,
            associatedData = associatedData,
            protection = level,
            promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
        ).getOrThrow()
    }

    public suspend fun decrypt(
        alias: String,
        ciphertext: ByteArray,
        associatedData: ByteArray,
        promptTitle: String? = null,
    ): ByteArray = vault.decrypt(
        alias = alias,
        ciphertext = ciphertext,
        associatedData = associatedData,
        promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
    ).getOrThrow()

    public suspend fun bootstrapAttestKey(challengeHash32Bytes: ByteArray): AppleBootstrapAttestResult {
        val appleProvider = appAttest as? AppleAppAttestProvider
            ?: throw IllegalStateException("App Attest provider unavailable")
        val (keyId, attestObj) = appleProvider.bootstrapAttestKey(challengeHash32Bytes).getOrThrow()
        return AppleBootstrapAttestResult(keyId = keyId, attestationObjectBase64Url = attestObj)
    }

    public suspend fun attestRequest(
        method: String,
        canonicalPathWithQuery: String,
        bodyBytes: ByteArray,
        epochSeconds: Long = currentEpochSeconds(),
        nonceUuid: String = com.apparmorx.attest.AttestationNonceGenerator.randomUuidV4(),
    ): AppleAttestEnvelope {
        val binding = RequestBinding.compute(
            method = method,
            canonicalPathWithQuery = canonicalPathWithQuery,
            epochSeconds = epochSeconds,
            nonceUuid = nonceUuid,
            bodyBytes = bodyBytes,
        )
        return when (val res = appAttest.attestRequest(binding)) {
            is AttestationResult.Success -> AppleAttestEnvelope(
                outcome = "SUCCESS",
                platform = res.platform,
                tokenOrAssertion = res.tokenOrAssertion,
                keyId = res.keyId,
                timestamp = binding.epochSeconds.toString(),
                nonce = binding.nonceUuid,
                requestHash = binding.requestHashBase64Url,
                errorReason = null,
            )
            is AttestationResult.Unavailable -> AppleAttestEnvelope(
                outcome = "UNAVAILABLE",
                platform = res.platform,
                tokenOrAssertion = null,
                keyId = null,
                timestamp = binding.epochSeconds.toString(),
                nonce = binding.nonceUuid,
                requestHash = binding.requestHashBase64Url,
                errorReason = res.reason,
            )
            is AttestationResult.Failure -> AppleAttestEnvelope(
                outcome = "FAILURE",
                platform = res.platform,
                tokenOrAssertion = null,
                keyId = null,
                timestamp = binding.epochSeconds.toString(),
                nonce = binding.nonceUuid,
                requestHash = binding.requestHashBase64Url,
                errorReason = res.reason,
            )
        }
    }

    private fun hostMatches(pattern: String, includeSubdomains: Boolean, host: String): Boolean {
        val cleanPattern = pattern.lowercase().trimStart('*', '.')
        val cleanHost = host.lowercase()
        if (cleanHost == cleanPattern) return true
        return includeSubdomains && cleanHost.endsWith(".$cleanPattern")
    }

    public companion object {
        public fun checkDyldAndSimulator(): List<EvidenceItem> {
            val detector = ApplePostureDetector()
            val engine = RaspEngine(
                detectors = listOf(detector),
                requiredChecks = setOf("ios-dyld-injection"),
                clockMillis = { currentEpochSeconds() * 1000L },
            )
            return engine.scan().evidence
        }
    }
}
