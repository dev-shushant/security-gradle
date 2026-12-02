package com.apparmorx.pinning

import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule

public enum class PinFailureMode {
    FAIL_CLOSED,
    REPORT_ONLY,
}

public sealed interface PinEvaluationResult {
    public data class Matched(val hostPattern: String, val matchedPin: String) : PinEvaluationResult
    public data class BypassedEmergency(val sequence: Long) : PinEvaluationResult
    public data class UnpinnedHost(val host: String) : PinEvaluationResult
    public data class Mismatch(
        val host: String,
        val rule: PinRule,
        val observedPins: List<String>,
        val enforced: Boolean,
    ) : PinEvaluationResult
    public data class ManifestExpired(
        val host: String,
        val expiresAtEpochSec: Long,
        val enforced: Boolean,
    ) : PinEvaluationResult
}

/**
 * Evaluates certificate chain SPKI pins against a verified [PinManifest].
 */
public object PinEvaluator {
    public fun evaluate(
        host: String,
        chainSpkiSha256Base64: List<String>,
        manifest: PinManifest?,
        nowEpochSec: Long,
        failureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED,
    ): PinEvaluationResult {
        val normalizedHost = host.trim().lowercase().trimEnd('.')
        if (manifest == null) {
            return PinEvaluationResult.UnpinnedHost(normalizedHost)
        }
        if (nowEpochSec >= manifest.expiresAtEpochSec) {
            return PinEvaluationResult.ManifestExpired(
                host = normalizedHost,
                expiresAtEpochSec = manifest.expiresAtEpochSec,
                enforced = failureMode == PinFailureMode.FAIL_CLOSED,
            )
        }
        if (manifest.emergencyBypassAllPins) {
            return PinEvaluationResult.BypassedEmergency(manifest.sequence)
        }

        val matchingRule = findMatchingRule(normalizedHost, manifest.rules)
            ?: return PinEvaluationResult.UnpinnedHost(normalizedHost)

        for (observed in chainSpkiSha256Base64) {
            if (observed in matchingRule.spkiSha256Pins) {
                return PinEvaluationResult.Matched(matchingRule.hostPattern, observed)
            }
        }

        return PinEvaluationResult.Mismatch(
            host = normalizedHost,
            rule = matchingRule,
            observedPins = chainSpkiSha256Base64,
            enforced = failureMode == PinFailureMode.FAIL_CLOSED,
        )
    }

    public fun findMatchingRule(host: String, rules: List<PinRule>): PinRule? {
        val normalizedHost = host.trim().lowercase().trimEnd('.')
        // Prefer exact rule match before subdomain or wildcard rules.
        rules.firstOrNull { !it.hostPattern.startsWith("*.") && it.hostPattern == normalizedHost }?.let { return it }
        rules.firstOrNull { rule ->
            !rule.hostPattern.startsWith("*.") &&
                rule.includeSubdomains &&
                normalizedHost.endsWith(".${rule.hostPattern}")
        }?.let { return it }
        return rules.firstOrNull { rule ->
            if (!rule.hostPattern.startsWith("*.")) return@firstOrNull false
            val suffix = rule.hostPattern.removePrefix("*.")
            val dotIdx = normalizedHost.indexOf('.')
            dotIdx > 0 && normalizedHost.substring(dotIdx + 1) == suffix
        }
    }
}
