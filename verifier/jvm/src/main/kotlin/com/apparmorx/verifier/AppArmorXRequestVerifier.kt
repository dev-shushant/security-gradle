package com.apparmorx.verifier

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.CanonicalRequestBinding

public sealed class VerifiedRequestOutcome {
    public data class Verified(
        val platform: String,
        val binding: CanonicalRequestBinding,
    ) : VerifiedRequestOutcome()

    public data class Unavailable(
        val platform: String,
        val reason: String,
        val binding: CanonicalRequestBinding,
    ) : VerifiedRequestOutcome()

    public data class Rejected(val reason: String) : VerifiedRequestOutcome()
}

/**
 * Unified backend verification facade combining [RequestBindingVerifier], [PlayIntegrityVerifier],
 * [AndroidKeyAttestationVerifier], and [AppleAppAttestVerifier].
 */
public class AppArmorXRequestVerifier(
    private val bindingVerifier: RequestBindingVerifier = RequestBindingVerifier(),
    private val playIntegrityVerifier: PlayIntegrityVerifier? = null,
    private val androidKeyAttestationVerifier: AndroidKeyAttestationVerifier? = null,
    private val appleAppAttestVerifier: AppleAppAttestVerifier? = null,
    private val allowUnavailable: Boolean = false,
) {
    public suspend fun verifyRequest(
        method: String,
        canonicalPathWithQuery: String,
        bodyBytes: ByteArray,
        headers: Map<String, String>,
    ): VerifiedRequestOutcome {
        val bindingValidation = bindingVerifier.validate(
            method = method,
            canonicalPathWithQuery = canonicalPathWithQuery,
            bodyBytes = bodyBytes,
            headers = headers,
        )
        val binding = when (bindingValidation) {
            is RequestBindingValidation.Invalid -> return VerifiedRequestOutcome.Rejected(bindingValidation.reason)
            is RequestBindingValidation.Valid -> bindingValidation.binding
        }

        val platform = headers.headerIgnoreCase(AttestationHeaders.PLATFORM)
            ?: return VerifiedRequestOutcome.Rejected("missing-platform-header")
        val unavailableReason = headers.headerIgnoreCase("X-AppArmorX-Attest-Unavailable")
        val token = headers.headerIgnoreCase(AttestationHeaders.ATTEST)

        if (token.isNullOrBlank()) {
            return if (!unavailableReason.isNullOrBlank() && allowUnavailable) {
                VerifiedRequestOutcome.Unavailable(platform, unavailableReason, binding)
            } else {
                VerifiedRequestOutcome.Rejected(unavailableReason ?: "missing-attestation-payload")
            }
        }

        return when (platform) {
            AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY -> {
                val verifier = playIntegrityVerifier
                    ?: return VerifiedRequestOutcome.Rejected("play-integrity-verifier-not-configured")
                when (val res = verifier.verify(token, binding)) {
                    is PlayIntegrityOutcome.Verified -> VerifiedRequestOutcome.Verified(platform, binding)
                    is PlayIntegrityOutcome.Rejected -> VerifiedRequestOutcome.Rejected(res.reason)
                }
            }

            AttestationHeaders.PLATFORM_ANDROID_KEY_ATTEST -> {
                val verifier = androidKeyAttestationVerifier
                    ?: return VerifiedRequestOutcome.Rejected("android-key-attest-verifier-not-configured")
                when (val res = verifier.verifyEnvelope(token, binding)) {
                    is AndroidKeyAttestationOutcome.Verified -> VerifiedRequestOutcome.Verified(platform, binding)
                    is AndroidKeyAttestationOutcome.Rejected -> VerifiedRequestOutcome.Rejected(res.reason)
                }
            }

            AttestationHeaders.PLATFORM_IOS_APP_ATTEST -> {
                val verifier = appleAppAttestVerifier
                    ?: return VerifiedRequestOutcome.Rejected("apple-app-attest-verifier-not-configured")
                val keyId = headers.headerIgnoreCase(AttestationHeaders.KEY_ID)
                    ?: return VerifiedRequestOutcome.Rejected("missing-key-id")
                when (val res = verifier.verifyAssertion(keyId, token, binding)) {
                    is AppleAppAttestOutcome.VerifiedAssertion -> VerifiedRequestOutcome.Verified(platform, binding)
                    is AppleAppAttestOutcome.Rejected -> VerifiedRequestOutcome.Rejected(res.reason)
                    is AppleAppAttestOutcome.AttestedKey -> VerifiedRequestOutcome.Rejected("unexpected-outcome")
                }
            }

            else -> VerifiedRequestOutcome.Rejected("unsupported-platform:$platform")
        }
    }
}
