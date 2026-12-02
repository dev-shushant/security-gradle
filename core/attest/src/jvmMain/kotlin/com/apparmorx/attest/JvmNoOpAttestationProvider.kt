package com.apparmorx.attest

/**
 * Plain JVM fallback [AttestationProvider]. Desktop/server unit environments do not possess a mobile
 * hardware root of trust and always return [AttestationResult.Unavailable].
 */
public class JvmUnavailableAttestationProvider(
    override val platformId: String = "jvm_unavailable",
) : AttestationProvider {
    override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult =
        AttestationResult.Unavailable(
            platform = platformId,
            reason = "no-mobile-attestation-hardware-on-jvm",
            binding = context,
        )
}

public actual fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L
