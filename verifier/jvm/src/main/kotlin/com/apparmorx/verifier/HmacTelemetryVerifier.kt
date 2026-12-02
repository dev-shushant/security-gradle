package com.apparmorx.verifier

import com.apparmorx.telemetry.HmacSha256
import java.security.MessageDigest

/**
 * Verifies `X-AppArmorX-Signature` telemetry payloads signed on mobile clients via [HmacSha256].
 */
public object HmacTelemetryVerifier {
    public const val SIGNATURE_HEADER: String = "X-AppArmorX-Signature"

    public fun verifySignature(
        secret: String,
        bodyBytes: ByteArray,
        signatureHeader: String?,
    ): Boolean {
        if (secret.isEmpty() || signatureHeader.isNullOrBlank()) return false
        val expectedHex = HmacSha256.macHex(secret.encodeToByteArray(), bodyBytes)
        val providedHex = signatureHeader.removePrefix("sha256=").trim().lowercase()
        return MessageDigest.isEqual(
            expectedHex.encodeToByteArray(),
            providedHex.encodeToByteArray(),
        )
    }
}
