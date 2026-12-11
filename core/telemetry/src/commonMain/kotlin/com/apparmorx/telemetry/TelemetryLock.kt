package com.apparmorx.telemetry

/** Shared telemetry signing and header constants compatible with `:verifier:jvm`. */
public object TelemetryHeaders {
    public const val TIMESTAMP: String = "X-AppArmorX-Timestamp"
    public const val SIGNATURE: String = "X-AppArmorX-Signature"

    /** Computes `sha256=<hex>` over exact UTF-8 [bodyBytes], matching `HmacTelemetryVerifier`. */
    public fun computeSignatureHeader(hmacKey: String, bodyBytes: ByteArray): String =
        "sha256=${HmacSha256.macHex(hmacKey.encodeToByteArray(), bodyBytes)}"
}

/** Platform mutual-exclusion lock guarding queue and dispatcher state across threads. */
public expect class TelemetryLock() {
    public fun <T> withLock(block: () -> T): T
}
