package com.apparmorx.attest

import com.apparmorx.policy.CryptoPrimitives
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random

/** Controls HTTP request behavior when attestation is unavailable on a device (e.g. AOSP or Simulator). */
public enum class AttestationResilienceMode {
    /** Reject sensitive requests client-side if device/OS posture is degraded or attestation is required strictly. */
    FAIL_CLOSED_ON_HIGH_RISK,

    /** Attach `UNAVAILABLE` outcome cleanly and let the backend risk engine evaluate the request. */
    BEST_EFFORT_WITH_UNAVAILABLE,
}

public data class AttestationRequestContext(
    val method: String,
    val canonicalPathWithQuery: String,
    val bodyBytes: ByteArray = ByteArray(0),
    val epochSeconds: Long,
    val nonceUuid: String = AttestationNonceGenerator.randomUuidV4(),
) {
    public fun binding(): CanonicalRequestBinding = RequestBinding.compute(
        method = method,
        canonicalPathWithQuery = canonicalPathWithQuery,
        epochSeconds = epochSeconds,
        nonceUuid = nonceUuid,
        bodyBytes = bodyBytes,
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AttestationRequestContext) return false
        return method == other.method &&
            canonicalPathWithQuery == other.canonicalPathWithQuery &&
            bodyBytes.contentEquals(other.bodyBytes) &&
            epochSeconds == other.epochSeconds &&
            nonceUuid == other.nonceUuid
    }

    override fun hashCode(): Int {
        var result = method.hashCode()
        result = 31 * result + canonicalPathWithQuery.hashCode()
        result = 31 * result + bodyBytes.contentHashCode()
        result = 31 * result + epochSeconds.hashCode()
        result = 31 * result + nonceUuid.hashCode()
        return result
    }
}

public sealed class AttestationResult {
    public data class Success(
        val platform: String,
        val tokenOrAssertion: String,
        val keyId: String?,
        val binding: CanonicalRequestBinding,
    ) : AttestationResult() {
        public fun toHeaders(): Map<String, String> = buildMap {
            put(AttestationHeaders.PLATFORM, platform)
            put(AttestationHeaders.TIMESTAMP, binding.epochSeconds.toString())
            put(AttestationHeaders.NONCE, binding.nonceUuid)
            put(AttestationHeaders.REQUEST_HASH, binding.requestHashBase64Url)
            put(AttestationHeaders.ATTEST, tokenOrAssertion)
            if (!keyId.isNullOrBlank()) {
                put(AttestationHeaders.KEY_ID, keyId)
            }
        }
    }

    /** Hardware/vendor service absent or unsupported (for example de-Googled AOSP or iOS Simulator). Never faked. */
    public data class Unavailable(
        val platform: String,
        val reason: String,
        val binding: CanonicalRequestBinding,
    ) : AttestationResult()

    /** Attestation provider threw or rejected the request. */
    public data class Failure(
        val platform: String,
        val reason: String,
        val binding: CanonicalRequestBinding,
    ) : AttestationResult()
}

public interface AttestationProvider {
    public val platformId: String

    public suspend fun warmUp() {}

    public suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult
}

public object AttestationNonceGenerator {
    public fun randomUuidV4(): String {
        val bytes = Random.nextBytes(16)
        bytes[6] = ((bytes[6].toInt() and 0x0F) or 0x40).toByte()
        bytes[8] = ((bytes[8].toInt() and 0x3F) or 0x80).toByte()
        val hex = CryptoPrimitives.sha256Hex(bytes)
        // Use the raw UUID v4 bytes directly in RFC 4122 8-4-4-4-12 layout
        val chars = CharArray(36)
        val hexDigits = "0123456789abcdef"
        var out = 0
        for (i in 0 until 16) {
            if (i == 4 || i == 6 || i == 8 || i == 10) {
                chars[out++] = '-'
            }
            val b = bytes[i].toInt() and 0xFF
            chars[out++] = hexDigits[b ushr 4]
            chars[out++] = hexDigits[b and 0x0F]
        }
        return chars.concatToString().also { _ -> hex.length }
    }

    @OptIn(ExperimentalEncodingApi::class)
    public fun encodeBase64(bytes: ByteArray): String = Base64.encode(bytes)
}
