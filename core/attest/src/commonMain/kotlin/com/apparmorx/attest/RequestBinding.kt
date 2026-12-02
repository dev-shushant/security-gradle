package com.apparmorx.attest

import com.apparmorx.policy.CryptoPrimitives
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Standardized AppArmorX request-binding HTTP headers enforced consistently across Android, iOS,
 * KMP, Flutter, React Native, and `:verifier:jvm`.
 */
public object AttestationHeaders {
    public const val PLATFORM: String = "X-AppArmorX-Platform"
    public const val TIMESTAMP: String = "X-AppArmorX-Timestamp"
    public const val NONCE: String = "X-AppArmorX-Nonce"
    public const val KEY_ID: String = "X-AppArmorX-KeyId"
    public const val ATTEST: String = "X-AppArmorX-Attest"
    public const val REQUEST_HASH: String = "X-AppArmorX-RequestHash"

    public const val PLATFORM_ANDROID_PLAY_INTEGRITY: String = "android_play_integrity"
    public const val PLATFORM_ANDROID_KEY_ATTEST: String = "android_key_attest"
    public const val PLATFORM_IOS_APP_ATTEST: String = "ios_app_attest"
}

/**
 * Deterministic request binding artifact shared between client attesters and `:verifier:jvm`.
 */
public data class CanonicalRequestBinding(
    val method: String,
    val canonicalPathWithQuery: String,
    val epochSeconds: Long,
    val nonceUuid: String,
    val bodySha256Hex: String,
    val canonicalString: String,
    val clientDataHash: ByteArray,
    val requestHashBase64Url: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CanonicalRequestBinding) return false
        return method == other.method &&
            canonicalPathWithQuery == other.canonicalPathWithQuery &&
            epochSeconds == other.epochSeconds &&
            nonceUuid == other.nonceUuid &&
            bodySha256Hex == other.bodySha256Hex &&
            canonicalString == other.canonicalString &&
            clientDataHash.contentEquals(other.clientDataHash) &&
            requestHashBase64Url == other.requestHashBase64Url
    }

    override fun hashCode(): Int {
        var result = method.hashCode()
        result = 31 * result + canonicalPathWithQuery.hashCode()
        result = 31 * result + epochSeconds.hashCode()
        result = 31 * result + nonceUuid.hashCode()
        result = 31 * result + bodySha256Hex.hashCode()
        result = 31 * result + canonicalString.hashCode()
        result = 31 * result + clientDataHash.contentHashCode()
        result = 31 * result + requestHashBase64Url.hashCode()
        return result
    }
}

public object RequestBinding {
    @OptIn(ExperimentalEncodingApi::class)
    private val URL_SAFE_NO_PAD = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

    /**
     * Computes the canonical AppArmorX request binding string and SHA-256 `clientDataHash`:
     * ```
     * "${method.uppercase()}\n${canonicalPathWithQuery}\n${epochSeconds}\n${nonceUuid}\n${sha256Hex(bodyBytes)}"
     * ```
     */
    @OptIn(ExperimentalEncodingApi::class)
    public fun compute(
        method: String,
        canonicalPathWithQuery: String,
        epochSeconds: Long,
        nonceUuid: String,
        bodyBytes: ByteArray = ByteArray(0),
    ): CanonicalRequestBinding {
        val normalizedMethod = method.trim().uppercase()
        require(normalizedMethod.isNotEmpty()) { "HTTP method must not be blank" }
        require(nonceUuid.isNotBlank()) { "Nonce must not be blank" }
        val normalizedPath = normalizePathWithQuery(canonicalPathWithQuery)
        val bodyHex = CryptoPrimitives.sha256Hex(bodyBytes)
        val canonicalString = "$normalizedMethod\n$normalizedPath\n$epochSeconds\n$nonceUuid\n$bodyHex"
        val digest = CryptoPrimitives.sha256(canonicalString.encodeToByteArray())
        val requestHash = URL_SAFE_NO_PAD.encode(digest)
        return CanonicalRequestBinding(
            method = normalizedMethod,
            canonicalPathWithQuery = normalizedPath,
            epochSeconds = epochSeconds,
            nonceUuid = nonceUuid,
            bodySha256Hex = bodyHex,
            canonicalString = canonicalString,
            clientDataHash = digest,
            requestHashBase64Url = requestHash,
        )
    }

    public fun normalizePathWithQuery(rawPathWithQuery: String): String {
        val trimmed = rawPathWithQuery.trim()
        if (trimmed.isEmpty()) return "/"
        return if (trimmed.startsWith('/')) trimmed else "/$trimmed"
    }
}

public expect fun currentEpochSeconds(): Long
