package com.apparmorx.verifier

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.CanonicalRequestBinding
import com.apparmorx.attest.RequestBinding
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.abs

public interface NonceReplayCache {
    /** Marks [nonce] as consumed for [ttlSeconds]. Returns `true` if fresh, `false` on replay. */
    public suspend fun markIfUnused(nonce: String, ttlSeconds: Long): Boolean
}

public class InMemoryNonceReplayCache(
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val maxEntries: Int = 100_000,
) : NonceReplayCache {
    private val seen = ConcurrentHashMap<String, Long>()

    override suspend fun markIfUnused(nonce: String, ttlSeconds: Long): Boolean {
        val now = clockEpochSec()
        if (seen.size >= maxEntries) {
            pruneExpired(now)
        }
        val expiresAt = now + ttlSeconds
        while (true) {
            val prev = seen.putIfAbsent(nonce, expiresAt)
            if (prev == null) return true
            if (prev < now) {
                if (seen.replace(nonce, prev, expiresAt)) return true
            } else {
                return false
            }
        }
    }

    private fun pruneExpired(now: Long) {
        val iterator = seen.entries.iterator()
        while (iterator.hasNext()) {
            if (iterator.next().value < now) {
                iterator.remove()
            }
        }
    }
}

public sealed class RequestBindingValidation {
    public data class Valid(val binding: CanonicalRequestBinding) : RequestBindingValidation()
    public data class Invalid(val reason: String) : RequestBindingValidation()
}

/**
 * Validates standardized `X-AppArmorX-*` timestamp replay window, nonce uniqueness, and canonical
 * SHA-256 `requestHash` equality against the server-observed HTTP request.
 */
public class RequestBindingVerifier(
    private val replayCache: NonceReplayCache = InMemoryNonceReplayCache(),
    private val allowedSkewSeconds: Long = 300L,
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
) {
    public suspend fun validate(
        method: String,
        canonicalPathWithQuery: String,
        bodyBytes: ByteArray,
        headers: Map<String, String>,
    ): RequestBindingValidation {
        val timestampRaw = headers.headerIgnoreCase(AttestationHeaders.TIMESTAMP)
            ?: return RequestBindingValidation.Invalid("missing-timestamp")
        val epochSeconds = timestampRaw.toLongOrNull()
            ?: return RequestBindingValidation.Invalid("invalid-timestamp")
        val now = clockEpochSec()
        if (abs(now - epochSeconds) > allowedSkewSeconds) {
            return RequestBindingValidation.Invalid("timestamp-outside-replay-window")
        }

        val nonce = headers.headerIgnoreCase(AttestationHeaders.NONCE)?.takeIf { it.isNotBlank() }
            ?: return RequestBindingValidation.Invalid("missing-nonce")
        if (!replayCache.markIfUnused(nonce, allowedSkewSeconds * 2)) {
            return RequestBindingValidation.Invalid("replayed-nonce")
        }

        val computed = RequestBinding.compute(
            method = method,
            canonicalPathWithQuery = canonicalPathWithQuery,
            epochSeconds = epochSeconds,
            nonceUuid = nonce,
            bodyBytes = bodyBytes,
        )

        val claimedHash = headers.headerIgnoreCase(AttestationHeaders.REQUEST_HASH)
        if (!claimedHash.isNullOrBlank() &&
            !MessageDigest.isEqual(
                claimedHash.encodeToByteArray(),
                computed.requestHashBase64Url.encodeToByteArray(),
            )
        ) {
            return RequestBindingValidation.Invalid("request-hash-mismatch")
        }

        return RequestBindingValidation.Valid(computed)
    }
}

internal fun Map<String, String>.headerIgnoreCase(name: String): String? =
    entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
