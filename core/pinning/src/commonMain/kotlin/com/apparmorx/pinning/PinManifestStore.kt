package com.apparmorx.pinning

import com.apparmorx.policy.DefaultSignedManifestVerifier
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.SignedManifestVerifier
import kotlin.concurrent.Volatile

/**
 * Holds the active verified [PinManifest] and monotonic rollback floor [minimumSequence].
 * Never downgrades sequence or replaces a valid manifest with an invalid update.
 */
public class PinManifestStore(
    private val publicKeyDerBase64: String,
    initialMinimumSequence: Long = 0L,
    initialManifest: PinManifest? = null,
    private val verifier: SignedManifestVerifier = DefaultSignedManifestVerifier,
    private val allowSinglePin: Boolean = false,
    private val persistence: PinManifestPersistence? = null,
    initialNowEpochSec: Long = 0L,
) {
    @Volatile
    private var activeManifest: PinManifest? = initialManifest

    @Volatile
    private var floorSequence: Long = maxOf(initialMinimumSequence, initialManifest?.sequence ?: 0L)

    init {
        persistence?.read()?.let { saved ->
            if (saved.floorSequence > floorSequence) {
                floorSequence = saved.floorSequence
            }
            val savedBytes = saved.envelopeBytes
            if (savedBytes != null && publicKeyDerBase64.isNotBlank()) {
                val verified = verifier.verifyPinManifest(
                    signedEnvelopeBytes = savedBytes,
                    ed25519PublicKeyDerBase64 = publicKeyDerBase64,
                    minimumSequence = floorSequence,
                    nowEpochSec = initialNowEpochSec,
                    allowSinglePin = allowSinglePin,
                )
                if (verified is ManifestVerificationResult.Verified) {
                    val currentSeq = activeManifest?.sequence ?: -1L
                    if (verified.value.sequence >= currentSeq) {
                        activeManifest = verified.value
                    }
                    if (verified.value.sequence > floorSequence) {
                        floorSequence = verified.value.sequence
                    }
                }
            }
        }
    }

    public fun currentManifest(): PinManifest? = activeManifest

    public fun minimumSequence(): Long = floorSequence

    public fun applySignedManifest(
        signedEnvelopeBytes: ByteArray,
        nowEpochSec: Long,
    ): ManifestVerificationResult<PinManifest> {
        val result = verifier.verifyPinManifest(
            signedEnvelopeBytes = signedEnvelopeBytes,
            ed25519PublicKeyDerBase64 = publicKeyDerBase64,
            minimumSequence = floorSequence,
            nowEpochSec = nowEpochSec,
            allowSinglePin = allowSinglePin,
        )
        if (result is ManifestVerificationResult.Verified) {
            activeManifest = result.value
            if (result.value.sequence > floorSequence) {
                floorSequence = result.value.sequence
            }
            persistence?.write(
                PersistedPinManifest(
                    floorSequence = floorSequence,
                    envelopeBytes = signedEnvelopeBytes.copyOf(),
                ),
            )
        }
        return result
    }
}
