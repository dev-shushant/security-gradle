package com.apparmorx.pinning

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Cold-start persisted pin manifest state holding the monotonic rollback floor and last verified
 * signed envelope bytes. Envelopes are always re-verified on load before activation.
 */
public data class PersistedPinManifest(
    val floorSequence: Long,
    val envelopeBytes: ByteArray?,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PersistedPinManifest) return false
        if (floorSequence != other.floorSequence) return false
        return when {
            envelopeBytes == null && other.envelopeBytes == null -> true
            envelopeBytes != null && other.envelopeBytes != null -> envelopeBytes.contentEquals(other.envelopeBytes)
            else -> false
        }
    }

    override fun hashCode(): Int {
        var result = floorSequence.hashCode()
        result = 31 * result + (envelopeBytes?.contentHashCode() ?: 0)
        return result
    }
}

public interface PinManifestPersistence {
    public fun read(): PersistedPinManifest?
    public fun write(state: PersistedPinManifest)
    public fun clear()
}

public class InMemoryPinManifestPersistence : PinManifestPersistence {
    private var snapshot: PersistedPinManifest? = null

    override fun read(): PersistedPinManifest? = snapshot

    override fun write(state: PersistedPinManifest) {
        snapshot = PersistedPinManifest(state.floorSequence, state.envelopeBytes?.copyOf())
    }

    override fun clear() {
        snapshot = null
    }
}

@OptIn(ExperimentalEncodingApi::class)
internal object PinManifestPersistenceCodec {
    private const val MAGIC = "AAXM1"

    fun encode(state: PersistedPinManifest): String {
        val b64 = state.envelopeBytes?.let { Base64.encode(it) } ?: ""
        return "$MAGIC\n${state.floorSequence}\n$b64"
    }

    fun decode(raw: String): PersistedPinManifest? {
        val lines = raw.split('\n')
        if (lines.size < 2 || lines[0].trim() != MAGIC) return null
        val seq = lines[1].trim().toLongOrNull() ?: return null
        if (seq < 0L) return null
        val b64 = lines.getOrNull(2)?.trim().orEmpty()
        val bytes = if (b64.isEmpty()) {
            null
        } else {
            try {
                Base64.decode(b64)
            } catch (_: IllegalArgumentException) {
                return null
            }
        }
        return PersistedPinManifest(floorSequence = seq, envelopeBytes = bytes)
    }
}
