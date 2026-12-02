package com.apparmorx.policy

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * TLS SPKI pinning rule for a host or wildcard host pattern.
 *
 * Requires at least two distinct Base64 SHA-256 SPKI pins in production manifests to support
 * 47-day certificate rotations without locking out installed apps.
 */
public data class PinRule(
    val hostPattern: String,
    val spkiSha256Pins: List<String>,
    val includeSubdomains: Boolean = true,
)

/**
 * Cryptographically signed pin manifest for 47-day dynamic SPKI pin rotation and emergency rollback.
 */
public data class PinManifest(
    val schemaVersion: Int = 1,
    val sequence: Long,
    val issuedAtEpochSec: Long,
    val expiresAtEpochSec: Long,
    val emergencyBypassAllPins: Boolean = false,
    val rules: List<PinRule>,
    val sha256: String = "",
)

public enum class ManifestRejectReason {
    INVALID_ENVELOPE,
    INVALID_SIGNATURE,
    INVALID_SCHEMA,
    ROLLBACK,
    FUTURE_DATED,
    EXPIRED,
}

public sealed interface ManifestVerificationResult<out T> {
    public data class Verified<T>(val value: T) : ManifestVerificationResult<T>
    public data class Rejected(val reason: ManifestRejectReason, val message: String) : ManifestVerificationResult<Nothing>
}

public interface SignedManifestVerifier {
    /**
     * Verifies Ed25519 signature over exact canonical payload bytes and enforces [minimumSequence].
     * Never silently falls back to unsigned manifests.
     */
    public fun verifyPinManifest(
        signedEnvelopeBytes: ByteArray,
        ed25519PublicKeyDerBase64: String,
        minimumSequence: Long,
        nowEpochSec: Long,
        allowSinglePin: Boolean = false,
    ): ManifestVerificationResult<PinManifest>
}

@OptIn(ExperimentalEncodingApi::class)
public object DefaultSignedManifestVerifier : SignedManifestVerifier {
    public const val MAX_BYTES: Int = 65536
    public const val MAX_MANIFEST_TTL_SECONDS: Long = 7_776_000L // 90 days (covers 47-day certs + overlap)
    public const val MAX_EMERGENCY_BYPASS_TTL_SECONDS: Long = 604_800L // 7 days max for signed kill-switch

    private val HOST_PATTERN_REGEX: Regex = Regex("""^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$""")
    private val EXPECTED_FIELDS: Set<String> = setOf(
        "schema",
        "sequence",
        "issued",
        "expires",
        "emergencyBypassAllPins",
        "rules",
    )

    override fun verifyPinManifest(
        signedEnvelopeBytes: ByteArray,
        ed25519PublicKeyDerBase64: String,
        minimumSequence: Long,
        nowEpochSec: Long,
        allowSinglePin: Boolean,
    ): ManifestVerificationResult<PinManifest> {
        if (signedEnvelopeBytes.isEmpty() || signedEnvelopeBytes.size > MAX_BYTES) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_ENVELOPE, "Invalid manifest size")
        }
        if (minimumSequence < 0 || nowEpochSec < 0) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid trust constraints")
        }
        if (!signedEnvelopeBytes.all { it.toInt() in 10..126 }) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_ENVELOPE, "Manifest envelope must be ASCII")
        }

        val lines = signedEnvelopeBytes.decodeToString().trimEnd('\n').split('\n')
        if (lines.size != 2) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_ENVELOPE, "Expected payload and signature")
        }

        val payload = try {
            Base64.decode(lines[0])
        } catch (_: IllegalArgumentException) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_ENVELOPE, "Malformed base64 payload")
        }
        val signature = try {
            Base64.decode(lines[1])
        } catch (_: IllegalArgumentException) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_ENVELOPE, "Malformed base64 signature")
        }

        if (signature.size != 64 || !Ed25519Verifier.verifySpkiBase64(ed25519PublicKeyDerBase64, payload, signature)) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SIGNATURE, "Manifest signature verification failed")
        }

        if (!payload.all { it.toInt() == 10 || it.toInt() in 32..126 }) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Manifest payload must be ASCII")
        }

        val fields = linkedMapOf<String, String>()
        for (line in payload.decodeToString().trimEnd('\n').split('\n')) {
            val parts = line.split('=', limit = 2)
            if (parts.size != 2 || fields.put(parts[0], parts[1]) != null) {
                return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Malformed or duplicate field")
            }
        }
        if (fields.keys != EXPECTED_FIELDS) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Unsupported manifest fields")
        }
        if (fields.getValue("schema") != "1") {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Unsupported schema")
        }

        val sequence = fields.getValue("sequence").toLongOrNull()
            ?: return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid sequence")
        val issued = fields.getValue("issued").toLongOrNull()
            ?: return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid issued timestamp")
        val expires = fields.getValue("expires").toLongOrNull()
            ?: return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid expires timestamp")
        val emergencyBypass = when (fields.getValue("emergencyBypassAllPins")) {
            "true" -> true
            "false" -> false
            else -> return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid emergencyBypassAllPins")
        }

        if (sequence < minimumSequence) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.ROLLBACK, "Manifest rollback rejected")
        }
        if (issued < 0 || issued > nowEpochSec) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.FUTURE_DATED, "Manifest is future-dated")
        }
        val ttl = expires - issued
        val maxTtl = if (emergencyBypass) MAX_EMERGENCY_BYPASS_TTL_SECONDS else MAX_MANIFEST_TTL_SECONDS
        if (expires <= nowEpochSec || ttl !in 1..maxTtl) {
            return ManifestVerificationResult.Rejected(ManifestRejectReason.EXPIRED, "Manifest is expired or exceeds max TTL")
        }

        val rawRules = fields.getValue("rules").trim()
        val parsedRules = if (rawRules.isEmpty()) {
            if (!emergencyBypass) {
                return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Manifest requires at least one PinRule")
            }
            emptyList()
        } else {
            val minPins = if (allowSinglePin) 1 else 2
            val ruleStrings = rawRules.split(';')
            if (ruleStrings.size > 128) {
                return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Too many pin rules")
            }
            val rulesList = ArrayList<PinRule>(ruleStrings.size)
            val seenHosts = HashSet<String>(ruleStrings.size)
            for (ruleStr in ruleStrings) {
                val parts = ruleStr.split('|')
                if (parts.size != 3) {
                    return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Malformed PinRule entry")
                }
                val host = parts[0].lowercase()
                if (!HOST_PATTERN_REGEX.matches(host) || !seenHosts.add(host)) {
                    return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid or duplicate hostPattern: $host")
                }
                val includeSubdomains = when (parts[1]) {
                    "true" -> true
                    "false" -> false
                    else -> return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Invalid includeSubdomains")
                }
                val pins = parts[2].split(',').filter { it.isNotEmpty() }
                if (pins.size < minPins || pins.size > 16 || pins.distinct().size != pins.size) {
                    return ManifestVerificationResult.Rejected(
                        ManifestRejectReason.INVALID_SCHEMA,
                        "Host '$host' must define at least $minPins distinct SPKI SHA-256 pins",
                    )
                }
                for (pin in pins) {
                    val decoded = try {
                        Base64.decode(pin)
                    } catch (_: IllegalArgumentException) {
                        return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "Malformed Base64 SPKI pin")
                    }
                    if (decoded.size != 32) {
                        return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SCHEMA, "SPKI SHA-256 pin must decode to 32 bytes")
                    }
                }
                rulesList += PinRule(hostPattern = host, spkiSha256Pins = pins, includeSubdomains = includeSubdomains)
            }
            rulesList
        }

        return ManifestVerificationResult.Verified(
            PinManifest(
                schemaVersion = 1,
                sequence = sequence,
                issuedAtEpochSec = issued,
                expiresAtEpochSec = expires,
                emergencyBypassAllPins = emergencyBypass,
                rules = parsedRules,
                sha256 = CryptoPrimitives.sha256Hex(payload),
            ),
        )
    }
}
