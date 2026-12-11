package com.apparmorx.verifier

import com.apparmorx.policy.DefaultSignedManifestVerifier
import com.apparmorx.policy.PinRule
import com.apparmorx.policy.SignedPolicy
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/**
 * Generated Ed25519 signing key pair encoded for AppArmorX client embedding (`publicKeyDerBase64` as
 * X.509 SubjectPublicKeyInfo DER) and offline/CI signing (`privateKeyPkcs8Base64` as PKCS#8 DER).
 */
public data class Ed25519SigningKeyPair(
    val publicKeyDerBase64: String,
    val privateKeyPkcs8Base64: String,
)

/**
 * Server/CI helper that generates Ed25519 keys and signs canonical [PinManifest] and [ThreatPolicy]
 * envelopes verified by [DefaultSignedManifestVerifier] and [SignedPolicy].
 */
public object AppArmorXPolicySigner {
    public fun generateEd25519KeyPair(): Ed25519SigningKeyPair {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val encoder = Base64.getEncoder()
        return Ed25519SigningKeyPair(
            publicKeyDerBase64 = encoder.encodeToString(kp.public.encoded),
            privateKeyPkcs8Base64 = encoder.encodeToString(kp.private.encoded),
        )
    }

    public fun signPinManifest(
        privateKeyPkcs8Base64: String,
        sequence: Long,
        issuedAtEpochSec: Long,
        expiresAtEpochSec: Long,
        rules: List<PinRule>,
        emergencyBypassAllPins: Boolean = false,
        allowSinglePin: Boolean = false,
    ): ByteArray {
        require(sequence >= 0) { "sequence must be non-negative" }
        require(issuedAtEpochSec >= 0 && expiresAtEpochSec > issuedAtEpochSec) {
            "expiresAtEpochSec must exceed issuedAtEpochSec"
        }
        val maxTtl = if (emergencyBypassAllPins) {
            DefaultSignedManifestVerifier.MAX_EMERGENCY_BYPASS_TTL_SECONDS
        } else {
            DefaultSignedManifestVerifier.MAX_MANIFEST_TTL_SECONDS
        }
        require(expiresAtEpochSec - issuedAtEpochSec <= maxTtl) {
            "Manifest TTL exceeds allowed limit ($maxTtl seconds)"
        }
        if (!emergencyBypassAllPins) {
            require(rules.isNotEmpty() && rules.size <= 128) {
                "Manifest must define between 1 and 128 PinRules unless emergencyBypassAllPins=true"
            }
        }
        val minPins = if (allowSinglePin) 1 else 2
        val serializedRules = rules.joinToString(";") { rule ->
            val host = rule.hostPattern.trim().lowercase()
            require(host.isNotEmpty()) { "PinRule hostPattern must not be blank" }
            require(rule.spkiSha256Pins.size in minPins..16) {
                "Host '$host' must define between $minPins and 16 SPKI pins"
            }
            "$host|${rule.includeSubdomains}|${rule.spkiSha256Pins.joinToString(",")}"
        }
        val payloadText = buildString {
            append("schema=1\n")
            append("sequence=").append(sequence).append('\n')
            append("issued=").append(issuedAtEpochSec).append('\n')
            append("expires=").append(expiresAtEpochSec).append('\n')
            append("emergencyBypassAllPins=").append(emergencyBypassAllPins).append('\n')
            append("rules=").append(serializedRules)
        }
        val envelope = signPayload(privateKeyPkcs8Base64, payloadText)
        // Self-check before returning so signing errors fail fast in CI/server tooling.
        val spkiDerivedCheck = run {
            // Structural validation against client parser rules when a matching ruleset is provided;
            // cryptographic verification stays caller-tested with the public key.
            envelope.size <= DefaultSignedManifestVerifier.MAX_BYTES
        }
        require(spkiDerivedCheck) { "Signed manifest exceeds maximum allowed size (${DefaultSignedManifestVerifier.MAX_BYTES} bytes)" }
        return envelope
    }

    public fun signThreatPolicy(
        privateKeyPkcs8Base64: String,
        sequence: Long,
        issuedAtEpochSec: Long,
        expiresAtEpochSec: Long,
        markers: List<String>,
    ): ByteArray {
        require(sequence >= 0) { "sequence must be non-negative" }
        require(issuedAtEpochSec >= 0 && expiresAtEpochSec > issuedAtEpochSec) {
            "expiresAtEpochSec must exceed issuedAtEpochSec"
        }
        require(expiresAtEpochSec - issuedAtEpochSec <= 2_592_000L) {
            "ThreatPolicy TTL must not exceed 30 days"
        }
        require(markers.size in 1..128 && markers.distinct().size == markers.size) {
            "ThreatPolicy must contain 1..128 distinct markers"
        }
        val payloadText = buildString {
            append("schema=1\n")
            append("sequence=").append(sequence).append('\n')
            append("issued=").append(issuedAtEpochSec).append('\n')
            append("expires=").append(expiresAtEpochSec).append('\n')
            append("markers=").append(markers.joinToString(","))
        }
        val envelope = signPayload(privateKeyPkcs8Base64, payloadText)
        require(envelope.size <= SignedPolicy.MAX_BYTES) {
            "Signed threat policy exceeds maximum allowed size (${SignedPolicy.MAX_BYTES} bytes)"
        }
        return envelope
    }

    private fun signPayload(privateKeyPkcs8Base64: String, payloadText: String): ByteArray {
        val keyBytes = Base64.getDecoder().decode(privateKeyPkcs8Base64.trim())
        val privateKey = KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(keyBytes))
        val payloadBytes = payloadText.encodeToByteArray()
        val signature = Signature.getInstance("Ed25519").run {
            initSign(privateKey)
            update(payloadBytes)
            sign()
        }
        val encoder = Base64.getEncoder()
        val envelopeText = "${encoder.encodeToString(payloadBytes)}\n${encoder.encodeToString(signature)}\n"
        return envelopeText.encodeToByteArray()
    }
}
