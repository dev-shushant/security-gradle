package com.apparmorx.policy

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class SignedPolicyAndPinManifestTest {
    // RFC 8032 TV1 keypair (test-only fixture; never used in production).
    private val testSeed = hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    private val testPublicKey = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    private val spkiPrefix = hexToBytes("302a300506032b6570032100")
    private val publicKeySpkiBase64 = Base64.encode(spkiPrefix + testPublicKey)

    private val otherSeed = hexToBytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    private val otherPublicKey = hexToBytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    private val otherPublicKeySpkiBase64 = Base64.encode(spkiPrefix + otherPublicKey)

    private val pinA = Base64.encode(CryptoPrimitives.sha256("primary-spki-2026".encodeToByteArray()))
    private val pinB = Base64.encode(CryptoPrimitives.sha256("backup-spki-2026".encodeToByteArray()))
    private val pinC = Base64.encode(CryptoPrimitives.sha256("rotated-spki-47d".encodeToByteArray()))

    private fun signEnvelope(payloadText: String, seed: ByteArray = testSeed): ByteArray {
        val payloadBytes = payloadText.encodeToByteArray()
        val sig = TestEd25519Signer.sign(seed, payloadBytes)
        return (Base64.encode(payloadBytes) + "\n" + Base64.encode(sig)).encodeToByteArray()
    }

    private fun threatPayload(sequence: Long = 7L, expires: Long = 2000L): String =
        "schema=1\nsequence=$sequence\nissued=1000\nexpires=$expires\nmarkers=frida-agent,libfrida-gadget,libxposed\n"

    private fun pinPayload(
        sequence: Long = 42L,
        issued: Long = 1_700_000_000L,
        expires: Long = 1_704_060_800L, // 47 days
        emergencyBypass: Boolean = false,
        rules: String = "api.example.com|true|$pinA,$pinB;*.payments.example.com|false|$pinB,$pinC",
    ): String = buildString {
        appendLine("schema=1")
        appendLine("sequence=$sequence")
        appendLine("issued=$issued")
        appendLine("expires=$expires")
        appendLine("emergencyBypassAllPins=$emergencyBypass")
        appendLine("rules=$rules")
    }

    @Test
    fun signedPolicyAcceptsAuthenticAndRejectsAbuse() {
        val verified = SignedPolicy.verify(signEnvelope(threatPayload()), publicKeySpkiBase64, 7L, 1500L)
        assertEquals(7L, verified.sequence)
        assertEquals(listOf("frida-agent", "libfrida-gadget", "libxposed"), verified.markers)
        assertEquals(64, verified.sha256.length)

        val tampered = signEnvelope(threatPayload()).also { it[5] = 'A'.code.toByte() }
        assertFailsWith<IllegalArgumentException> { SignedPolicy.verify(tampered, publicKeySpkiBase64, 0L, 1500L) }
        assertFailsWith<IllegalArgumentException> { SignedPolicy.verify(signEnvelope(threatPayload()), publicKeySpkiBase64, 0L, 2000L) }
        assertFailsWith<IllegalArgumentException> { SignedPolicy.verify(signEnvelope(threatPayload()), publicKeySpkiBase64, 8L, 1500L) }
        assertFailsWith<IllegalArgumentException> { SignedPolicy.verify(signEnvelope(threatPayload()), publicKeySpkiBase64, 0L, 999L) }
        assertFailsWith<IllegalArgumentException> {
            SignedPolicy.verify(signEnvelope(threatPayload() + "execute=command\n"), publicKeySpkiBase64, 0L, 1500L)
        }
        assertFailsWith<IllegalArgumentException> {
            SignedPolicy.verify(signEnvelope(threatPayload() + "sequence=8\n"), publicKeySpkiBase64, 0L, 1500L)
        }
        assertFailsWith<IllegalArgumentException> {
            SignedPolicy.verify(ByteArray(100_000), publicKeySpkiBase64, 0L, 1500L)
        }
        assertFailsWith<IllegalArgumentException> {
            SignedPolicy.verify(signEnvelope(threatPayload()), otherPublicKeySpkiBase64, 0L, 1500L)
        }
    }

    @Test
    fun pinManifestAcceptsValid47DayRotationAndBackupPins() {
        val now = 1_700_000_100L
        val result = DefaultSignedManifestVerifier.verifyPinManifest(
            signedEnvelopeBytes = signEnvelope(pinPayload()),
            ed25519PublicKeyDerBase64 = publicKeySpkiBase64,
            minimumSequence = 42L,
            nowEpochSec = now,
        )
        val verified = assertIs<ManifestVerificationResult.Verified<PinManifest>>(result).value
        assertEquals(42L, verified.sequence)
        assertFalse(verified.emergencyBypassAllPins)
        assertEquals(2, verified.rules.size)
        assertEquals("api.example.com", verified.rules[0].hostPattern)
        assertTrue(verified.rules[0].includeSubdomains)
        assertEquals(listOf(pinA, pinB), verified.rules[0].spkiSha256Pins)
        assertEquals("*.payments.example.com", verified.rules[1].hostPattern)
        assertFalse(verified.rules[1].includeSubdomains)
    }

    @Test
    fun pinManifestRejectsSinglePinRollbackExpiryTamperingAndLongKillSwitch() {
        val now = 1_700_000_100L

        // Single pin rejected by default
        val singlePin = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(rules = "api.example.com|true|$pinA")),
            publicKeySpkiBase64,
            42L,
            now,
        )
        assertEquals(ManifestRejectReason.INVALID_SCHEMA, assertIs<ManifestVerificationResult.Rejected>(singlePin).reason)

        // Duplicate pins counting as 2 rejected
        val dupPins = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(rules = "api.example.com|true|$pinA,$pinA")),
            publicKeySpkiBase64,
            42L,
            now,
        )
        assertEquals(ManifestRejectReason.INVALID_SCHEMA, assertIs<ManifestVerificationResult.Rejected>(dupPins).reason)

        // Rollback rejected
        val rollback = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(sequence = 41L)),
            publicKeySpkiBase64,
            42L,
            now,
        )
        assertEquals(ManifestRejectReason.ROLLBACK, assertIs<ManifestVerificationResult.Rejected>(rollback).reason)

        // Expired rejected
        val expired = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(expires = now)),
            publicKeySpkiBase64,
            42L,
            now,
        )
        assertEquals(ManifestRejectReason.EXPIRED, assertIs<ManifestVerificationResult.Rejected>(expired).reason)

        // Wrong signing key / tampered signature rejected
        val badSig = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(), seed = otherSeed),
            publicKeySpkiBase64,
            42L,
            now,
        )
        assertEquals(ManifestRejectReason.INVALID_SIGNATURE, assertIs<ManifestVerificationResult.Rejected>(badSig).reason)

        // Emergency bypass exceeding 7-day max TTL rejected
        val longBypass = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(issued = 1_700_000_000L, expires = 1_700_000_000L + 700_000L, emergencyBypass = true, rules = "")),
            publicKeySpkiBase64,
            42L,
            now,
        )
        assertEquals(ManifestRejectReason.EXPIRED, assertIs<ManifestVerificationResult.Rejected>(longBypass).reason)

        // Short-lived emergency bypass (<= 7 days) accepted cleanly
        val shortBypass = DefaultSignedManifestVerifier.verifyPinManifest(
            signEnvelope(pinPayload(issued = 1_700_000_000L, expires = 1_700_000_000L + 3600L, emergencyBypass = true, rules = "")),
            publicKeySpkiBase64,
            42L,
            now,
        )
        val verifiedBypass = assertIs<ManifestVerificationResult.Verified<PinManifest>>(shortBypass).value
        assertTrue(verifiedBypass.emergencyBypassAllPins)
        assertTrue(verifiedBypass.rules.isEmpty())
    }

    private fun hexToBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { i ->
        hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}
