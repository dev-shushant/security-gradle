package com.apparmorx.pinning

import com.apparmorx.policy.CryptoPrimitives
import com.apparmorx.policy.ManifestRejectReason
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.apparmorx.policy.SignedManifestVerifier
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class PinEvaluatorAndManifestStoreTest {
    private val pinPrimary = Base64.encode(CryptoPrimitives.sha256("primary-key".encodeToByteArray()))
    private val pinBackup = Base64.encode(CryptoPrimitives.sha256("backup-key".encodeToByteArray()))
    private val pinAttacker = Base64.encode(CryptoPrimitives.sha256("attacker-key".encodeToByteArray()))

    private fun manifest(
        sequence: Long = 10L,
        expires: Long = 2_000L,
        emergencyBypass: Boolean = false,
        rules: List<PinRule> = listOf(
            PinRule("api.example.com", listOf(pinPrimary, pinBackup), includeSubdomains = true),
            PinRule("*.payments.example.com", listOf(pinPrimary, pinBackup), includeSubdomains = false),
            PinRule("exact.example.com", listOf(pinPrimary, pinBackup), includeSubdomains = false),
        ),
    ): PinManifest = PinManifest(
        schemaVersion = 1,
        sequence = sequence,
        issuedAtEpochSec = 1_000L,
        expiresAtEpochSec = expires,
        emergencyBypassAllPins = emergencyBypass,
        rules = rules,
    )

    @Test
    fun matchesPrimaryBackupSubdomainAndWildcardRulesCorrectly() {
        val m = manifest()
        val matchLeaf = PinEvaluator.evaluate("api.example.com", listOf(pinPrimary), m, 1_500L, PinFailureMode.FAIL_CLOSED)
        assertIs<PinEvaluationResult.Matched>(matchLeaf)

        val matchRotatedBackup = PinEvaluator.evaluate("v2.api.example.com", listOf(pinBackup), m, 1_500L, PinFailureMode.FAIL_CLOSED)
        assertIs<PinEvaluationResult.Matched>(matchRotatedBackup)

        // Subdomain suffix attack ("badapi.example.com") must NOT match "api.example.com"
        val suffixAttack = PinEvaluator.evaluate("badapi.example.com", listOf(pinAttacker), m, 1_500L, PinFailureMode.FAIL_CLOSED)
        assertIs<PinEvaluationResult.UnpinnedHost>(suffixAttack)

        // Wildcard matches single label only
        assertIs<PinEvaluationResult.Matched>(
            PinEvaluator.evaluate("checkout.payments.example.com", listOf(pinPrimary), m, 1_500L, PinFailureMode.FAIL_CLOSED),
        )
        assertIs<PinEvaluationResult.UnpinnedHost>(
            PinEvaluator.evaluate("payments.example.com", listOf(pinAttacker), m, 1_500L, PinFailureMode.FAIL_CLOSED),
        )
        assertIs<PinEvaluationResult.UnpinnedHost>(
            PinEvaluator.evaluate("a.b.payments.example.com", listOf(pinAttacker), m, 1_500L, PinFailureMode.FAIL_CLOSED),
        )

        // Exact rule with includeSubdomains=false does not match subdomain
        assertIs<PinEvaluationResult.UnpinnedHost>(
            PinEvaluator.evaluate("sub.exact.example.com", listOf(pinAttacker), m, 1_500L, PinFailureMode.FAIL_CLOSED),
        )
    }

    @Test
    fun enforcesFailClosedVsReportOnlyAndHandlesExpiryAndBypass() {
        val m = manifest()
        val failClosed = PinEvaluator.evaluate("api.example.com", listOf(pinAttacker), m, 1_500L, PinFailureMode.FAIL_CLOSED)
        val mismatchClosed = assertIs<PinEvaluationResult.Mismatch>(failClosed)
        assertTrue(mismatchClosed.enforced)

        val reportOnly = PinEvaluator.evaluate("api.example.com", listOf(pinAttacker), m, 1_500L, PinFailureMode.REPORT_ONLY)
        val mismatchReport = assertIs<PinEvaluationResult.Mismatch>(reportOnly)
        assertFalse(mismatchReport.enforced)

        val expired = PinEvaluator.evaluate("api.example.com", listOf(pinPrimary), m, 2_000L, PinFailureMode.FAIL_CLOSED)
        assertTrue(assertIs<PinEvaluationResult.ManifestExpired>(expired).enforced)

        val bypassManifest = manifest(emergencyBypass = true, rules = emptyList())
        assertIs<PinEvaluationResult.BypassedEmergency>(
            PinEvaluator.evaluate("api.example.com", listOf(pinAttacker), bypassManifest, 1_500L, PinFailureMode.FAIL_CLOSED),
        )
    }

    @Test
    fun spkiExtractorRejectsMalformedDerCleanly() {
        assertNull(SpkiExtractor.extractSpkiDer(ByteArray(0)))
        assertNull(SpkiExtractor.extractSpkiDer(byteArrayOf(0x30, 0x05, 0x01, 0x02)))
        assertNull(SpkiExtractor.spkiSha256Base64(byteArrayOf(0x00, 0x01, 0x02)))
    }

    @Test
    fun manifestStoreAdvancesFloorAndRetainsValidManifestOnRejectedUpdate() {
        val initial = manifest(sequence = 10L)
        val rotated = manifest(sequence = 11L)
        val verifier = object : SignedManifestVerifier {
            override fun verifyPinManifest(
                signedEnvelopeBytes: ByteArray,
                ed25519PublicKeyDerBase64: String,
                minimumSequence: Long,
                nowEpochSec: Long,
                allowSinglePin: Boolean,
            ): ManifestVerificationResult<PinManifest> {
                val cmd = signedEnvelopeBytes.decodeToString()
                return when (cmd) {
                    "init" -> ManifestVerificationResult.Verified(initial)
                    "rotate" -> if (minimumSequence <= 11L) {
                        ManifestVerificationResult.Verified(rotated)
                    } else {
                        ManifestVerificationResult.Rejected(ManifestRejectReason.ROLLBACK, "rollback")
                    }
                    else -> ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SIGNATURE, "bad sig")
                }
            }
        }
        val store = PinManifestStore(
            publicKeyDerBase64 = "unused-in-mock",
            initialMinimumSequence = 10L,
            verifier = verifier,
        )
        assertIs<ManifestVerificationResult.Verified<PinManifest>>(
            store.applySignedManifest("init".encodeToByteArray(), nowEpochSec = 1_500L),
        )
        assertEquals(10L, store.currentManifest()?.sequence)
        assertEquals(10L, store.minimumSequence())

        // Bad update must NOT clobber current valid manifest
        assertIs<ManifestVerificationResult.Rejected>(
            store.applySignedManifest("tampered".encodeToByteArray(), nowEpochSec = 1_500L),
        )
        assertEquals(10L, store.currentManifest()?.sequence)

        // Valid rotation advances minimumSequence floor
        assertIs<ManifestVerificationResult.Verified<PinManifest>>(
            store.applySignedManifest("rotate".encodeToByteArray(), nowEpochSec = 1_500L),
        )
        assertEquals(11L, store.currentManifest()?.sequence)
        assertEquals(11L, store.minimumSequence())
    }

    @Test
    fun persistedManifestSurvivesColdRestartAndEnforcesRollbackFloorAndRejectsTamperedCache() {
        val persistence = InMemoryPinManifestPersistence()
        val m10 = manifest(sequence = 10L)
        val m12 = manifest(sequence = 12L)
        val verifier = object : SignedManifestVerifier {
            override fun verifyPinManifest(
                signedEnvelopeBytes: ByteArray,
                ed25519PublicKeyDerBase64: String,
                minimumSequence: Long,
                nowEpochSec: Long,
                allowSinglePin: Boolean,
            ): ManifestVerificationResult<PinManifest> {
                val parsed = when (signedEnvelopeBytes.decodeToString()) {
                    "env-10" -> m10
                    "env-12" -> m12
                    else -> return ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SIGNATURE, "bad")
                }
                if (parsed.sequence < minimumSequence) {
                    return ManifestVerificationResult.Rejected(ManifestRejectReason.ROLLBACK, "rollback")
                }
                return ManifestVerificationResult.Verified(parsed)
            }
        }

        val firstLaunchStore = PinManifestStore(
            publicKeyDerBase64 = "test-ed25519-key",
            persistence = persistence,
            verifier = verifier,
            initialNowEpochSec = 1_500L,
        )
        assertIs<ManifestVerificationResult.Verified<PinManifest>>(
            firstLaunchStore.applySignedManifest("env-12".encodeToByteArray(), nowEpochSec = 1_500L),
        )
        assertEquals(12L, persistence.read()?.floorSequence)

        // Second launch recovers sequence=12 manifest automatically and blocks downgrade to env-10
        val secondLaunchStore = PinManifestStore(
            publicKeyDerBase64 = "test-ed25519-key",
            persistence = persistence,
            verifier = verifier,
            initialNowEpochSec = 1_500L,
        )
        assertEquals(12L, secondLaunchStore.currentManifest()?.sequence)
        assertEquals(12L, secondLaunchStore.minimumSequence())
        assertIs<ManifestVerificationResult.Rejected>(
            secondLaunchStore.applySignedManifest("env-10".encodeToByteArray(), nowEpochSec = 1_500L),
        )

        // Tampered envelope on disk must NOT activate an unverified manifest, while keeping saved floor
        persistence.write(PersistedPinManifest(floorSequence = 15L, envelopeBytes = "tampered".encodeToByteArray()))
        val thirdLaunchStore = PinManifestStore(
            publicKeyDerBase64 = "test-ed25519-key",
            persistence = persistence,
            verifier = verifier,
            initialNowEpochSec = 1_500L,
        )
        assertNull(thirdLaunchStore.currentManifest())
        assertEquals(15L, thirdLaunchStore.minimumSequence())
    }
}
