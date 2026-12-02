package com.apparmorx.pinning.ktor

import com.apparmorx.pinning.PinManifestStore
import com.apparmorx.policy.CryptoPrimitives
import com.apparmorx.policy.ManifestRejectReason
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.apparmorx.policy.SignedManifestVerifier
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.get
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

@OptIn(ExperimentalEncodingApi::class)
class AppArmorXPinningPluginTest {
    private val pinPrimary = Base64.encode(CryptoPrimitives.sha256("primary".encodeToByteArray()))
    private val pinBackup = Base64.encode(CryptoPrimitives.sha256("backup".encodeToByteArray()))

    private fun sampleManifest(sequence: Long): PinManifest = PinManifest(
        schemaVersion = 1,
        sequence = sequence,
        issuedAtEpochSec = 1_000L,
        expiresAtEpochSec = 5_000L,
        rules = listOf(PinRule("api.apparmorx.dev", listOf(pinPrimary, pinBackup))),
    )

    @Test
    fun refreshManifestRotatesValidSequenceAndRejectsRollbackOrEmptyUrl() = runTest {
        val mockVerifier = object : SignedManifestVerifier {
            override fun verifyPinManifest(
                signedEnvelopeBytes: ByteArray,
                ed25519PublicKeyDerBase64: String,
                minimumSequence: Long,
                nowEpochSec: Long,
                allowSinglePin: Boolean,
            ): ManifestVerificationResult<PinManifest> {
                return when (signedEnvelopeBytes.decodeToString()) {
                    "v2" -> ManifestVerificationResult.Verified(sampleManifest(2L))
                    "v1" -> ManifestVerificationResult.Rejected(ManifestRejectReason.ROLLBACK, "downgrade")
                    else -> ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SIGNATURE, "bad sig")
                }
            }
        }

        var responsePayload = "v2"
        val mockClient = HttpClient(
            MockEngine {
                respond(
                    content = responsePayload.encodeToByteArray(),
                    status = HttpStatusCode.OK,
                )
            },
        )
        val store = PinManifestStore(
            publicKeyDerBase64 = "test-pub",
            initialMinimumSequence = 1L,
            initialManifest = sampleManifest(1L),
            verifier = mockVerifier,
        )
        val updates = mutableListOf<ManifestVerificationResult<PinManifest>>()
        val noUrlHandle = PinnedHttpClientHandle(
            client = mockClient,
            store = store,
            config = AppArmorXPinningConfig().apply { remoteManifestUrl = "" },
        )
        assertNull(noUrlHandle.refreshManifest())

        val handle = PinnedHttpClientHandle(
            client = mockClient,
            store = store,
            config = AppArmorXPinningConfig().apply {
                remoteManifestUrl = "https://cdn.example.com/pins.signed"
                clockEpochSec = { 2_000L }
                onManifestUpdated = { updates += it }
            },
        )

        val updated = handle.refreshManifest()
        assertIs<ManifestVerificationResult.Verified<PinManifest>>(updated)
        assertEquals(2L, store.currentManifest()?.sequence)
        assertEquals(2L, store.minimumSequence())

        // Rollback attempt keeps v2 active
        responsePayload = "v1"
        val rejected = handle.refreshManifest()
        assertIs<ManifestVerificationResult.Rejected>(rejected)
        assertEquals(ManifestRejectReason.ROLLBACK, rejected.reason)
        assertEquals(2L, store.currentManifest()?.sequence)
        assertEquals(2, updates.size)
        mockClient.close()
    }

    @Test
    fun nearExpiryManifestAutoRefreshesWithoutRecursiveFetch() = runTest {
        val mockVerifier = object : SignedManifestVerifier {
            override fun verifyPinManifest(
                signedEnvelopeBytes: ByteArray,
                ed25519PublicKeyDerBase64: String,
                minimumSequence: Long,
                nowEpochSec: Long,
                allowSinglePin: Boolean,
            ): ManifestVerificationResult<PinManifest> {
                return if (signedEnvelopeBytes.decodeToString() == "v2") {
                    ManifestVerificationResult.Verified(sampleManifest(2L).copy(expiresAtEpochSec = 20_000L))
                } else {
                    ManifestVerificationResult.Rejected(ManifestRejectReason.INVALID_SIGNATURE, "bad")
                }
            }
        }
        val store = PinManifestStore(
            publicKeyDerBase64 = "test-pub",
            initialMinimumSequence = 1L,
            initialManifest = sampleManifest(1L).copy(expiresAtEpochSec = 5_000L),
            verifier = mockVerifier,
        )
        var refreshFetches = 0
        val updatedSignal = kotlinx.coroutines.CompletableDeferred<Unit>()
        val client = HttpClient(
            MockEngine { req ->
                if (req.url.toString() == "https://cdn.example.com/pins.signed") {
                    refreshFetches++
                    respond("v2".encodeToByteArray(), HttpStatusCode.OK)
                } else {
                    respond("ok".encodeToByteArray(), HttpStatusCode.OK)
                }
            },
        ) {
            install(AppArmorXPinning) {
                externalStore = store
                remoteManifestUrl = "https://cdn.example.com/pins.signed"
                autoRefreshBeforeExpirySec = 1_000L
                autoRefreshCooldownSec = 60L
                clockEpochSec = { 4_500L } // within 1,000s of 5,000L expiry
                onManifestUpdated = { updatedSignal.complete(Unit) }
            }
        }
        client.get("https://api.apparmorx.dev/v1/orders")
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            kotlinx.coroutines.withTimeout(5_000L) { updatedSignal.await() }
        }
        assertEquals(1, refreshFetches)
        assertEquals(2L, store.currentManifest()?.sequence)
        // Second call now sees expiresAt=20_000L, well beyond margin, so zero additional fetches
        client.get("https://api.apparmorx.dev/v1/orders")
        kotlinx.coroutines.yield()
        assertEquals(1, refreshFetches)
        client.close()
    }
}
