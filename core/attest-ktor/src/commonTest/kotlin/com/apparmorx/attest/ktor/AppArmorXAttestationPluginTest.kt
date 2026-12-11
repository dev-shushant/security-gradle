package com.apparmorx.attest.ktor

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResilienceMode
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.CanonicalRequestBinding
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respondOk
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.encodedPath
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class AppArmorXAttestationPluginTest {
    @Test
    fun injectsRequestBoundHeadersOnlyOnMatchedRoutes() = runTest {
        var sawAuthHeaders = false
        var sawHealthHeaders = false
        val fakeProvider = object : AttestationProvider {
            override val platformId: String = AttestationHeaders.PLATFORM_IOS_APP_ATTEST
            override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult =
                AttestationResult.Success(
                    platform = platformId,
                    tokenOrAssertion = "assertion-cbor",
                    keyId = "kid-apple",
                    binding = context,
                )
        }

        val expectedHash = com.apparmorx.attest.RequestBinding.compute(
            method = "POST",
            canonicalPathWithQuery = "/v1/transfers",
            epochSeconds = 1_750_000_100L,
            nonceUuid = "fixed-nonce",
            bodyBytes = "{\"a\":1}".encodeToByteArray(),
        ).requestHashBase64Url

        val engine = MockEngine { req ->
            if (req.url.encodedPath == "/v1/transfers") {
                sawAuthHeaders = req.headers[AttestationHeaders.ATTEST] == "assertion-cbor" &&
                    req.headers[AttestationHeaders.KEY_ID] == "kid-apple" &&
                    req.headers[AttestationHeaders.NONCE] == "fixed-nonce" &&
                    req.headers[AttestationHeaders.TIMESTAMP] == "1750000100" &&
                    req.headers[AttestationHeaders.REQUEST_HASH] == expectedHash
            } else {
                sawHealthHeaders = req.headers[AttestationHeaders.ATTEST] != null
            }
            respondOk("ok")
        }

        val client = HttpClient(engine) {
            install(AppArmorXAttestation) {
                provider = fakeProvider
                routeMatcher = { it.url.encodedPath.startsWith("/v1/transfers") }
                clockEpochSec = { 1_750_000_100L }
                nonceSupplier = { "fixed-nonce" }
            }
        }

        client.post("https://api.example.com/v1/transfers") { setBody("{\"a\":1}") }
        client.get("https://api.example.com/health")

        assertEquals(true, sawAuthHeaders)
        assertEquals(false, sawHealthHeaders)
    }

    @Test
    fun unavailableAllowsBestEffortAndFailsClosedOnHighRisk() = runTest {
        val unavailableProvider = object : AttestationProvider {
            override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY
            override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult =
                AttestationResult.Unavailable(platformId, "gms-absent", context)
        }

        var recordedUnavailableHeader: String? = null
        val bestEffortClient = HttpClient(
            MockEngine { req ->
                recordedUnavailableHeader = req.headers["X-AppArmorX-Attest-Unavailable"]
                assertNull(req.headers[AttestationHeaders.ATTEST])
                respondOk("ok")
            },
        ) {
            install(AppArmorXAttestation) {
                provider = unavailableProvider
                resilienceMode = AttestationResilienceMode.BEST_EFFORT_WITH_UNAVAILABLE
                clockEpochSec = { 100L }
                nonceSupplier = { "n1" }
            }
        }
        bestEffortClient.get("https://api.example.com/v1/profile")
        assertEquals("gms-absent", recordedUnavailableHeader)

        val failClosedClient = HttpClient(MockEngine { respondOk("should-not-reach") }) {
            install(AppArmorXAttestation) {
                provider = unavailableProvider
                resilienceMode = AttestationResilienceMode.FAIL_CLOSED_ON_HIGH_RISK
                isHighRiskDevice = { true }
                clockEpochSec = { 100L }
                nonceSupplier = { "n2" }
            }
        }
        assertFailsWith<AttestationRequiredException> {
            failClosedClient.post("https://api.example.com/v1/transfer")
        }
    }
}
