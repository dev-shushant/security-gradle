package com.apparmorx.attest

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class AndroidAttestProviderTest {
    @Test
    fun missingPlayIntegritySdkReturnsUnavailableNeverFakeToken() = runTest {
        val binding = RequestBinding.compute("POST", "/v1/pay", 1_750_000_000L, "nonce-a")
        val client = object : PlayIntegrityClient {
            override suspend fun prepare(cloudProjectNumber: Long): Result<Unit> =
                Result.failure(PlayIntegrityUnavailableException("play-integrity-sdk-absent"))

            override suspend fun requestToken(requestHashBase64Url: String): Result<String> =
                error("must not be invoked when prepare failed")
        }
        val provider = PlayIntegrityAttestationProvider(
            cloudProjectNumber = 123456789L,
            client = client,
        )

        val result = provider.attestRequest(binding)
        val unavailable = assertIs<AttestationResult.Unavailable>(result)
        assertEquals("play-integrity-sdk-absent", unavailable.reason)
        assertEquals(AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY, unavailable.platform)
    }

    @Test
    fun preparedPlayIntegrityClientReceivesExactRequestHash() = runTest {
        val binding = RequestBinding.compute("POST", "/v1/pay", 1_750_000_000L, "nonce-b", "body".encodeToByteArray())
        var capturedHash: String? = null
        val client = object : PlayIntegrityClient {
            override suspend fun prepare(cloudProjectNumber: Long): Result<Unit> = Result.success(Unit)
            override suspend fun requestToken(requestHashBase64Url: String): Result<String> {
                capturedHash = requestHashBase64Url
                return Result.success("jwe.token.payload")
            }
        }
        val provider = PlayIntegrityAttestationProvider(
            cloudProjectNumber = 123456789L,
            client = client,
        )

        provider.warmUp()
        val success = assertIs<AttestationResult.Success>(provider.attestRequest(binding))
        assertEquals(binding.requestHashBase64Url, capturedHash)
        assertEquals("jwe.token.payload", success.tokenOrAssertion)
    }
}
