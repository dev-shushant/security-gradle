package com.apparmorx.attest

import com.apparmorx.policy.CryptoPrimitives
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class RequestBindingAndAttestTest {
    @OptIn(ExperimentalEncodingApi::class)
    @Test
    fun canonicalBindingMatchesSpecFormulaDeterministically() {
        val body = "{\"amount\":500}".encodeToByteArray()
        val binding = RequestBinding.compute(
            method = "post",
            canonicalPathWithQuery = "/v1/transfers?dryRun=false",
            epochSeconds = 1_750_000_000L,
            nonceUuid = "11111111-2222-4333-8444-555555555555",
            bodyBytes = body,
        )

        val expectedBodyHex = CryptoPrimitives.sha256Hex(body)
        val expectedCanonical = "POST\n/v1/transfers?dryRun=false\n1750000000\n11111111-2222-4333-8444-555555555555\n$expectedBodyHex"
        assertEquals(expectedCanonical, binding.canonicalString)
        val expectedHash = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
            .encode(CryptoPrimitives.sha256(expectedCanonical.encodeToByteArray()))
        assertEquals(expectedHash, binding.requestHashBase64Url)
    }

    @Test
    fun successHeadersContainStandardizedBindingFields() {
        val binding = RequestBinding.compute("GET", "/v1/me", 1_750_000_123L, "nonce-123")
        val headers = AttestationResult.Success(
            platform = AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY,
            tokenOrAssertion = "signed-token",
            keyId = "kid-1",
            binding = binding,
        ).toHeaders()

        assertEquals(AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY, headers[AttestationHeaders.PLATFORM])
        assertEquals("1750000123", headers[AttestationHeaders.TIMESTAMP])
        assertEquals("nonce-123", headers[AttestationHeaders.NONCE])
        assertEquals(binding.requestHashBase64Url, headers[AttestationHeaders.REQUEST_HASH])
        assertEquals("signed-token", headers[AttestationHeaders.ATTEST])
        assertEquals("kid-1", headers[AttestationHeaders.KEY_ID])
    }

    @Test
    fun blankMethodOrNonceFailsExplicitly() {
        assertFailsWith<IllegalArgumentException> {
            RequestBinding.compute(" ", "/v1/me", 10L, "nonce-1")
        }
        assertFailsWith<IllegalArgumentException> {
            RequestBinding.compute("GET", "/v1/me", 10L, " ")
        }
        val uuid = AttestationNonceGenerator.randomUuidV4()
        assertTrue(Regex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").matches(uuid))
    }
}
