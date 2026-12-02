package com.apparmorx.attest

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class IosAttestProviderTest {
    @Test
    fun simulatorDeviceCheckReturnsUnavailableNeverFakeAssertion() = runTest {
        val binding = RequestBinding.compute("POST", "/v1/checkout", 1_750_000_000L, "nonce-ios-1")
        val provider = AppleAppAttestProvider(backend = DeviceCheckAppAttestBackend)

        // DCAppAttestService.sharedService.supported is false on iOS Simulator
        if (!DeviceCheckAppAttestBackend.isSupported) {
            val res = assertIs<AttestationResult.Unavailable>(provider.attestRequest(binding))
            assertEquals(AttestationHeaders.PLATFORM_IOS_APP_ATTEST, res.platform)
            assertEquals("dcappattest-unsupported", res.reason)
        }
    }

    @Test
    fun appAttestCachesKeyIdAndBindsAssertionToClientDataHash() = runTest {
        val memoryStore = object : AppAttestKeyIdStore {
            var stored: String? = null
            override fun getKeyId(): String? = stored
            override fun saveKeyId(keyId: String) {
                stored = keyId
            }
            override fun clear() {
                stored = null
            }
        }
        var keyGenCount = 0
        var lastClientDataHash: ByteArray? = null
        val backend = object : AppAttestBackend {
            override val isSupported: Boolean = true
            override suspend fun generateKey(): Result<String> {
                keyGenCount++
                return Result.success("apple-key-id-1")
            }

            override suspend fun attestKey(keyId: String, clientDataHash: ByteArray): Result<ByteArray> =
                Result.success(byteArrayOf(1, 2, 3, 4))

            override suspend fun generateAssertion(keyId: String, clientDataHash: ByteArray): Result<ByteArray> {
                lastClientDataHash = clientDataHash
                return Result.success(byteArrayOf(0xAA.toByte(), 0xBB.toByte()))
            }
        }

        val provider = AppleAppAttestProvider(keyStore = memoryStore, backend = backend)
        val bootstrap = provider.bootstrapAttestKey(ByteArray(32) { 7 }).getOrThrow()
        assertEquals("apple-key-id-1", bootstrap.first)
        assertEquals(1, keyGenCount)

        val binding = RequestBinding.compute("POST", "/v1/checkout", 1_750_000_010L, "nonce-ios-2", "ok".encodeToByteArray())
        val res = assertIs<AttestationResult.Success>(provider.attestRequest(binding))
        assertEquals(1, keyGenCount) // cached key reused
        assertEquals("apple-key-id-1", res.keyId)
        assertTrue(lastClientDataHash.contentEquals(binding.clientDataHash))
    }

    @Test
    fun keychainKeyIdStorePersistsReadsAndClearsSafely() {
        val store = KeychainAppAttestKeyIdStore(
            service = "com.apparmorx.attest.test",
            account = "key-id-test",
        )
        store.clear()
        assertEquals(null, store.getKeyId())
        store.saveKeyId("app-attest-key-42")
        assertEquals("app-attest-key-42", store.getKeyId())
        store.clear()
        assertEquals(null, store.getKeyId())
    }
}
