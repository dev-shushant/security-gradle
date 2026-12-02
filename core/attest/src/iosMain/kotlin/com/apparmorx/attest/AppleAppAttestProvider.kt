@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class, kotlin.io.encoding.ExperimentalEncodingApi::class)

package com.apparmorx.attest

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.CoreFoundation.CFDataCreate
import platform.CoreFoundation.CFDataGetBytePtr
import platform.CoreFoundation.CFDataGetLength
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.DeviceCheck.DCAppAttestService
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Foundation.NSDate
import platform.Foundation.NSString
import platform.Foundation.NSUserDefaults
import platform.Foundation.create
import platform.Foundation.timeIntervalSince1970
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.errSecSuccess
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrService
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecReturnData
import platform.Security.kSecValueData
import platform.posix.memcpy
import kotlin.coroutines.resume
import kotlin.io.encoding.Base64

public interface AppAttestKeyIdStore {
    public fun getKeyId(): String?
    public fun saveKeyId(keyId: String)
    public fun clear()
}

public class UserDefaultsAppAttestKeyIdStore(
    private val key: String = "com.apparmorx.attest.apple.keyId",
    private val defaults: NSUserDefaults = NSUserDefaults.standardUserDefaults,
) : AppAttestKeyIdStore {
    override fun getKeyId(): String? = defaults.stringForKey(key)

    override fun saveKeyId(keyId: String) {
        defaults.setObject(keyId, forKey = key)
    }

    override fun clear() {
        defaults.removeObjectForKey(key)
    }
}

/**
 * Keychain-backed [AppAttestKeyIdStore] using `kSecClassGenericPassword` with
 * `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and optional fallback to
 * [UserDefaultsAppAttestKeyIdStore] when unentitled environments return `-34018`.
 */
public class KeychainAppAttestKeyIdStore(
    private val service: String = "com.apparmorx.attest",
    private val account: String = "apple_app_attest_key_id",
    private val fallback: AppAttestKeyIdStore? = UserDefaultsAppAttestKeyIdStore(),
) : AppAttestKeyIdStore {
    override fun getKeyId(): String? = memScoped {
        val svcRef = CFBridgingRetain(NSString.create(string = service)) ?: return fallback?.getKeyId()
        val acctRef = CFBridgingRetain(NSString.create(string = account)) ?: run {
            CFRelease(svcRef)
            return fallback?.getKeyId()
        }
        val query = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            5,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        ) ?: run {
            CFRelease(acctRef)
            CFRelease(svcRef)
            return fallback?.getKeyId()
        }
        try {
            CFDictionaryAddValue(query, kSecClass, kSecClassGenericPassword)
            CFDictionaryAddValue(query, kSecAttrService, svcRef)
            CFDictionaryAddValue(query, kSecAttrAccount, acctRef)
            CFDictionaryAddValue(query, kSecReturnData, kCFBooleanTrue)
            val result = alloc<CFTypeRefVar>()
            val status = SecItemCopyMatching(query, result.ptr)
            if (status == errSecSuccess && result.value != null) {
                @Suppress("UNCHECKED_CAST")
                val dataRef = result.value as CFDataRef
                try {
                    val len = CFDataGetLength(dataRef).toInt()
                    val ptr = CFDataGetBytePtr(dataRef)
                    if (len > 0 && ptr != null) {
                        val bytes = ByteArray(len)
                        bytes.usePinned { pinned -> memcpy(pinned.addressOf(0), ptr, len.toULong()) }
                        return bytes.decodeToString()
                    }
                } finally {
                    CFRelease(dataRef)
                }
            }
            return fallback?.getKeyId()
        } finally {
            CFRelease(query)
            CFRelease(acctRef)
            CFRelease(svcRef)
        }
    }

    override fun saveKeyId(keyId: String) {
        val svcRef = CFBridgingRetain(NSString.create(string = service)) ?: run {
            fallback?.saveKeyId(keyId)
            return
        }
        val acctRef = CFBridgingRetain(NSString.create(string = account)) ?: run {
            CFRelease(svcRef)
            fallback?.saveKeyId(keyId)
            return
        }
        val bytes = keyId.encodeToByteArray()
        val valData = bytes.usePinned { pinned ->
            @Suppress("UNCHECKED_CAST")
            val ptr = pinned.addressOf(0) as kotlinx.cinterop.CPointer<kotlinx.cinterop.UByteVar>
            CFDataCreate(kCFAllocatorDefault, ptr, bytes.size.toLong())
        } ?: run {
            CFRelease(acctRef)
            CFRelease(svcRef)
            fallback?.saveKeyId(keyId)
            return
        }

        val query = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            6,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        )
        if (query == null) {
            CFRelease(valData)
            CFRelease(acctRef)
            CFRelease(svcRef)
            fallback?.saveKeyId(keyId)
            return
        }
        try {
            CFDictionaryAddValue(query, kSecClass, kSecClassGenericPassword)
            CFDictionaryAddValue(query, kSecAttrService, svcRef)
            CFDictionaryAddValue(query, kSecAttrAccount, acctRef)
            SecItemDelete(query)

            CFDictionaryAddValue(query, kSecValueData, valData)
            CFDictionaryAddValue(query, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)
            val status = SecItemAdd(query, null)
            if (status != errSecSuccess) {
                fallback?.saveKeyId(keyId)
            }
        } finally {
            CFRelease(query)
            CFRelease(valData)
            CFRelease(acctRef)
            CFRelease(svcRef)
        }
    }

    override fun clear() {
        val svcRef = CFBridgingRetain(NSString.create(string = service))
        val acctRef = CFBridgingRetain(NSString.create(string = account))
        val query = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            3,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        )
        try {
            if (svcRef != null && acctRef != null && query != null) {
                CFDictionaryAddValue(query, kSecClass, kSecClassGenericPassword)
                CFDictionaryAddValue(query, kSecAttrService, svcRef)
                CFDictionaryAddValue(query, kSecAttrAccount, acctRef)
                SecItemDelete(query)
            }
        } finally {
            query?.let { CFRelease(it) }
            acctRef?.let { CFRelease(it) }
            svcRef?.let { CFRelease(it) }
            fallback?.clear()
        }
    }
}

public interface AppAttestBackend {
    public val isSupported: Boolean
    public suspend fun generateKey(): Result<String>
    public suspend fun attestKey(keyId: String, clientDataHash: ByteArray): Result<ByteArray>
    public suspend fun generateAssertion(keyId: String, clientDataHash: ByteArray): Result<ByteArray>
}

public object DeviceCheckAppAttestBackend : AppAttestBackend {
    override val isSupported: Boolean
        get() = DCAppAttestService.sharedService.supported

    override suspend fun generateKey(): Result<String> = suspendCancellableCoroutine { cont ->
        val service = DCAppAttestService.sharedService
        if (!service.supported) {
            cont.resume(Result.failure(IllegalStateException("dcappattest-unsupported")))
            return@suspendCancellableCoroutine
        }
        service.generateKeyWithCompletionHandler { keyId, error ->
            if (!cont.isActive) return@generateKeyWithCompletionHandler
            when {
                error != null -> cont.resume(Result.failure(IllegalStateException(error.localizedDescription)))
                keyId.isNullOrBlank() -> cont.resume(Result.failure(IllegalStateException("empty-key-id")))
                else -> cont.resume(Result.success(keyId))
            }
        }
    }

    override suspend fun attestKey(keyId: String, clientDataHash: ByteArray): Result<ByteArray> =
        suspendCancellableCoroutine { cont ->
            val service = DCAppAttestService.sharedService
            if (!service.supported) {
                cont.resume(Result.failure(IllegalStateException("dcappattest-unsupported")))
                return@suspendCancellableCoroutine
            }
            service.attestKey(keyId, clientDataHash = clientDataHash.toNSData()) { attestationObj, error ->
                if (!cont.isActive) return@attestKey
                when {
                    error != null -> cont.resume(Result.failure(IllegalStateException(error.localizedDescription)))
                    attestationObj == null -> cont.resume(Result.failure(IllegalStateException("empty-attestation-object")))
                    else -> cont.resume(Result.success(attestationObj.toByteArray()))
                }
            }
        }

    override suspend fun generateAssertion(keyId: String, clientDataHash: ByteArray): Result<ByteArray> =
        suspendCancellableCoroutine { cont ->
            val service = DCAppAttestService.sharedService
            if (!service.supported) {
                cont.resume(Result.failure(IllegalStateException("dcappattest-unsupported")))
                return@suspendCancellableCoroutine
            }
            service.generateAssertion(keyId, clientDataHash = clientDataHash.toNSData()) { assertionObj, error ->
                if (!cont.isActive) return@generateAssertion
                when {
                    error != null -> cont.resume(Result.failure(IllegalStateException(error.localizedDescription)))
                    assertionObj == null -> cont.resume(Result.failure(IllegalStateException("empty-assertion-object")))
                    else -> cont.resume(Result.success(assertionObj.toByteArray()))
                }
            }
        }
}

/**
 * Apple `DCAppAttestService` request-bound assertion provider.
 *
 * Generates and stores a non-secret `keyId`, executes one-time initial key attestation against a
 * server-issued challenge via [bootstrapAttestKey], and produces CBOR assertion objects bound to
 * each HTTP request's `clientDataHash`.
 *
 * Returns [AttestationResult.Unavailable] on iOS Simulator or unsupported hardware; never fabricates
 * assertions.
 */
public class AppleAppAttestProvider(
    private val keyStore: AppAttestKeyIdStore = UserDefaultsAppAttestKeyIdStore(),
    private val backend: AppAttestBackend = DeviceCheckAppAttestBackend,
) : AttestationProvider {
    override val platformId: String = AttestationHeaders.PLATFORM_IOS_APP_ATTEST

    private val urlSafeNoPad = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

    public suspend fun getOrCreateKeyId(): Result<String> {
        if (!backend.isSupported) {
            return Result.failure(IllegalStateException("dcappattest-unsupported"))
        }
        val existing = keyStore.getKeyId()
        if (!existing.isNullOrBlank()) return Result.success(existing)
        val generated = backend.generateKey()
        generated.onSuccess { keyStore.saveKeyId(it) }
        return generated
    }

    /**
     * Performs one-time Apple App Attest key attestation over [challengeHash32Bytes] (typically
     * `sha256(serverChallenge)`), returning Base64URL-encoded CBOR attestation object alongside the
     * persisted `keyId`.
     */
    public suspend fun bootstrapAttestKey(challengeHash32Bytes: ByteArray): Result<Pair<String, String>> {
        if (!backend.isSupported) {
            return Result.failure(IllegalStateException("dcappattest-unsupported"))
        }
        require(challengeHash32Bytes.size == 32) { "App Attest clientDataHash must be 32 bytes" }
        val keyId = getOrCreateKeyId().getOrElse { return Result.failure(it) }
        return backend.attestKey(keyId, challengeHash32Bytes).map { attestationBytes ->
            keyId to urlSafeNoPad.encode(attestationBytes)
        }
    }

    override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult {
        if (!backend.isSupported) {
            return AttestationResult.Unavailable(
                platform = platformId,
                reason = "dcappattest-unsupported",
                binding = context,
            )
        }
        val keyId = getOrCreateKeyId().getOrElse { err ->
            return AttestationResult.Failure(
                platform = platformId,
                reason = err.message ?: "generate-key-failed",
                binding = context,
            )
        }
        return backend.generateAssertion(keyId, context.clientDataHash).fold(
            onSuccess = { assertionBytes ->
                AttestationResult.Success(
                    platform = platformId,
                    tokenOrAssertion = urlSafeNoPad.encode(assertionBytes),
                    keyId = keyId,
                    binding = context,
                )
            },
            onFailure = { err ->
                AttestationResult.Failure(
                    platform = platformId,
                    reason = err.message ?: "generate-assertion-failed",
                    binding = context,
                )
            },
        )
    }
}

private fun ByteArray.toNSData(): NSData {
    if (isEmpty()) return NSData()
    return usePinned { pinned ->
        NSData.create(bytes = pinned.addressOf(0), length = size.toULong())
    }
}

private fun NSData.toByteArray(): ByteArray {
    val len = length.toInt()
    if (len == 0) return ByteArray(0)
    val out = ByteArray(len)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), bytes, len.toULong())
    }
    return out
}

public actual fun currentEpochSeconds(): Long = NSDate().timeIntervalSince1970.toLong()
