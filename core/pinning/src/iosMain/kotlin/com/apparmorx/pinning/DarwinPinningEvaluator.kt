package com.apparmorx.pinning

import com.apparmorx.policy.PinManifest
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreFoundation.CFArrayGetCount
import platform.CoreFoundation.CFArrayGetValueAtIndex
import platform.CoreFoundation.CFDataGetBytePtr
import platform.CoreFoundation.CFDataGetLength
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSDate
import platform.Foundation.NSString
import platform.Foundation.NSURLAuthenticationChallenge
import platform.Foundation.NSURLAuthenticationMethodClientCertificate
import platform.Foundation.NSURLAuthenticationMethodServerTrust
import platform.Foundation.NSURLCredential
import platform.Foundation.NSURLCredentialPersistence
import platform.Foundation.NSURLSessionAuthChallengeCancelAuthenticationChallenge
import platform.Foundation.NSURLSessionAuthChallengeDisposition
import platform.Foundation.NSURLSessionAuthChallengePerformDefaultHandling
import platform.Foundation.NSURLSessionAuthChallengeUseCredential
import platform.Foundation.create
import platform.Foundation.credentialForTrust
import platform.Foundation.credentialWithIdentity
import platform.Foundation.serverTrust
import platform.Foundation.timeIntervalSince1970
import platform.Security.SecCertificateCopyData
import platform.Security.SecCertificateRef
import platform.Security.SecIdentityRef
import platform.Security.SecItemCopyMatching
import platform.Security.SecTrustCopyCertificateChain
import platform.Security.SecTrustEvaluateWithError
import platform.Security.SecTrustRef
import platform.Security.errSecSuccess
import platform.Security.kSecAttrLabel
import platform.Security.kSecClass
import platform.Security.kSecClassIdentity
import platform.Security.kSecReturnRef
import platform.posix.memcpy

/**
 * iOS `NSURLSession` server-trust pinning and mTLS client-identity evaluator using Apple Security
 * framework + pure-Kotlin ASN.1 DER SPKI extraction so pinned SHA-256 hashes match Android/JVM
 * identically.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
public object DarwinPinningEvaluator {
    public data class ChallengeDecision(
        val disposition: NSURLSessionAuthChallengeDisposition,
        val credential: NSURLCredential?,
        val evaluation: PinEvaluationResult?,
    )

    public fun evaluateChallenge(
        challenge: NSURLAuthenticationChallenge,
        manifest: PinManifest?,
        failureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED,
        nowEpochSec: Long = NSDate().timeIntervalSince1970.toLong(),
        clientIdentityLabel: String? = null,
    ): ChallengeDecision {
        return try {
            val space = challenge.protectionSpace
            if (space.authenticationMethod == NSURLAuthenticationMethodClientCertificate) {
                val label = clientIdentityLabel?.takeIf { it.isNotBlank() }
                    ?: return ChallengeDecision(NSURLSessionAuthChallengePerformDefaultHandling, null, null)
                val identity = findClientIdentity(label)
                    ?: return ChallengeDecision(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null, null)
                val credential = try {
                    NSURLCredential.credentialWithIdentity(
                        identity = identity,
                        certificates = null,
                        persistence = NSURLCredentialPersistence.NSURLCredentialPersistenceForSession,
                    )
                } finally {
                    CFRelease(identity)
                }
                return ChallengeDecision(NSURLSessionAuthChallengeUseCredential, credential, null)
            }
            if (space.authenticationMethod != NSURLAuthenticationMethodServerTrust) {
                return ChallengeDecision(NSURLSessionAuthChallengePerformDefaultHandling, null, null)
            }
            val trust: SecTrustRef = space.serverTrust
                ?: return ChallengeDecision(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null, null)

            if (!SecTrustEvaluateWithError(trust, null)) {
                return ChallengeDecision(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null, null)
            }

            val pins = extractSpkiPinsFromTrust(trust)
            val result = PinEvaluator.evaluate(
                host = space.host,
                chainSpkiSha256Base64 = pins,
                manifest = manifest,
                nowEpochSec = nowEpochSec,
                failureMode = failureMode,
            )

            when (result) {
                is PinEvaluationResult.Mismatch -> if (result.enforced) {
                    ChallengeDecision(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null, result)
                } else {
                    ChallengeDecision(NSURLSessionAuthChallengeUseCredential, NSURLCredential.credentialForTrust(trust), result)
                }
                is PinEvaluationResult.ManifestExpired -> if (result.enforced) {
                    ChallengeDecision(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null, result)
                } else {
                    ChallengeDecision(NSURLSessionAuthChallengeUseCredential, NSURLCredential.credentialForTrust(trust), result)
                }
                is PinEvaluationResult.Matched,
                is PinEvaluationResult.BypassedEmergency,
                is PinEvaluationResult.UnpinnedHost,
                -> ChallengeDecision(NSURLSessionAuthChallengeUseCredential, NSURLCredential.credentialForTrust(trust), result)
            }
        } catch (_: Throwable) {
            // Never allow Kotlin exceptions to escape Objective-C / NSURLSession delegate frames (SIGABRT).
            ChallengeDecision(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null, null)
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun findClientIdentity(label: String): SecIdentityRef? {
        val labelRef = CFBridgingRetain(NSString.create(string = label)) ?: return null
        val query = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            4,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        )
        if (query == null) {
            CFRelease(labelRef)
            return null
        }
        try {
            CFDictionaryAddValue(query, kSecClass, kSecClassIdentity)
            CFDictionaryAddValue(query, kSecAttrLabel, labelRef)
            CFDictionaryAddValue(query, kSecReturnRef, kCFBooleanTrue)
            memScoped {
                val outRef = alloc<CFTypeRefVar>()
                val status = SecItemCopyMatching(query, outRef.ptr)
                if (status == errSecSuccess && outRef.value != null) {
                    return outRef.value as SecIdentityRef
                }
            }
            return null
        } finally {
            CFRelease(query)
            CFRelease(labelRef)
        }
    }

    private fun extractSpkiPinsFromTrust(trust: SecTrustRef): List<String> {
        val chain = SecTrustCopyCertificateChain(trust) ?: return emptyList()
        try {
            val count = CFArrayGetCount(chain).toInt()
            val pins = ArrayList<String>(count)
            for (i in 0 until count) {
                @Suppress("UNCHECKED_CAST")
                val cert = CFArrayGetValueAtIndex(chain, i.toLong()) as? SecCertificateRef ?: continue
                val dataRef = SecCertificateCopyData(cert) ?: continue
                try {
                    val length = CFDataGetLength(dataRef).toInt()
                    if (length <= 0) continue
                    val bytes = ByteArray(length)
                    val ptr = CFDataGetBytePtr(dataRef) ?: continue
                    bytes.usePinned { pinned ->
                        memcpy(pinned.addressOf(0), ptr, length.toULong())
                    }
                    SpkiExtractor.spkiSha256Base64(bytes)?.let { pins += it }
                } finally {
                    CFRelease(dataRef)
                }
            }
            return pins
        } finally {
            CFRelease(chain)
        }
    }
}
