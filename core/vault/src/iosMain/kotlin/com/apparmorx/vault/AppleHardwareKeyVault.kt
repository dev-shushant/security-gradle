package com.apparmorx.vault

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.cValuesOf
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreFoundation.CFDataCreate
import platform.CoreFoundation.CFDataGetBytePtr
import platform.CoreFoundation.CFDataGetLength
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFNumberCreate
import platform.CoreFoundation.CFNumberRef
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFRetain
import platform.CoreFoundation.CFTypeRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanFalse
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFNumberIntType
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSLock
import platform.Foundation.NSString
import platform.Foundation.create
import platform.LocalAuthentication.LAContext
import platform.Security.SecAccessControlCreateWithFlags
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.SecKeyCopyExternalRepresentation
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateDecryptedData
import platform.Security.SecKeyCreateEncryptedData
import platform.Security.SecKeyCreateRandomKey
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyRef
import platform.Security.errSecSuccess
import platform.Security.kSecAccessControlBiometryCurrentSet
import platform.Security.kSecAccessControlPrivateKeyUsage
import platform.Security.kSecAttrAccessControl
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrApplicationTag
import platform.Security.kSecAttrIsPermanent
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecAttrTokenID
import platform.Security.kSecAttrTokenIDSecureEnclave
import platform.Security.kSecClass
import platform.Security.kSecClassKey
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA256
import platform.Security.kSecKeyAlgorithmECIESEncryptionStandardX963SHA256AESGCM
import platform.Security.kSecPrivateKeyAttrs
import platform.Security.kSecReturnRef
import platform.Security.kSecUseAuthenticationContext
import platform.Security.kSecUseOperationPrompt
import platform.posix.memcpy

/**
 * Apple Secure Enclave / Keychain [HardwareKeyVault].
 * Exports standard X.509 EC P-256 SubjectPublicKeyInfo DER bytes via [EcP256SpkiCodec] so public
 * keys match AndroidKeyStore verbatim.
 *
 * @param persistentKeys true for signed iOS `.app` bundles storing permanent Keychain/Secure Enclave items;
 * false only for unentitled test runners (`xcrun simctl` `.kexe`) to exercise ephemeral `SecKeyRef`
 * cryptographic generation and signing without Keychain Access Group entitlements.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
public class AppleHardwareKeyVault(
    private val serviceTag: String = "com.apparmorx.vault",
    private val persistentKeys: Boolean = true,
) : HardwareKeyVault {
    private val ephemeralLock = NSLock()
    private val ephemeralKeys = mutableMapOf<String, SecKeyRef>()

    override suspend fun ensureKeyPair(
        alias: String,
        algorithm: KeyAlgorithm,
        protection: KeyProtectionLevel,
    ): Result<KeyMetadata> {
        val tagData = tagDataRef(alias)
        try {
            val existing = findPrivateKey(alias, prompt = null)
            if (existing != null) {
                try {
                    val der = extractSpkiDerFromKey(existing)
                        ?: return Result.failure(VaultException.VaultOperationException("Failed to extract public key for '$alias'"))
                    val level = if (protection == KeyProtectionLevel.SOFTWARE_ALLOWED) {
                        HardwareSecurityLevel.SOFTWARE
                    } else {
                        HardwareSecurityLevel.SECURE_ENCLAVE
                    }
                    return Result.success(
                        KeyMetadata(
                            alias = alias,
                            algorithm = algorithm,
                            protection = protection,
                            securityLevel = level,
                            hardwareBacked = level == HardwareSecurityLevel.SECURE_ENCLAVE,
                            publicKeyDer = der,
                        ),
                    )
                } finally {
                    CFRelease(existing)
                }
            }

            val useSecureEnclave = protection != KeyProtectionLevel.SOFTWARE_ALLOWED
            val flags = if (protection == KeyProtectionLevel.BIOMETRY_CURRENT_SET) {
                kSecAccessControlPrivateKeyUsage or kSecAccessControlBiometryCurrentSet
            } else {
                kSecAccessControlPrivateKeyUsage
            }

            val keyRef = generateKey(
                tagData = tagData,
                useSecureEnclave = useSecureEnclave,
                accessFlags = flags,
                requireAccessControl = useSecureEnclave,
            )
            if (keyRef == null) {
                return Result.failure(
                    VaultException.KeyUnavailableException(
                        if (useSecureEnclave) {
                            "Secure Enclave unavailable or key creation denied for '$alias'"
                        } else {
                            "Keychain key creation failed for '$alias'"
                        },
                    ),
                )
            }
            if (!persistentKeys) {
                ephemeralLock.lock()
                try {
                    CFRetain(keyRef)
                    ephemeralKeys[alias]?.let { CFRelease(it) }
                    ephemeralKeys[alias] = keyRef
                } finally {
                    ephemeralLock.unlock()
                }
            }
            try {
                val der = extractSpkiDerFromKey(keyRef)
                    ?: return Result.failure(VaultException.VaultOperationException("Failed to export public key for '$alias'"))
                val level = if (useSecureEnclave) HardwareSecurityLevel.SECURE_ENCLAVE else HardwareSecurityLevel.SOFTWARE
                return Result.success(
                    KeyMetadata(
                        alias = alias,
                        algorithm = algorithm,
                        protection = protection,
                        securityLevel = level,
                        hardwareBacked = useSecureEnclave,
                        publicKeyDer = der,
                    ),
                )
            } finally {
                CFRelease(keyRef)
            }
        } finally {
            CFRelease(tagData)
        }
    }

    override suspend fun sign(
        alias: String,
        payload: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<SignatureResult> {
        val privateKey = findPrivateKey(alias, promptConfig?.title)
            ?: return Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found in Keychain"))
        try {
            val payloadData = bytesToCfData(payload)
            try {
                memScoped {
                    val err = alloc<CFErrorRefVar>()
                    val sigData = SecKeyCreateSignature(
                        privateKey,
                        kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                        payloadData,
                        err.ptr,
                    )
                    if (sigData == null) {
                        val cfErr = err.value
                        cfErr?.let { CFRelease(it) }
                        return Result.failure(VaultException.VaultOperationException("SecKeyCreateSignature failed for '$alias'"))
                    }
                    try {
                        val sigBytes = cfDataToBytes(sigData)
                        return Result.success(
                            SignatureResult(
                                keyAlias = alias,
                                signatureDer = sigBytes,
                                securityLevel = if (persistentKeys) HardwareSecurityLevel.SECURE_ENCLAVE else HardwareSecurityLevel.SOFTWARE,
                            ),
                        )
                    } finally {
                        CFRelease(sigData)
                    }
                }
            } finally {
                CFRelease(payloadData)
            }
        } finally {
            CFRelease(privateKey)
        }
    }

    override suspend fun encrypt(
        alias: String,
        plaintext: ByteArray,
        associatedData: ByteArray,
        protection: KeyProtectionLevel,
        promptConfig: BiometricPromptConfig?,
    ): Result<EncryptedPayload> {
        ensureKeyPair(alias, KeyAlgorithm.EC_P256, protection).getOrElse {
            return Result.failure(it)
        }
        val privateKey = findPrivateKey(alias, promptConfig?.title)
            ?: return Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found in Keychain"))
        try {
            val publicKey = SecKeyCopyPublicKey(privateKey)
                ?: return Result.failure(VaultException.VaultOperationException("Failed to derive public key for '$alias'"))
            try {
                // Bind associatedData inside the authenticated ECIES AES-GCM plaintext envelope:
                // [0x01 || aadLength(4B big-endian) || associatedData || plaintext]
                val framedPlaintext = ByteArray(1 + 4 + associatedData.size + plaintext.size)
                framedPlaintext[0] = 0x01
                val aadLen = associatedData.size
                framedPlaintext[1] = ((aadLen ushr 24) and 0xFF).toByte()
                framedPlaintext[2] = ((aadLen ushr 16) and 0xFF).toByte()
                framedPlaintext[3] = ((aadLen ushr 8) and 0xFF).toByte()
                framedPlaintext[4] = (aadLen and 0xFF).toByte()
                if (aadLen > 0) associatedData.copyInto(framedPlaintext, 5)
                if (plaintext.isNotEmpty()) plaintext.copyInto(framedPlaintext, 5 + aadLen)

                val plainData = bytesToCfData(framedPlaintext)
                try {
                    memScoped {
                        val err = alloc<CFErrorRefVar>()
                        val cipherData = SecKeyCreateEncryptedData(
                            publicKey,
                            kSecKeyAlgorithmECIESEncryptionStandardX963SHA256AESGCM,
                            plainData,
                            err.ptr,
                        )
                        if (cipherData == null) {
                            err.value?.let { CFRelease(it) }
                            return Result.failure(VaultException.VaultOperationException("SecKeyCreateEncryptedData failed for '$alias'"))
                        }
                        try {
                            val secLevel = if (protection == KeyProtectionLevel.SOFTWARE_ALLOWED) {
                                HardwareSecurityLevel.SOFTWARE
                            } else {
                                HardwareSecurityLevel.SECURE_ENCLAVE
                            }
                            return Result.success(
                                EncryptedPayload(
                                    keyAlias = alias,
                                    ciphertext = cfDataToBytes(cipherData),
                                    securityLevel = secLevel,
                                ),
                            )
                        } finally {
                            CFRelease(cipherData)
                        }
                    }
                } finally {
                    CFRelease(plainData)
                }
            } finally {
                CFRelease(publicKey)
            }
        } finally {
            CFRelease(privateKey)
        }
    }

    override suspend fun decrypt(
        alias: String,
        ciphertext: ByteArray,
        associatedData: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<ByteArray> {
        val privateKey = findPrivateKey(alias, promptConfig?.title)
            ?: return Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found in Keychain"))
        try {
            val cipherData = bytesToCfData(ciphertext)
            try {
                memScoped {
                    val err = alloc<CFErrorRefVar>()
                    val plainData = SecKeyCreateDecryptedData(
                        privateKey,
                        kSecKeyAlgorithmECIESEncryptionStandardX963SHA256AESGCM,
                        cipherData,
                        err.ptr,
                    )
                    if (plainData == null) {
                        err.value?.let { CFRelease(it) }
                        return Result.failure(VaultException.VaultOperationException("SecKeyCreateDecryptedData failed for '$alias'"))
                    }
                    try {
                        val decoded = cfDataToBytes(plainData)
                        if (decoded.size < 5 || decoded[0] != 0x01.toByte()) {
                            return Result.failure(VaultException.VaultOperationException("Malformed ECIES envelope"))
                        }
                        val aadLen = ((decoded[1].toInt() and 0xFF) shl 24) or
                            ((decoded[2].toInt() and 0xFF) shl 16) or
                            ((decoded[3].toInt() and 0xFF) shl 8) or
                            (decoded[4].toInt() and 0xFF)
                        if (aadLen < 0 || 5 + aadLen > decoded.size) {
                            return Result.failure(VaultException.VaultOperationException("Corrupt ECIES AAD length"))
                        }
                        val decodedAad = decoded.copyOfRange(5, 5 + aadLen)
                        if (!decodedAad.contentEquals(associatedData)) {
                            return Result.failure(VaultException.VaultOperationException("Associated data mismatch"))
                        }
                        return Result.success(decoded.copyOfRange(5 + aadLen, decoded.size))
                    } finally {
                        CFRelease(plainData)
                    }
                }
            } finally {
                CFRelease(cipherData)
            }
        } finally {
            CFRelease(privateKey)
        }
    }

    override suspend fun exportPublicKeyDer(alias: String): Result<ByteArray> {
        val privateKey = findPrivateKey(alias, prompt = null)
            ?: return Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found in Keychain"))
        return try {
            val der = extractSpkiDerFromKey(privateKey)
                ?: return Result.failure(VaultException.VaultOperationException("Failed to export public key for '$alias'"))
            Result.success(der)
        } finally {
            CFRelease(privateKey)
        }
    }

    override suspend fun deleteKey(alias: String): Result<Unit> {
        if (!persistentKeys) {
            ephemeralLock.lock()
            try {
                ephemeralKeys.remove(alias)?.let { CFRelease(it) }
            } finally {
                ephemeralLock.unlock()
            }
            return Result.success(Unit)
        }
        val tagData = tagDataRef(alias)
        try {
            val query = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                4,
                kCFTypeDictionaryKeyCallBacks.ptr,
                kCFTypeDictionaryValueCallBacks.ptr,
            )!!
            try {
                CFDictionaryAddValue(query, kSecClass, kSecClassKey)
                CFDictionaryAddValue(query, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
                CFDictionaryAddValue(query, kSecAttrApplicationTag, tagData)
                SecItemDelete(query)
                return Result.success(Unit)
            } finally {
                CFRelease(query)
            }
        } finally {
            CFRelease(tagData)
        }
    }

    private fun generateKey(
        tagData: CFDataRef,
        useSecureEnclave: Boolean,
        accessFlags: ULong,
        requireAccessControl: Boolean,
    ): SecKeyRef? = memScoped {
        val attrs = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            6,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        ) ?: return null
        val privateAttrs = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            4,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        ) ?: run {
            CFRelease(attrs)
            return null
        }
        val keySizeNum: CFNumberRef = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, cValuesOf(256))!!
        var accessControl: CFTypeRef? = null
        try {
            CFDictionaryAddValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
            CFDictionaryAddValue(attrs, kSecAttrKeySizeInBits, keySizeNum)
            if (useSecureEnclave) {
                CFDictionaryAddValue(attrs, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave)
            }
            CFDictionaryAddValue(privateAttrs, kSecAttrIsPermanent, if (persistentKeys) kCFBooleanTrue else kCFBooleanFalse)
            if (persistentKeys) {
                CFDictionaryAddValue(privateAttrs, kSecAttrApplicationTag, tagData)
            }
            if (requireAccessControl) {
                val acErr = alloc<CFErrorRefVar>()
                val ac = SecAccessControlCreateWithFlags(
                    kCFAllocatorDefault,
                    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    accessFlags,
                    acErr.ptr,
                )
                if (ac == null) {
                    acErr.value?.let { CFRelease(it) }
                    return null
                }
                accessControl = ac
                CFDictionaryAddValue(privateAttrs, kSecAttrAccessControl, ac)
            }
            CFDictionaryAddValue(attrs, kSecPrivateKeyAttrs, privateAttrs)

            val err = alloc<CFErrorRefVar>()
            val key = SecKeyCreateRandomKey(attrs, err.ptr)
            if (key == null) {
                err.value?.let { CFRelease(it) }
            }
            key
        } finally {
            accessControl?.let { CFRelease(it) }
            CFRelease(keySizeNum)
            CFRelease(privateAttrs)
            CFRelease(attrs)
        }
    }

    private fun findPrivateKey(alias: String, prompt: String?): SecKeyRef? = memScoped {
        if (!persistentKeys) {
            ephemeralLock.lock()
            return@memScoped try {
                ephemeralKeys[alias]?.also { CFRetain(it) }
            } finally {
                ephemeralLock.unlock()
            }
        }
        val tagData = tagDataRef(alias)
        val query = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            6,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr,
        ) ?: run {
            CFRelease(tagData)
            return null
        }
        var laCtxRef: CFTypeRef? = null
        var promptRef: CFTypeRef? = null
        try {
            CFDictionaryAddValue(query, kSecClass, kSecClassKey)
            CFDictionaryAddValue(query, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
            CFDictionaryAddValue(query, kSecAttrApplicationTag, tagData)
            CFDictionaryAddValue(query, kSecReturnRef, kCFBooleanTrue)
            if (prompt != null) {
                val laCtx = LAContext()
                laCtxRef = CFBridgingRetain(laCtx)
                laCtxRef?.let { CFDictionaryAddValue(query, kSecUseAuthenticationContext, it) }
                promptRef = CFBridgingRetain(NSString.create(string = prompt))
                promptRef?.let { CFDictionaryAddValue(query, kSecUseOperationPrompt, it) }
            }
            val result = alloc<CFTypeRefVar>()
            val status = SecItemCopyMatching(query, result.ptr)
            if (status != errSecSuccess) {
                null
            } else {
                @Suppress("UNCHECKED_CAST")
                result.value as? SecKeyRef
            }
        } finally {
            promptRef?.let { CFRelease(it) }
            laCtxRef?.let { CFRelease(it) }
            CFRelease(query)
            CFRelease(tagData)
        }
    }

    private fun extractSpkiDerFromKey(privateKey: SecKeyRef): ByteArray? = memScoped {
        val pubKey = SecKeyCopyPublicKey(privateKey) ?: return null
        try {
            val err = alloc<CFErrorRefVar>()
            val data = SecKeyCopyExternalRepresentation(pubKey, err.ptr)
            if (data == null) {
                err.value?.let { CFRelease(it) }
                return null
            }
            try {
                val raw = cfDataToBytes(data)
                return EcP256SpkiCodec.wrapUncompressedPointToSpkiDer(raw)
            } finally {
                CFRelease(data)
            }
        } finally {
            CFRelease(pubKey)
        }
    }

    private fun tagDataRef(alias: String): CFDataRef {
        val tagBytes = "$serviceTag.$alias".encodeToByteArray()
        return bytesToCfData(tagBytes)
    }

    private fun bytesToCfData(bytes: ByteArray): CFDataRef {
        if (bytes.isEmpty()) {
            return CFDataCreate(kCFAllocatorDefault, null, 0)!!
        }
        return bytes.usePinned { pinned ->
            @Suppress("UNCHECKED_CAST")
            val ptr = pinned.addressOf(0) as kotlinx.cinterop.CPointer<kotlinx.cinterop.UByteVar>
            CFDataCreate(kCFAllocatorDefault, ptr, bytes.size.toLong())!!
        }
    }

    private fun cfDataToBytes(data: CFDataRef): ByteArray {
        val len = CFDataGetLength(data).toInt()
        if (len <= 0) return ByteArray(0)
        val out = ByteArray(len)
        val ptr = CFDataGetBytePtr(data) ?: return ByteArray(0)
        out.usePinned { pinned ->
            memcpy(pinned.addressOf(0), ptr, len.toULong())
        }
        return out
    }
}
