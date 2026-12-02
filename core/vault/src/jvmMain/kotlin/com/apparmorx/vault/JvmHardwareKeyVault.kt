package com.apparmorx.vault

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * JVM software EC P-256 signing & AES-256-GCM encryption vault for backend testing and non-hardware targets.
 * Explicitly rejects hardware-only protection levels rather than misreporting software keys as hardware.
 */
public class JvmHardwareKeyVault : HardwareKeyVault {
    private val keys = ConcurrentHashMap<String, KeyPair>()
    private val aesKeys = ConcurrentHashMap<String, SecretKey>()
    private val random = SecureRandom()

    override suspend fun ensureKeyPair(
        alias: String,
        algorithm: KeyAlgorithm,
        protection: KeyProtectionLevel,
    ): Result<KeyMetadata> {
        if (protection != KeyProtectionLevel.SOFTWARE_ALLOWED) {
            return Result.failure(
                VaultException.KeyUnavailableException(
                    "JVM target has no hardware StrongBox/TEE/Secure Enclave; requested $protection",
                ),
            )
        }
        return runCatching {
            val existing = keys[alias]
            val kp = existing ?: KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair().also { keys[alias] = it }
            KeyMetadata(
                alias = alias,
                algorithm = algorithm,
                protection = protection,
                securityLevel = HardwareSecurityLevel.SOFTWARE,
                hardwareBacked = false,
                publicKeyDer = kp.public.encoded,
            )
        }
    }

    override suspend fun sign(
        alias: String,
        payload: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<SignatureResult> {
        val kp = keys[alias]
            ?: return Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found"))
        return runCatching {
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(kp.private)
                update(payload)
            }.sign()
            SignatureResult(
                keyAlias = alias,
                signatureDer = sig,
                securityLevel = HardwareSecurityLevel.SOFTWARE,
            )
        }
    }

    override suspend fun encrypt(
        alias: String,
        plaintext: ByteArray,
        associatedData: ByteArray,
        protection: KeyProtectionLevel,
        promptConfig: BiometricPromptConfig?,
    ): Result<EncryptedPayload> {
        if (protection != KeyProtectionLevel.SOFTWARE_ALLOWED) {
            return Result.failure(
                VaultException.KeyUnavailableException(
                    "JVM target has no hardware StrongBox/TEE/Secure Enclave; requested $protection",
                ),
            )
        }
        return try {
            val secretKey = aesKeys.getOrPut(alias) {
                KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
            }
            val iv = ByteArray(12).also { random.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            if (associatedData.isNotEmpty()) cipher.updateAAD(associatedData)
            val encrypted = cipher.doFinal(plaintext)
            val framed = ByteArray(1 + 12 + encrypted.size)
            framed[0] = 0x01
            iv.copyInto(framed, 1)
            encrypted.copyInto(framed, 13)
            Result.success(EncryptedPayload(alias, framed, HardwareSecurityLevel.SOFTWARE))
        } catch (t: Throwable) {
            Result.failure(VaultException.VaultOperationException(t.message ?: "JVM encrypt failed", t))
        }
    }

    override suspend fun decrypt(
        alias: String,
        ciphertext: ByteArray,
        associatedData: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<ByteArray> {
        val secretKey = aesKeys[alias]
            ?: return Result.failure(VaultException.KeyUnavailableException("AES key '$alias' not found"))
        if (ciphertext.size < 1 + 12 + 16 || ciphertext[0] != 0x01.toByte()) {
            return Result.failure(VaultException.VaultOperationException("Malformed ciphertext framing"))
        }
        return try {
            val iv = ciphertext.copyOfRange(1, 13)
            val body = ciphertext.copyOfRange(13, ciphertext.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            if (associatedData.isNotEmpty()) cipher.updateAAD(associatedData)
            Result.success(cipher.doFinal(body))
        } catch (t: Throwable) {
            Result.failure(VaultException.VaultOperationException(t.message ?: "JVM decrypt failed", t))
        }
    }

    override suspend fun exportPublicKeyDer(alias: String): Result<ByteArray> {
        val kp = keys[alias]
            ?: return Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found"))
        return Result.success(kp.public.encoded)
    }

    override suspend fun deleteKey(alias: String): Result<Unit> {
        keys.remove(alias)
        aesKeys.remove(alias)
        return Result.success(Unit)
    }
}
