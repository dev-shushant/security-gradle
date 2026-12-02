package com.apparmorx.vault

import android.app.Activity
import android.app.Application
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.lang.ref.WeakReference
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executor
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume

/**
 * Android Keystore [HardwareKeyVault] supporting API 24+ (TEE), API 28+ (StrongBox -> TEE fallback),
 * `BIOMETRY_CURRENT_SET` re-enrollment invalidation, AES-256-GCM authenticated encryption, and
 * automatic internal `BiometricPrompt.CryptoObject` orchestration when [BiometricPromptConfig] is passed.
 */
public class AndroidHardwareKeyVault(
    private val context: Context? = null,
) : HardwareKeyVault {
    init {
        (context?.applicationContext as? Application)?.let { app ->
            ForegroundActivityTracker.install(app)
        }
    }

    override suspend fun ensureKeyPair(
        alias: String,
        algorithm: KeyAlgorithm,
        protection: KeyProtectionLevel,
    ): Result<KeyMetadata> = withContext(Dispatchers.IO) {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            if (existing != null) {
                val (level, hw) = inspectKeyHardware(existing.privateKey)
                if ((protection == KeyProtectionLevel.HARDWARE_STRICT || protection == KeyProtectionLevel.BIOMETRY_CURRENT_SET) && !hw) {
                    ks.deleteEntry(alias)
                } else {
                    return@withContext Result.success(
                        KeyMetadata(
                            alias = alias,
                            algorithm = algorithm,
                            protection = protection,
                            securityLevel = level,
                            hardwareBacked = hw,
                            publicKeyDer = existing.certificate.publicKey.encoded,
                        ),
                    )
                }
            }

            val tryStrongBox = shouldAttemptStrongBox(Build.VERSION.SDK_INT, protection)
            val generated = if (tryStrongBox) {
                try {
                    generateKeyPair(alias, protection, useStrongBox = true)
                    true
                } catch (_: StrongBoxUnavailableException) {
                    generateKeyPair(alias, protection, useStrongBox = false)
                    false
                } catch (_: Exception) {
                    generateKeyPair(alias, protection, useStrongBox = false)
                    false
                }
            } else {
                generateKeyPair(alias, protection, useStrongBox = false)
                false
            }

            val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: return@withContext Result.failure(
                    VaultException.KeyUnavailableException("AndroidKeyStore failed to persist key '$alias'"),
                )
            val (detectedLevel, hardwareBacked) = inspectKeyHardware(entry.privateKey, hintedStrongBox = generated)
            if (protection != KeyProtectionLevel.SOFTWARE_ALLOWED && !hardwareBacked) {
                ks.deleteEntry(alias)
                return@withContext Result.failure(
                    VaultException.KeyUnavailableException("Hardware keystore (StrongBox/TEE) unavailable for '$alias'"),
                )
            }
            Result.success(
                KeyMetadata(
                    alias = alias,
                    algorithm = algorithm,
                    protection = protection,
                    securityLevel = detectedLevel,
                    hardwareBacked = hardwareBacked,
                    publicKeyDer = entry.certificate.publicKey.encoded,
                ),
            )
        } catch (t: Throwable) {
            Result.failure(mapVaultFailure(t, isBiometricInvalidated = t is KeyPermanentlyInvalidatedException))
        }
    }

    /**
     * Creates and initializes a [Signature] instance backed by [alias] suitable for wrapping in
     * `BiometricPrompt.CryptoObject(signature)` before calling [finishSignature].
     */
    public suspend fun prepareSignatureForCryptoObject(alias: String): Result<Signature> = withContext(Dispatchers.IO) {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: return@withContext Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found"))
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(entry.privateKey)
            }
            Result.success(sig)
        } catch (e: KeyPermanentlyInvalidatedException) {
            Result.failure(VaultException.BiometricInvalidatedException("Biometric key '$alias' was invalidated", e))
        } catch (t: Throwable) {
            Result.failure(VaultException.VaultOperationException(t.message ?: "Failed to initialize signature", t))
        }
    }

    public fun finishSignature(
        alias: String,
        unlockedSignature: Signature,
        payload: ByteArray,
    ): Result<SignatureResult> = try {
        unlockedSignature.update(payload)
        val signed = unlockedSignature.sign()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
        val level = entry?.let { inspectKeyHardware(it.privateKey).first } ?: HardwareSecurityLevel.TEE
        Result.success(SignatureResult(keyAlias = alias, signatureDer = signed, securityLevel = level))
    } catch (e: KeyPermanentlyInvalidatedException) {
        Result.failure(VaultException.BiometricInvalidatedException("Biometric key '$alias' was invalidated", e))
    } catch (t: Throwable) {
        Result.failure(VaultException.VaultOperationException(t.message ?: "Signing failed", t))
    }

    override suspend fun sign(
        alias: String,
        payload: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<SignatureResult> {
        val sig = prepareSignatureForCryptoObject(alias).getOrElse { return Result.failure(it) }
        val direct = withContext(Dispatchers.IO) {
            try {
                sig.update(payload)
                val signed = sig.sign()
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                val level = entry?.let { inspectKeyHardware(it.privateKey).first } ?: HardwareSecurityLevel.TEE
                Result.success(SignatureResult(keyAlias = alias, signatureDer = signed, securityLevel = level))
            } catch (e: UserNotAuthenticatedException) {
                null
            } catch (e: KeyPermanentlyInvalidatedException) {
                Result.failure(VaultException.BiometricInvalidatedException("Biometric key '$alias' was invalidated", e))
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "Signing failed", t))
            }
        }
        if (direct != null) return direct
        if (promptConfig == null) {
            return Result.failure(VaultException.VaultOperationException("Key '$alias' requires biometric authentication"))
        }
        val unlockedSig = authenticateSignature(sig, promptConfig).getOrElse { return Result.failure(it) }
        return withContext(Dispatchers.IO) { finishSignature(alias, unlockedSig, payload) }
    }

    override suspend fun encrypt(
        alias: String,
        plaintext: ByteArray,
        associatedData: ByteArray,
        protection: KeyProtectionLevel,
        promptConfig: BiometricPromptConfig?,
    ): Result<EncryptedPayload> {
        val aesAlias = aesKeyAlias(alias)
        val (secretKey, level) = withContext(Dispatchers.IO) {
            ensureAesKey(aesAlias, protection)
        }.getOrElse { return Result.failure(it) }

        val cipher = withContext(Dispatchers.IO) {
            try {
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.ENCRYPT_MODE, secretKey)
                }.let { Result.success(it) }
            } catch (e: KeyPermanentlyInvalidatedException) {
                Result.failure(VaultException.BiometricInvalidatedException("Biometric key '$alias' was invalidated", e))
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "AES cipher init failed", t))
            }
        }.getOrElse { return Result.failure(it) }

        val firstAttempt = withContext(Dispatchers.IO) {
            try {
                if (associatedData.isNotEmpty()) cipher.updateAAD(associatedData)
                val encrypted = cipher.doFinal(plaintext)
                Result.success(frameAesGcm(cipher.iv, encrypted))
            } catch (_: UserNotAuthenticatedException) {
                null
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "AES encrypt failed", t))
            }
        }
        if (firstAttempt != null) {
            return firstAttempt.map { EncryptedPayload(alias, it, level) }
        }
        if (promptConfig == null) {
            return Result.failure(VaultException.VaultOperationException("Encryption key '$alias' requires biometric authentication"))
        }
        val unlockedCipher = authenticateCipher(cipher, promptConfig).getOrElse { return Result.failure(it) }
        return withContext(Dispatchers.IO) {
            try {
                if (associatedData.isNotEmpty()) unlockedCipher.updateAAD(associatedData)
                val encrypted = unlockedCipher.doFinal(plaintext)
                Result.success(EncryptedPayload(alias, frameAesGcm(unlockedCipher.iv, encrypted), level))
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "AES encrypt failed", t))
            }
        }
    }

    override suspend fun decrypt(
        alias: String,
        ciphertext: ByteArray,
        associatedData: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<ByteArray> {
        val (iv, body) = parseAesGcmFrame(ciphertext)
            ?: return Result.failure(VaultException.VaultOperationException("Malformed AES-GCM ciphertext framing"))
        val aesAlias = aesKeyAlias(alias)
        val secretKey = withContext(Dispatchers.IO) {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            (ks.getEntry(aesAlias, null) as? KeyStore.SecretKeyEntry)?.secretKey
        } ?: return Result.failure(VaultException.KeyUnavailableException("AES key '$alias' not found"))

        val cipher = withContext(Dispatchers.IO) {
            try {
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                }.let { Result.success(it) }
            } catch (e: KeyPermanentlyInvalidatedException) {
                Result.failure(VaultException.BiometricInvalidatedException("Biometric key '$alias' was invalidated", e))
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "AES decrypt init failed", t))
            }
        }.getOrElse { return Result.failure(it) }

        val firstAttempt = withContext(Dispatchers.IO) {
            try {
                if (associatedData.isNotEmpty()) cipher.updateAAD(associatedData)
                Result.success(cipher.doFinal(body))
            } catch (_: UserNotAuthenticatedException) {
                null
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "AES decrypt failed", t))
            }
        }
        if (firstAttempt != null) return firstAttempt
        if (promptConfig == null) {
            return Result.failure(VaultException.VaultOperationException("Decryption key '$alias' requires biometric authentication"))
        }
        val unlockedCipher = authenticateCipher(cipher, promptConfig).getOrElse { return Result.failure(it) }
        return withContext(Dispatchers.IO) {
            try {
                if (associatedData.isNotEmpty()) unlockedCipher.updateAAD(associatedData)
                Result.success(unlockedCipher.doFinal(body))
            } catch (t: Throwable) {
                Result.failure(VaultException.VaultOperationException(t.message ?: "AES decrypt failed", t))
            }
        }
    }

    override suspend fun exportPublicKeyDer(alias: String): Result<ByteArray> = withContext(Dispatchers.IO) {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val cert = ks.getCertificate(alias)
                ?: return@withContext Result.failure(VaultException.KeyUnavailableException("Key '$alias' not found"))
            Result.success(cert.publicKey.encoded)
        } catch (t: Throwable) {
            Result.failure(VaultException.VaultOperationException(t.message ?: "Export failed", t))
        }
    }

    override suspend fun deleteKey(alias: String): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
            val aesAlias = aesKeyAlias(alias)
            if (ks.containsAlias(aesAlias)) {
                ks.deleteEntry(aesAlias)
            }
            Result.success(Unit)
        } catch (t: Throwable) {
            Result.failure(VaultException.VaultOperationException(t.message ?: "Delete failed", t))
        }
    }

    private suspend fun authenticateSignature(
        signature: Signature,
        promptConfig: BiometricPromptConfig,
    ): Result<Signature> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return Result.failure(VaultException.VaultOperationException("BiometricPrompt requires Android API 28+"))
        }
        val hostContext = ForegroundActivityTracker.currentActivity() ?: context
            ?: return Result.failure(VaultException.KeyUnavailableException("Android Context unavailable for BiometricPrompt"))
        return withContext(Dispatchers.Main) {
            suspendCancellableCoroutine { cont ->
                val handler = Handler(Looper.getMainLooper())
                val executor = Executor { handler.post(it) }
                val cancellation = CancellationSignal()
                cont.invokeOnCancellation { cancellation.cancel() }
                val builder = BiometricPrompt.Builder(hostContext)
                    .setTitle(promptConfig.title)
                promptConfig.subtitle?.let { builder.setSubtitle(it) }
                promptConfig.description?.let { builder.setDescription(it) }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                }
                builder.setNegativeButton("Cancel", executor) { _, _ ->
                    if (cont.isActive) {
                        cont.resume(Result.failure(VaultException.VaultOperationException("Biometric authentication cancelled")))
                    }
                }
                builder.build().authenticate(
                    BiometricPrompt.CryptoObject(signature),
                    cancellation,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                            if (!cont.isActive) return
                            val unlocked = result?.cryptoObject?.signature
                            if (unlocked != null) {
                                cont.resume(Result.success(unlocked))
                            } else {
                                cont.resume(Result.failure(VaultException.VaultOperationException("Missing unlocked CryptoObject signature")))
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (cont.isActive) {
                                cont.resume(Result.failure(VaultException.VaultOperationException(errString?.toString() ?: "Biometric error $errorCode")))
                            }
                        }
                    },
                )
            }
        }
    }

    private suspend fun authenticateCipher(
        cipher: Cipher,
        promptConfig: BiometricPromptConfig,
    ): Result<Cipher> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return Result.failure(VaultException.VaultOperationException("BiometricPrompt requires Android API 28+"))
        }
        val hostContext = ForegroundActivityTracker.currentActivity() ?: context
            ?: return Result.failure(VaultException.KeyUnavailableException("Android Context unavailable for BiometricPrompt"))
        return withContext(Dispatchers.Main) {
            suspendCancellableCoroutine { cont ->
                val handler = Handler(Looper.getMainLooper())
                val executor = Executor { handler.post(it) }
                val cancellation = CancellationSignal()
                cont.invokeOnCancellation { cancellation.cancel() }
                val builder = BiometricPrompt.Builder(hostContext)
                    .setTitle(promptConfig.title)
                promptConfig.subtitle?.let { builder.setSubtitle(it) }
                promptConfig.description?.let { builder.setDescription(it) }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                }
                builder.setNegativeButton("Cancel", executor) { _, _ ->
                    if (cont.isActive) {
                        cont.resume(Result.failure(VaultException.VaultOperationException("Biometric authentication cancelled")))
                    }
                }
                builder.build().authenticate(
                    BiometricPrompt.CryptoObject(cipher),
                    cancellation,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                            if (!cont.isActive) return
                            val unlocked = result?.cryptoObject?.cipher
                            if (unlocked != null) {
                                cont.resume(Result.success(unlocked))
                            } else {
                                cont.resume(Result.failure(VaultException.VaultOperationException("Missing unlocked CryptoObject cipher")))
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (cont.isActive) {
                                cont.resume(Result.failure(VaultException.VaultOperationException(errString?.toString() ?: "Biometric error $errorCode")))
                            }
                        }
                    },
                )
            }
        }
    }

    private fun ensureAesKey(
        aesAlias: String,
        protection: KeyProtectionLevel,
    ): Result<Pair<SecretKey, HardwareSecurityLevel>> {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = ks.getEntry(aesAlias, null) as? KeyStore.SecretKeyEntry
            if (existing != null) {
                val (level, hw) = inspectSecretKeyHardware(existing.secretKey)
                if ((protection == KeyProtectionLevel.HARDWARE_STRICT || protection == KeyProtectionLevel.BIOMETRY_CURRENT_SET) && !hw) {
                    ks.deleteEntry(aesAlias)
                } else {
                    return Result.success(existing.secretKey to level)
                }
            }
            val tryStrongBox = shouldAttemptStrongBox(Build.VERSION.SDK_INT, protection)
            val generatedStrongBox = if (tryStrongBox) {
                try {
                    generateAesKey(aesAlias, protection, useStrongBox = true)
                    true
                } catch (_: StrongBoxUnavailableException) {
                    generateAesKey(aesAlias, protection, useStrongBox = false)
                    false
                } catch (_: Exception) {
                    generateAesKey(aesAlias, protection, useStrongBox = false)
                    false
                }
            } else {
                generateAesKey(aesAlias, protection, useStrongBox = false)
                false
            }
            val entry = ks.getEntry(aesAlias, null) as? KeyStore.SecretKeyEntry
                ?: return Result.failure(VaultException.KeyUnavailableException("AndroidKeyStore failed to persist AES key '$aesAlias'"))
            val (level, hw) = inspectSecretKeyHardware(entry.secretKey, hintedStrongBox = generatedStrongBox)
            if (protection != KeyProtectionLevel.SOFTWARE_ALLOWED && !hw) {
                ks.deleteEntry(aesAlias)
                return Result.failure(VaultException.KeyUnavailableException("Hardware keystore unavailable for AES key '$aesAlias'"))
            }
            Result.success(entry.secretKey to level)
        } catch (t: Throwable) {
            Result.failure(mapVaultFailure(t, isBiometricInvalidated = t is KeyPermanentlyInvalidatedException))
        }
    }

    private fun generateAesKey(
        aesAlias: String,
        protection: KeyProtectionLevel,
        useStrongBox: Boolean,
    ) {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            aesAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        if (protection == KeyProtectionLevel.BIOMETRY_CURRENT_SET) {
            builder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                builder.setInvalidatedByBiometricEnrollment(true)
            }
        }
        kg.init(builder.build())
        kg.generateKey()
    }

    private fun generateKeyPair(
        alias: String,
        protection: KeyProtectionLevel,
        useStrongBox: Boolean,
    ) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val specBuilder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            specBuilder.setIsStrongBoxBacked(true)
        }
        if (protection == KeyProtectionLevel.BIOMETRY_CURRENT_SET) {
            specBuilder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                specBuilder.setInvalidatedByBiometricEnrollment(true)
            }
        }
        kpg.initialize(specBuilder.build())
        kpg.generateKeyPair()
    }

    private fun inspectKeyHardware(
        privateKey: PrivateKey,
        hintedStrongBox: Boolean = false,
    ): Pair<HardwareSecurityLevel, Boolean> {
        return try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX to true
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TEE to true
                    else -> HardwareSecurityLevel.SOFTWARE to false
                }
            } else {
                @Suppress("DEPRECATION")
                val inHardware = keyInfo.isInsideSecureHardware
                resolveSecurityLevel(hintedStrongBox, inHardware) to inHardware
            }
        } catch (_: Exception) {
            HardwareSecurityLevel.SOFTWARE to false
        }
    }

    private fun inspectSecretKeyHardware(
        secretKey: SecretKey,
        hintedStrongBox: Boolean = false,
    ): Pair<HardwareSecurityLevel, Boolean> {
        return try {
            val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX to true
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TEE to true
                    else -> HardwareSecurityLevel.SOFTWARE to false
                }
            } else {
                @Suppress("DEPRECATION")
                val inHardware = keyInfo.isInsideSecureHardware
                resolveSecurityLevel(hintedStrongBox, inHardware) to inHardware
            }
        } catch (_: Exception) {
            HardwareSecurityLevel.SOFTWARE to false
        }
    }

    private object ForegroundActivityTracker {
        private var installed = false
        private val lock = Any()
        private var currentRef: WeakReference<Activity>? = null

        fun install(app: Application) {
            synchronized(lock) {
                if (installed) return
                installed = true
                app.registerActivityLifecycleCallbacks(
                    object : Application.ActivityLifecycleCallbacks {
                        override fun onActivityResumed(activity: Activity) {
                            currentRef = WeakReference(activity)
                        }

                        override fun onActivityPaused(activity: Activity) {
                            if (currentRef?.get() === activity) {
                                currentRef = null
                            }
                        }

                        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}
                        override fun onActivityStarted(activity: Activity) {}
                        override fun onActivityStopped(activity: Activity) {}
                        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
                        override fun onActivityDestroyed(activity: Activity) {}
                    },
                )
            }
        }

        fun currentActivity(): Activity? = currentRef?.get()
    }

    public companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        internal fun aesKeyAlias(alias: String): String = "$alias.aes"

        internal fun frameAesGcm(iv: ByteArray, encryptedWithTag: ByteArray): ByteArray {
            val out = ByteArray(1 + iv.size + encryptedWithTag.size)
            out[0] = 0x01
            iv.copyInto(out, 1)
            encryptedWithTag.copyInto(out, 1 + iv.size)
            return out
        }

        internal fun parseAesGcmFrame(ciphertext: ByteArray): Pair<ByteArray, ByteArray>? {
            if (ciphertext.size < 1 + 12 + 16 || ciphertext[0] != 0x01.toByte()) return null
            return ciphertext.copyOfRange(1, 13) to ciphertext.copyOfRange(13, ciphertext.size)
        }

        internal fun shouldAttemptStrongBox(sdkInt: Int, protection: KeyProtectionLevel): Boolean =
            sdkInt >= Build.VERSION_CODES.P && protection != KeyProtectionLevel.SOFTWARE_ALLOWED

        internal fun resolveSecurityLevel(
            isStrongBox: Boolean,
            isInsideSecureHardware: Boolean,
        ): HardwareSecurityLevel = when {
            !isInsideSecureHardware -> HardwareSecurityLevel.SOFTWARE
            isStrongBox -> HardwareSecurityLevel.STRONGBOX
            else -> HardwareSecurityLevel.TEE
        }

        internal fun mapVaultFailure(t: Throwable, isBiometricInvalidated: Boolean): VaultException = when {
            t is VaultException -> t
            isBiometricInvalidated -> VaultException.BiometricInvalidatedException(
                t.message ?: "Biometric enrollment changed",
                t,
            )
            else -> VaultException.VaultOperationException(t.message ?: "AndroidKeyStore operation failed", t)
        }
    }
}
