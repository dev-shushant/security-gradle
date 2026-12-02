package com.apparmorx.vault

public enum class KeyAlgorithm {
    EC_P256,
}

public enum class KeyProtectionLevel {
    /** Uses StrongBox / Secure Enclave when available, falling back to TEE, failing if software-only. */
    HARDWARE_PREFERRED,

    /** Requires confirmed hardware isolation (StrongBox/TEE or Secure Enclave); fails otherwise. */
    HARDWARE_STRICT,

    /** Binds key usage to the currently enrolled biometric set (invalidated on re-enrollment). */
    BIOMETRY_CURRENT_SET,

    /** Explicitly allows software-backed keys (useful for JVM tests or non-hardware targets). */
    SOFTWARE_ALLOWED,
}

public enum class HardwareSecurityLevel {
    STRONGBOX,
    SECURE_ENCLAVE,
    TEE,
    SOFTWARE,
}

public data class BiometricPromptConfig(
    val title: String,
    val subtitle: String? = null,
    val description: String? = null,
)

public data class KeyMetadata(
    val alias: String,
    val algorithm: KeyAlgorithm,
    val protection: KeyProtectionLevel,
    val securityLevel: HardwareSecurityLevel,
    val hardwareBacked: Boolean,
    val publicKeyDer: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyMetadata) return false
        return alias == other.alias &&
            algorithm == other.algorithm &&
            protection == other.protection &&
            securityLevel == other.securityLevel &&
            hardwareBacked == other.hardwareBacked &&
            publicKeyDer.contentEquals(other.publicKeyDer)
    }

    override fun hashCode(): Int {
        var result = alias.hashCode()
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + protection.hashCode()
        result = 31 * result + securityLevel.hashCode()
        result = 31 * result + hardwareBacked.hashCode()
        result = 31 * result + publicKeyDer.contentHashCode()
        return result
    }
}

public data class SignatureResult(
    val keyAlias: String,
    val signatureDer: ByteArray,
    val securityLevel: HardwareSecurityLevel,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignatureResult) return false
        return keyAlias == other.keyAlias &&
            signatureDer.contentEquals(other.signatureDer) &&
            securityLevel == other.securityLevel
    }

    override fun hashCode(): Int {
        var result = keyAlias.hashCode()
        result = 31 * result + signatureDer.contentHashCode()
        result = 31 * result + securityLevel.hashCode()
        return result
    }
}

public data class EncryptedPayload(
    val keyAlias: String,
    val ciphertext: ByteArray,
    val securityLevel: HardwareSecurityLevel,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedPayload) return false
        return keyAlias == other.keyAlias &&
            ciphertext.contentEquals(other.ciphertext) &&
            securityLevel == other.securityLevel
    }

    override fun hashCode(): Int {
        var result = keyAlias.hashCode()
        result = 31 * result + ciphertext.contentHashCode()
        result = 31 * result + securityLevel.hashCode()
        return result
    }
}

public sealed class VaultException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {
    public class KeyUnavailableException(message: String, cause: Throwable? = null) :
        VaultException(message, cause)

    public class BiometricInvalidatedException(message: String, cause: Throwable? = null) :
        VaultException(message, cause)

    public class VaultOperationException(message: String, cause: Throwable? = null) :
        VaultException(message, cause)
}

/**
 * Hardware-backed asymmetric signing and authenticated encryption vault across Android Keystore
 * (StrongBox/TEE), Apple Secure Enclave / Keychain, and JVM software fallback (when explicitly allowed).
 */
public interface HardwareKeyVault {
    public suspend fun ensureKeyPair(
        alias: String,
        algorithm: KeyAlgorithm = KeyAlgorithm.EC_P256,
        protection: KeyProtectionLevel = KeyProtectionLevel.HARDWARE_PREFERRED,
    ): Result<KeyMetadata>

    public suspend fun sign(
        alias: String,
        payload: ByteArray,
        promptConfig: BiometricPromptConfig? = null,
    ): Result<SignatureResult>

    public suspend fun encrypt(
        alias: String,
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0),
        protection: KeyProtectionLevel = KeyProtectionLevel.HARDWARE_PREFERRED,
        promptConfig: BiometricPromptConfig? = null,
    ): Result<EncryptedPayload>

    public suspend fun decrypt(
        alias: String,
        ciphertext: ByteArray,
        associatedData: ByteArray = ByteArray(0),
        promptConfig: BiometricPromptConfig? = null,
    ): Result<ByteArray>

    public suspend fun exportPublicKeyDer(alias: String): Result<ByteArray>

    public suspend fun deleteKey(alias: String): Result<Unit>
}

public object EcP256SpkiCodec {
    // ASN.1 SubjectPublicKeyInfo prefix for id-ecPublicKey (1.2.840.10045.2.1) + secp256r1 (1.2.840.10045.3.1.7)
    private val P256_SPKI_HEADER = byteArrayOf(
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    )

    public fun wrapUncompressedPointToSpkiDer(x963Bytes: ByteArray): ByteArray? {
        if (x963Bytes.size != 65 || x963Bytes[0] != 0x04.toByte()) return null
        return P256_SPKI_HEADER + x963Bytes
    }
}
