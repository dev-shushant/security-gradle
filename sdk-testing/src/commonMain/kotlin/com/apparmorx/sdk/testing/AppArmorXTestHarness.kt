package com.apparmorx.sdk.testing

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.CanonicalRequestBinding
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProbeEngine
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.Status
import com.apparmorx.policy.CryptoPrimitives
import com.apparmorx.rasp.PostureDetector
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.AppArmorXClient
import com.apparmorx.sdk.AppArmorXConfig
import com.apparmorx.telemetry.InMemoryQueueStorage
import com.apparmorx.vault.BiometricPromptConfig
import com.apparmorx.vault.EncryptedPayload
import com.apparmorx.vault.HardwareSecurityLevel
import com.apparmorx.vault.HardwareKeyVault
import com.apparmorx.vault.KeyAlgorithm
import com.apparmorx.vault.KeyMetadata
import com.apparmorx.vault.KeyProtectionLevel
import com.apparmorx.vault.SignatureResult
import com.apparmorx.vault.VaultException

public class FakePostureDetector(
    override val id: String = "fake-rasp",
    public var items: List<EvidenceItem> = listOf(
        EvidenceItem(checkId = "native-engine", engine = ProbeEngine.KOTLIN, status = Status.CLEAR),
    ),
) : PostureDetector {
    override fun detect(): List<EvidenceItem> = items
}

public class FakeHardwareKeyVault(
    public var securityLevel: HardwareSecurityLevel = HardwareSecurityLevel.TEE,
    public var hardwareBacked: Boolean = true,
) : HardwareKeyVault {
    private val aliases = mutableMapOf<String, KeyMetadata>()

    override suspend fun ensureKeyPair(
        alias: String,
        algorithm: KeyAlgorithm,
        protection: KeyProtectionLevel,
    ): Result<KeyMetadata> {
        if (protection == KeyProtectionLevel.HARDWARE_STRICT && !hardwareBacked) {
            return Result.failure(VaultException.KeyUnavailableException("fake-hardware-unavailable"))
        }
        val meta = aliases.getOrPut(alias) {
            KeyMetadata(
                alias = alias,
                algorithm = algorithm,
                protection = protection,
                securityLevel = securityLevel,
                hardwareBacked = hardwareBacked,
                publicKeyDer = CryptoPrimitives.sha256(alias.encodeToByteArray()),
            )
        }
        return Result.success(meta)
    }

    override suspend fun sign(
        alias: String,
        payload: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<SignatureResult> {
        if (alias !in aliases) return Result.failure(VaultException.VaultOperationException("missing $alias"))
        return Result.success(
            SignatureResult(
                keyAlias = alias,
                signatureDer = CryptoPrimitives.sha256(payload),
                securityLevel = securityLevel,
            ),
        )
    }

    override suspend fun encrypt(
        alias: String,
        plaintext: ByteArray,
        associatedData: ByteArray,
        protection: KeyProtectionLevel,
        promptConfig: BiometricPromptConfig?,
    ): Result<EncryptedPayload> {
        ensureKeyPair(alias, KeyAlgorithm.EC_P256, protection).getOrElse { return Result.failure(it) }
        val tag = CryptoPrimitives.sha256(alias.encodeToByteArray() + associatedData)
        val xored = ByteArray(plaintext.size) { i -> (plaintext[i].toInt() xor tag[i % tag.size].toInt()).toByte() }
        return Result.success(EncryptedPayload(alias, tag + xored, securityLevel))
    }

    override suspend fun decrypt(
        alias: String,
        ciphertext: ByteArray,
        associatedData: ByteArray,
        promptConfig: BiometricPromptConfig?,
    ): Result<ByteArray> {
        if (alias !in aliases) return Result.failure(VaultException.KeyUnavailableException("missing $alias"))
        val expectedTag = CryptoPrimitives.sha256(alias.encodeToByteArray() + associatedData)
        if (ciphertext.size < expectedTag.size || !ciphertext.copyOfRange(0, expectedTag.size).contentEquals(expectedTag)) {
            return Result.failure(VaultException.VaultOperationException("fake AAD/tag mismatch"))
        }
        val body = ciphertext.copyOfRange(expectedTag.size, ciphertext.size)
        return Result.success(ByteArray(body.size) { i -> (body[i].toInt() xor expectedTag[i % expectedTag.size].toInt()).toByte() })
    }

    override suspend fun exportPublicKeyDer(alias: String): Result<ByteArray> =
        aliases[alias]?.let { Result.success(it.publicKeyDer) }
            ?: Result.failure(VaultException.VaultOperationException("missing $alias"))

    override suspend fun deleteKey(alias: String): Result<Unit> {
        aliases.remove(alias)
        return Result.success(Unit)
    }
}

public class FakeAttestationProvider(
    override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY,
    public var mode: Mode = Mode.SUCCESS,
) : AttestationProvider {
    public enum class Mode { SUCCESS, UNAVAILABLE, FAILURE }

    override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult = when (mode) {
        Mode.SUCCESS -> AttestationResult.Success(platformId, "fake-token-${context.nonceUuid}", "fake-kid", context)
        Mode.UNAVAILABLE -> AttestationResult.Unavailable(platformId, "fake-unavailable", context)
        Mode.FAILURE -> AttestationResult.Failure(platformId, "fake-failure", context)
    }
}

public object AppArmorXTestHarness {
    public fun create(
        detector: FakePostureDetector = FakePostureDetector(),
        vault: FakeHardwareKeyVault = FakeHardwareKeyVault(),
        attestation: FakeAttestationProvider = FakeAttestationProvider(),
        configure: AppArmorXConfig.() -> Unit = {},
    ): AppArmorXClient = AppArmorX.createCustom(
        detectors = listOf(detector),
        vault = vault,
        attestation = attestation,
        queueStorage = InMemoryQueueStorage(),
        configure = {
            raspConfig = RaspConfig(requiredChecks = setOf("native-engine"))
            clockMillis = { 1_750_000_000_000L }
            configure()
        },
    )

    public fun simulateThreat(detector: FakePostureDetector, checkId: String = "native-frida-port") {
        detector.items = listOf(
            EvidenceItem(checkId = checkId, engine = ProbeEngine.NATIVE_SYSCALL, status = Status.DETECTED),
        )
    }

    public fun verifyRestricted(client: AppArmorXClient): Boolean =
        client.scan().state == ProtectionState.RESTRICTED
}
