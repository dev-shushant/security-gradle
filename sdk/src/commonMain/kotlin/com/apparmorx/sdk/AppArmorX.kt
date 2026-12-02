package com.apparmorx.sdk

import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResilienceMode
import com.apparmorx.attest.ktor.AppArmorXAttestation
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.SecurityPosture
import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestPersistence
import com.apparmorx.pinning.PinManifestStore
import com.apparmorx.pinning.ktor.AppArmorXHttpEngine
import com.apparmorx.pinning.ktor.AppArmorXPinning
import com.apparmorx.pinning.ktor.PinnedHttpClientHandle
import com.apparmorx.pinning.ktor.AppArmorXPinningConfig
import com.apparmorx.pinning.ktor.currentEpochSeconds
import com.apparmorx.policy.DefaultSignedManifestVerifier
import com.apparmorx.policy.ManifestRejectReason
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.SignedPolicy
import com.apparmorx.policy.SignedManifestVerifier
import com.apparmorx.policy.ThreatPolicy
import com.apparmorx.rasp.PostureDetector
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.rasp.RaspEngine
import com.apparmorx.telemetry.InMemoryQueueStorage
import com.apparmorx.telemetry.OfflineEventQueue
import com.apparmorx.telemetry.QueueStorage
import com.apparmorx.telemetry.TelemetryDispatcher
import com.apparmorx.telemetry.TelemetrySink
import com.apparmorx.telemetry.TelemetryTransport
import com.apparmorx.vault.HardwareKeyVault
import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.request.HttpRequestBuilder
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlin.concurrent.Volatile

public class AppArmorXConfig {
    public var raspConfig: RaspConfig = RaspConfig()
    public var additionalDetectors: List<PostureDetector> = emptyList()
    public var ed25519PublicKey: String = ""
    public var bundledSignedPolicyBytes: ByteArray? = null
    public var bundledSignedManifestBytes: ByteArray? = null
    public var initialPinManifest: PinManifest? = null
    public var minimumPolicySequence: Long = 0L
    public var minimumManifestSequence: Long = 0L
    public var remoteManifestUrl: String = ""
    public var pinFailureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED
    public var allowSinglePin: Boolean = false
    public var clientIdentityAlias: String? = null
    public var manifestCachePersistence: PinManifestPersistence? = null
    public var autoRefreshBeforeExpirySec: Long = 86_400L
    public var autoRefreshCooldownSec: Long = 60L
    public var attestationResilienceMode: AttestationResilienceMode = AttestationResilienceMode.BEST_EFFORT_WITH_UNAVAILABLE
    public var telemetryQueueCapacity: Int = OfflineEventQueue.DEFAULT_MAX_CAPACITY
    public var telemetrySink: TelemetrySink? = null
    public var debuggable: Boolean = false
    public var customVault: HardwareKeyVault? = null
    public var customAttestationProvider: AttestationProvider? = null
    public var customQueueStorage: QueueStorage? = null
    public var manifestVerifier: SignedManifestVerifier = DefaultSignedManifestVerifier
    public var clockMillis: () -> Long = { currentEpochSeconds() * 1000L }
    public var onPinEvaluation: (PinEvaluationResult) -> Unit = {}

    /** Optional Android Google Cloud project number for Play Integrity Standard API. */
    public var playIntegrityCloudProjectNumber: Long = 0L

    /** Use `persistentKeys = false` only inside unentitled iOS Simulator test runners. */
    public var applePersistentKeychain: Boolean = true
}

public class AppArmorXClient(
    public val rasp: RaspEngine,
    public val vault: HardwareKeyVault,
    public val pinManifestStore: PinManifestStore,
    public val attestation: AttestationProvider,
    public val telemetryQueue: OfflineEventQueue,
    private val config: AppArmorXConfig,
) {
    private val _posture: MutableStateFlow<SecurityPosture> = MutableStateFlow(rasp.scan().let { rasp.evaluatePosture(it) })
    public val posture: StateFlow<SecurityPosture> = _posture.asStateFlow()

    public var policyFloorSequence: Long = config.minimumPolicySequence
        private set

    public var activePolicy: ThreatPolicy? = null
        private set

    /**
     * Zero-boilerplate Ktor [HttpClient] pre-configured with TLS SPKI pinning, mTLS (if configured),
     * automatic near-expiry manifest refresh, and hardware-backed request attestation.
     */
    public val httpClient: HttpClient by lazy { createHttpClient() }

    init {
        config.bundledSignedManifestBytes?.let { bytes ->
            applySignedPinManifest(bytes, config.clockMillis() / 1000L)
        }
        config.bundledSignedPolicyBytes?.let { bytes ->
            applySignedPolicy(bytes, config.clockMillis() / 1000L)
        }
    }

    public fun scan(): SecurityPosture {
        val snapshot = rasp.scan(policySequence = activePolicy?.sequence ?: policyFloorSequence)
        val evaluated = rasp.evaluatePosture(snapshot, nowMillis = config.clockMillis())
        _posture.value = evaluated
        config.telemetrySink?.onPosture(evaluated)
        return evaluated
    }

    public fun applySignedPinManifest(
        envelopeBytes: ByteArray,
        nowEpochSec: Long = config.clockMillis() / 1000L,
    ): ManifestVerificationResult<PinManifest> =
        pinManifestStore.applySignedManifest(envelopeBytes, nowEpochSec)

    public suspend fun refreshPins(
        force: Boolean = true,
        clientOverride: HttpClient? = null,
    ): ManifestVerificationResult<PinManifest>? {
        val targetClient = clientOverride ?: httpClient
        val handle = PinnedHttpClientHandle(
            client = targetClient,
            store = pinManifestStore,
            config = AppArmorXPinningConfig().apply {
                ed25519PublicKey = config.ed25519PublicKey
                remoteManifestUrl = config.remoteManifestUrl
                autoRefreshBeforeExpirySec = config.autoRefreshBeforeExpirySec
                autoRefreshCooldownSec = config.autoRefreshCooldownSec
                clockEpochSec = { config.clockMillis() / 1000L }
            },
        )
        return handle.refreshManifestIfNeeded(force = force)
    }

    public fun applySignedPolicy(
        envelopeBytes: ByteArray,
        nowEpochSec: Long = config.clockMillis() / 1000L,
    ): ManifestVerificationResult<ThreatPolicy> {
        return try {
            val verified = SignedPolicy.verify(
                envelope = envelopeBytes,
                publicKey = config.ed25519PublicKey,
                minimumSequence = policyFloorSequence,
                now = nowEpochSec,
            )
            activePolicy = verified
            if (verified.sequence > policyFloorSequence) {
                policyFloorSequence = verified.sequence
            }
            ManifestVerificationResult.Verified(verified)
        } catch (err: IllegalArgumentException) {
            ManifestVerificationResult.Rejected(
                ManifestRejectReason.INVALID_ENVELOPE,
                err.message ?: "Policy verification failed",
            )
        }
    }

    public fun createTelemetryDispatcher(
        transport: TelemetryTransport,
    ): TelemetryDispatcher = TelemetryDispatcher(
        queue = telemetryQueue,
        transport = transport,
        clockMs = config.clockMillis,
    )

    public fun createHttpClient(
        routeMatcher: (HttpRequestBuilder) -> Boolean = { true },
        engineOverride: HttpClientEngine? = null,
        configure: HttpClientConfig<*>.() -> Unit = {},
    ): HttpClient {
        val engine = engineOverride ?: AppArmorXHttpEngine.create(
            store = pinManifestStore,
            failureMode = config.pinFailureMode,
            clockEpochSec = { config.clockMillis() / 1000L },
            onEvaluation = config.onPinEvaluation,
            clientIdentityAlias = config.clientIdentityAlias,
        )
        return HttpClient(engine) {
            install(AppArmorXPinning) {
                ed25519PublicKey = config.ed25519PublicKey
                initialManifest = pinManifestStore.currentManifest()
                minimumSequence = pinManifestStore.minimumSequence()
                remoteManifestUrl = config.remoteManifestUrl
                failureMode = config.pinFailureMode
                allowSinglePin = config.allowSinglePin
                clientIdentityAlias = config.clientIdentityAlias
                manifestCachePersistence = config.manifestCachePersistence
                externalStore = pinManifestStore
                autoRefreshBeforeExpirySec = config.autoRefreshBeforeExpirySec
                autoRefreshCooldownSec = config.autoRefreshCooldownSec
                verifier = config.manifestVerifier
                clockEpochSec = { config.clockMillis() / 1000L }
                onEvaluation = config.onPinEvaluation
            }
            install(AppArmorXAttestation) {
                provider = attestation
                resilienceMode = config.attestationResilienceMode
                isHighRiskDevice = { posture.value.state != ProtectionState.READY }
                this.routeMatcher = routeMatcher
                clockEpochSec = { config.clockMillis() / 1000L }
            }
            configure()
        }
    }
}

public object AppArmorX {
    @Volatile
    private var sharedClient: AppArmorXClient? = null

    public fun registerShared(client: AppArmorXClient): AppArmorXClient {
        sharedClient = client
        return client
    }

    public fun current(): AppArmorXClient? = sharedClient

    public fun requireCurrent(): AppArmorXClient =
        sharedClient ?: error("AppArmorX has not been initialized. Call AppArmorX.initAndroid(context) or AppArmorX.initApple() first.")

    public val httpClient: HttpClient
        get() = requireCurrent().httpClient

    public fun scan(): SecurityPosture = requireCurrent().scan()

    public fun resetShared() {
        sharedClient = null
    }

    public fun createCustom(
        detectors: List<PostureDetector>,
        vault: HardwareKeyVault,
        attestation: AttestationProvider,
        queueStorage: QueueStorage = InMemoryQueueStorage(),
        configure: AppArmorXConfig.() -> Unit = {},
    ): AppArmorXClient {
        val cfg = AppArmorXConfig().apply(configure)
        val combinedDetectors = detectors + cfg.additionalDetectors
        val engine = RaspEngine(
            detectors = combinedDetectors,
            requiredChecks = cfg.raspConfig.requiredChecks,
            enforcement = cfg.raspConfig.enforcement,
            staleWindowMs = cfg.raspConfig.staleWindowMs,
            clockMillis = cfg.clockMillis,
        )
        val pinStore = PinManifestStore(
            publicKeyDerBase64 = cfg.ed25519PublicKey,
            initialMinimumSequence = cfg.minimumManifestSequence,
            initialManifest = cfg.initialPinManifest,
            verifier = cfg.manifestVerifier,
            allowSinglePin = cfg.allowSinglePin,
            persistence = cfg.manifestCachePersistence,
            initialNowEpochSec = cfg.clockMillis() / 1000L,
        )
        val queue = OfflineEventQueue(queueStorage, maxCapacity = cfg.telemetryQueueCapacity)
        return AppArmorXClient(
            rasp = engine,
            vault = vault,
            pinManifestStore = pinStore,
            attestation = attestation,
            telemetryQueue = queue,
            config = cfg,
        )
    }
}
