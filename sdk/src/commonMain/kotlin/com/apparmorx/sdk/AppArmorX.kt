package com.apparmorx.sdk

import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResilienceMode
import com.apparmorx.attest.ktor.AppArmorXAttestation
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.SecurityPosture
import com.apparmorx.core.model.SecuritySnapshot
import com.apparmorx.core.model.TelemetryDetail
import com.apparmorx.core.model.resolveEnforcementAction
import com.apparmorx.core.model.shouldKillOnConfirmedHooking
import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestPersistence
import com.apparmorx.pinning.PinManifestStore
import com.apparmorx.pinning.ktor.AppArmorXHttpEngine
import com.apparmorx.pinning.ktor.AppArmorXPinning
import com.apparmorx.pinning.ktor.AppArmorXPinningConfig
import com.apparmorx.pinning.ktor.PinnedHttpClientHandle
import com.apparmorx.pinning.ktor.currentEpochSeconds
import com.apparmorx.policy.DefaultSignedManifestVerifier
import com.apparmorx.policy.ManifestRejectReason
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.SignedManifestVerifier
import com.apparmorx.policy.SignedPolicy
import com.apparmorx.policy.ThreatPolicy
import com.apparmorx.rasp.PostureDetector
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.rasp.RaspEngine
import com.apparmorx.telemetry.InMemoryQueueStorage
import com.apparmorx.telemetry.OfflineEventQueue
import com.apparmorx.telemetry.OtlpLogExporter
import com.apparmorx.telemetry.QueueStorage
import com.apparmorx.telemetry.SecurityEvent
import com.apparmorx.telemetry.TelemetryDispatcher
import com.apparmorx.telemetry.TelemetryEvents
import com.apparmorx.telemetry.TelemetryHeaders
import com.apparmorx.telemetry.TelemetryLock
import com.apparmorx.telemetry.TelemetrySink
import com.apparmorx.telemetry.TelemetryTransport
import com.apparmorx.telemetry.validateTelemetryHeader
import com.apparmorx.vault.HardwareKeyVault
import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.concurrent.Volatile
import kotlin.math.min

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
    public var telemetryEndpoint: String = ""
    public var telemetryHmacKey: String = ""
    public var telemetryServiceName: String = "apparmorx-sdk"
    public var telemetryApplicationId: String = "unknown"
    public var telemetryHeaders: Map<String, String> = emptyMap()
    public var telemetryDetail: TelemetryDetail = TelemetryDetail.STANDARD
    public var telemetryOsVersion: Int = 0
    public var telemetryAbi: String = "unknown"
    public var customTelemetryTransport: TelemetryTransport? = null
    public var secureScreen: Boolean = false
    public var filterTouches: Boolean = false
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

    internal var onConfirmedHookingTerminate: (() -> Unit)? = null
    internal var onConfirmedHookingEvidence: ((List<EvidenceItem>) -> Unit)? = null
    internal var onCloseHook: (() -> Unit)? = null
}

public class AppArmorXClient(
    public val rasp: RaspEngine,
    public val vault: HardwareKeyVault,
    public val pinManifestStore: PinManifestStore,
    public val attestation: AttestationProvider,
    public val telemetryQueue: OfflineEventQueue,
    private val config: AppArmorXConfig,
) {
    private val lifecycleLock = TelemetryLock()
    private val telemetryEndpointTrimmed: String = config.telemetryEndpoint.trim()
    private val telemetryHeadersSnapshot: Map<String, String> = config.telemetryHeaders.toMap()

    @Volatile
    private var _httpClient: HttpClient? = null

    @Volatile
    private var _telemetryHttpClient: HttpClient? = null

    @Volatile
    private var monitoringJob: Job? = null

    @Volatile
    private var closed: Boolean = false

    private val _posture: MutableStateFlow<SecurityPosture> = MutableStateFlow(rasp.scan().let { rasp.evaluatePosture(it) })
    public val posture: StateFlow<SecurityPosture> = _posture.asStateFlow()

    public var policyFloorSequence: Long = config.minimumPolicySequence
        private set

    public var activePolicy: ThreatPolicy? = null
        private set

    private sealed interface TelemetryCmd {
        class Send(val jsonBody: String) : TelemetryCmd
        class Flush(val ack: CompletableDeferred<Unit>) : TelemetryCmd
    }

    private val telemetryScope: CoroutineScope?
    private val telemetryChannel: Channel<TelemetryCmd>?
    private val customTelemetryDispatcher: TelemetryDispatcher?

    /**
     * Zero-boilerplate Ktor [HttpClient] pre-configured with TLS SPKI pinning, mTLS (if configured),
     * automatic near-expiry manifest refresh, and hardware-backed request attestation.
     */
    public val httpClient: HttpClient
        get() = _httpClient ?: lifecycleLock.withLock {
            _httpClient ?: createHttpClient().also { _httpClient = it }
        }

    init {
        if (telemetryEndpointTrimmed.isNotEmpty()) {
            require(telemetryEndpointTrimmed.startsWith("https://")) {
                "Telemetry endpoint must be HTTPS"
            }
            telemetryHeadersSnapshot.forEach { (name, value) -> validateTelemetryHeader(name, value) }
        }
        config.bundledSignedManifestBytes?.let { bytes ->
            applySignedPinManifest(bytes, config.clockMillis() / 1000L)
        }
        config.bundledSignedPolicyBytes?.let { bytes ->
            applySignedPolicy(bytes, config.clockMillis() / 1000L)
        }

        if (telemetryEndpointTrimmed.isNotEmpty()) {
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val channel = Channel<TelemetryCmd>(capacity = 64)
            val dispatcher = config.customTelemetryTransport?.let { transport ->
                TelemetryDispatcher(
                    queue = telemetryQueue,
                    transport = transport,
                    clockMs = config.clockMillis,
                )
            }
            telemetryScope = scope
            telemetryChannel = channel
            customTelemetryDispatcher = dispatcher
            startTelemetryWorker(scope, channel, dispatcher)
        } else {
            telemetryScope = null
            telemetryChannel = null
            customTelemetryDispatcher = null
        }
    }

    public fun scan(): SecurityPosture {
        val snapshot = rasp.scan(policySequence = activePolicy?.sequence ?: policyFloorSequence)
        val evaluated = rasp.evaluatePosture(snapshot, nowMillis = config.clockMillis())
        _posture.value = evaluated
        config.telemetrySink?.onPosture(evaluated)

        val channel = telemetryChannel
        if (!closed && channel != null && telemetryEndpointTrimmed.isNotEmpty()) {
            val event = buildTelemetryEvent(snapshot, evaluated)
            val jsonBody = OtlpLogExporter.toOtlpLogsJson(event, serviceName = config.telemetryServiceName)
            if (channel.trySend(TelemetryCmd.Send(jsonBody)).isFailure) {
                telemetryQueue.enqueue(jsonBody)
            }
        }

        if (!config.debuggable &&
            config.raspConfig.enforcement.killOnConfirmedHooking &&
            shouldKillOnConfirmedHooking(evaluated.evidence, config.raspConfig.enforcement, config.debuggable)
        ) {
            config.onConfirmedHookingTerminate?.invoke()
            config.onConfirmedHookingEvidence?.invoke(evaluated.evidence)
        }

        return evaluated
    }

    public fun startMonitoring(
        scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
        intervalMs: Long = 5_000L,
    ): Job {
        require(intervalMs >= 250L) { "intervalMs must be at least 250ms" }
        monitoringJob?.cancel()
        val job = scope.launch {
            while (isActive) {
                scan()
                delay(intervalMs)
            }
        }
        monitoringJob = job
        return job
    }

    public fun stopMonitoring() {
        monitoringJob?.cancel()
        monitoringJob = null
    }

    public suspend fun flushTelemetry() {
        val channel = telemetryChannel ?: return
        if (closed) return
        val ack = CompletableDeferred<Unit>()
        try {
            channel.send(TelemetryCmd.Flush(ack))
            ack.await()
        } catch (_: Exception) {
            ack.cancel()
        }
    }

    public fun close() {
        if (closed) return
        closed = true
        stopMonitoring()
        telemetryChannel?.close()
        telemetryScope?.cancel()
        _httpClient?.close()
        _httpClient = null
        _telemetryHttpClient?.close()
        _telemetryHttpClient = null
        config.onCloseHook?.invoke()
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

    private fun getOrCreateTelemetryHttpClient(): HttpClient =
        _telemetryHttpClient ?: lifecycleLock.withLock {
            _telemetryHttpClient ?: HttpClient(
                AppArmorXHttpEngine.create(
                    store = pinManifestStore,
                    failureMode = config.pinFailureMode,
                    clockEpochSec = { config.clockMillis() / 1000L },
                    onEvaluation = config.onPinEvaluation,
                    clientIdentityAlias = config.clientIdentityAlias,
                ),
            ) {
                followRedirects = false
            }.also { _telemetryHttpClient = it }
        }

    private fun startTelemetryWorker(
        scope: CoroutineScope,
        channel: Channel<TelemetryCmd>,
        dispatcher: TelemetryDispatcher?,
    ) {
        scope.launch {
            var consecutiveFailures = 0
            var circuitBreakerUntilMs = 0L

            suspend fun sendOverKtor(jsonBody: String): Boolean {
                val now = config.clockMillis()
                if (now < circuitBreakerUntilMs) {
                    telemetryQueue.enqueue(jsonBody)
                    return false
                }
                return try {
                    val bodyBytes = jsonBody.encodeToByteArray()
                    val response = getOrCreateTelemetryHttpClient().post(telemetryEndpointTrimmed) {
                        contentType(ContentType.Application.Json)
                        header(TelemetryHeaders.TIMESTAMP, (now / 1000L).toString())
                        if (config.telemetryHmacKey.isNotEmpty()) {
                            header(
                                TelemetryHeaders.SIGNATURE,
                                TelemetryHeaders.computeSignatureHeader(config.telemetryHmacKey, bodyBytes),
                            )
                        }
                        telemetryHeadersSnapshot.forEach { (name, value) -> header(name, value) }
                        setBody(jsonBody)
                    }
                    if (!response.status.isSuccess()) {
                        error("Telemetry endpoint returned HTTP ${response.status.value}")
                    }
                    consecutiveFailures = 0
                    circuitBreakerUntilMs = 0L
                    true
                } catch (_: Exception) {
                    telemetryQueue.enqueue(jsonBody)
                    val failures = ++consecutiveFailures
                    if (failures >= TelemetryDispatcher.CIRCUIT_BREAKER_THRESHOLD) {
                        val exponent = min(failures - 1, 6).coerceAtLeast(0)
                        val delayMs = TelemetryDispatcher.BASE_BACKOFF_MS * (1L shl exponent)
                        circuitBreakerUntilMs = now + min(delayMs, TelemetryDispatcher.MAX_BACKOFF_MS)
                    }
                    false
                }
            }

            suspend fun flushQueuedOverKtor() {
                val now = config.clockMillis()
                if (now < circuitBreakerUntilMs) return
                val batch = telemetryQueue.popBatch(TelemetryDispatcher.DEFAULT_FLUSH_BATCH_SIZE)
                for ((index, queued) in batch.withIndex()) {
                    try {
                        val bodyBytes = queued.encodeToByteArray()
                        val response = getOrCreateTelemetryHttpClient().post(telemetryEndpointTrimmed) {
                            contentType(ContentType.Application.Json)
                            header(TelemetryHeaders.TIMESTAMP, (now / 1000L).toString())
                            if (config.telemetryHmacKey.isNotEmpty()) {
                                header(
                                    TelemetryHeaders.SIGNATURE,
                                    TelemetryHeaders.computeSignatureHeader(config.telemetryHmacKey, bodyBytes),
                                )
                            }
                            telemetryHeadersSnapshot.forEach { (name, value) -> header(name, value) }
                            setBody(queued)
                        }
                        if (!response.status.isSuccess()) {
                            error("Telemetry endpoint returned HTTP ${response.status.value}")
                        }
                    } catch (_: Exception) {
                        for (remaining in batch.subList(index, batch.size)) {
                            telemetryQueue.enqueue(remaining)
                        }
                        val failures = ++consecutiveFailures
                        val exponent = min(failures - 1, 6).coerceAtLeast(0)
                        val delayMs = TelemetryDispatcher.BASE_BACKOFF_MS * (1L shl exponent)
                        circuitBreakerUntilMs = now + min(delayMs, TelemetryDispatcher.MAX_BACKOFF_MS)
                        break
                    }
                }
            }

            suspend fun processSend(jsonBody: String) {
                if (dispatcher != null) {
                    dispatcher.dispatchOrQueue(
                        endpoint = telemetryEndpointTrimmed,
                        jsonBody = jsonBody,
                        hmacKey = config.telemetryHmacKey,
                        headers = telemetryHeadersSnapshot,
                    )
                } else {
                    if (sendOverKtor(jsonBody)) {
                        flushQueuedOverKtor()
                    }
                }
            }

            for (cmd in channel) {
                when (cmd) {
                    is TelemetryCmd.Send -> processSend(cmd.jsonBody)
                    is TelemetryCmd.Flush -> {
                        try {
                            if (dispatcher != null) {
                                dispatcher.flushQueuedEvents(
                                    endpoint = telemetryEndpointTrimmed,
                                    hmacKey = config.telemetryHmacKey,
                                    headers = telemetryHeadersSnapshot,
                                )
                            } else {
                                flushQueuedOverKtor()
                            }
                        } finally {
                            cmd.ack.complete(Unit)
                        }
                    }
                }
            }
        }
    }

    private fun buildTelemetryEvent(snapshot: SecuritySnapshot, posture: SecurityPosture): SecurityEvent {
        val detected = TelemetryEvents.incidentChecks(snapshot)
        val eventId = nextEventId()
        val base = SecurityEvent(
            eventId = eventId,
            timestampSeconds = posture.generatedAtEpochMs / 1000L,
            applicationId = config.telemetryApplicationId,
            policySequence = posture.policySequence,
            detectedChecks = detected,
            osVersion = config.telemetryOsVersion,
            abi = config.telemetryAbi,
            eventType = if (detected.isNotEmpty()) "incident" else "posture",
        )
        if (config.telemetryDetail == TelemetryDetail.MINIMAL) return base
        val standard = base.copy(
            protectionState = posture.state.name,
            enforcementAction = resolveEnforcementAction(posture.state, snapshot.enforcement).name,
            unavailableChecks = snapshot.evidence.filter { it.status == com.apparmorx.core.model.Status.UNAVAILABLE }.map { it.checkId },
            advisoryFindings = snapshot.evidence
                .filter { it.status == com.apparmorx.core.model.Status.DETECTED && (it.isAdvisory || it.checkId in com.apparmorx.core.model.ADVISORY_CHECKS) }
                .map { it.checkId },
            debuggableBuild = config.debuggable,
        )
        if (config.telemetryDetail == TelemetryDetail.STANDARD) return standard
        return standard.copy(
            checks = snapshot.evidence.associate { it.checkId to it.status.name },
        )
    }

    private companion object {
        private val eventIdLock = TelemetryLock()
        private var nextSeq: Long = 1L

        private fun nextEventId(): String = eventIdLock.withLock { "evt-${nextSeq++}" }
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
        sharedClient?.close()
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
