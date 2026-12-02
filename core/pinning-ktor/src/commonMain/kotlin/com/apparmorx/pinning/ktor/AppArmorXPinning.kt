package com.apparmorx.pinning.ktor

import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestPersistence
import com.apparmorx.pinning.PinManifestStore
import com.apparmorx.policy.DefaultSignedManifestVerifier
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.SignedManifestVerifier
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.plugins.api.Send
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.client.request.get
import io.ktor.client.statement.readRawBytes
import io.ktor.http.isSuccess
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/**
 * Configuration for [AppArmorXPinning] and [AppArmorXHttpEngine].
 */
public class AppArmorXPinningConfig {
    public var ed25519PublicKey: String = ""
    public var bundledSignedManifestBytes: ByteArray? = null
    public var initialManifest: PinManifest? = null
    public var remoteManifestUrl: String = ""
    public var minimumSequence: Long = 0L
    public var failureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED
    public var allowSinglePin: Boolean = false
    public var clientIdentityAlias: String? = null
    public var manifestCachePersistence: PinManifestPersistence? = null
    public var externalStore: PinManifestStore? = null

    /**
     * Seconds before [PinManifest.expiresAtEpochSec] when requests automatically trigger a
     * background manifest refresh from [remoteManifestUrl]. Set `<= 0L` to disable auto-refresh.
     */
    public var autoRefreshBeforeExpirySec: Long = 86_400L

    /** Minimum interval between automatic refresh attempts to avoid hammering [remoteManifestUrl]. */
    public var autoRefreshCooldownSec: Long = 60L

    public var verifier: SignedManifestVerifier = DefaultSignedManifestVerifier
    public var clockEpochSec: () -> Long = { currentEpochSeconds() }
    public var onEvaluation: (PinEvaluationResult) -> Unit = {}
    public var onManifestUpdated: (ManifestVerificationResult<PinManifest>) -> Unit = {}
}

public expect fun currentEpochSeconds(): Long

/**
 * Creates a platform TLS-pinned Ktor [HttpClientEngine] backed by `OkHttp` +
 * `AppArmorXPinningTrustManager` on Android/JVM, and `Darwin` + `DarwinPinningEvaluator` on iOS
 * (avoiding KTOR-2651 silent pinning bypass). Supports optional hardware-backed mTLS via
 * [clientIdentityAlias].
 */
public expect object AppArmorXHttpEngine {
    public fun create(
        store: PinManifestStore,
        failureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED,
        clockEpochSec: () -> Long = { currentEpochSeconds() },
        onEvaluation: (PinEvaluationResult) -> Unit = {},
        clientIdentityAlias: String? = null,
    ): HttpClientEngine
}

/**
 * Convenience factory building a [PinManifestStore] (with optional persistent cold-start cache and
 * hardware mTLS identity) and wired pinned [HttpClient] together.
 */
public fun createPinnedHttpClient(
    configure: AppArmorXPinningConfig.() -> Unit,
): PinnedHttpClientHandle {
    val config = AppArmorXPinningConfig().apply(configure)
    val store = config.externalStore ?: PinManifestStore(
        publicKeyDerBase64 = config.ed25519PublicKey,
        initialMinimumSequence = config.minimumSequence,
        initialManifest = config.initialManifest,
        verifier = config.verifier,
        allowSinglePin = config.allowSinglePin,
        persistence = config.manifestCachePersistence,
        initialNowEpochSec = config.clockEpochSec(),
    )
    config.bundledSignedManifestBytes?.let { bundled ->
        val res = store.applySignedManifest(bundled, config.clockEpochSec())
        config.onManifestUpdated(res)
    }
    val engine = AppArmorXHttpEngine.create(
        store = store,
        failureMode = config.failureMode,
        clockEpochSec = config.clockEpochSec,
        onEvaluation = config.onEvaluation,
        clientIdentityAlias = config.clientIdentityAlias,
    )
    val client = HttpClient(engine) {
        install(AppArmorXPinning) {
            this.ed25519PublicKey = config.ed25519PublicKey
            this.remoteManifestUrl = config.remoteManifestUrl
            this.minimumSequence = config.minimumSequence
            this.failureMode = config.failureMode
            this.allowSinglePin = config.allowSinglePin
            this.clientIdentityAlias = config.clientIdentityAlias
            this.manifestCachePersistence = config.manifestCachePersistence
            this.externalStore = store
            this.autoRefreshBeforeExpirySec = config.autoRefreshBeforeExpirySec
            this.autoRefreshCooldownSec = config.autoRefreshCooldownSec
            this.verifier = config.verifier
            this.clockEpochSec = config.clockEpochSec
            this.onEvaluation = config.onEvaluation
            this.onManifestUpdated = config.onManifestUpdated
        }
    }
    return PinnedHttpClientHandle(client = client, store = store, config = config)
}

public class PinnedHttpClientHandle(
    public val client: HttpClient,
    public val store: PinManifestStore,
    private val config: AppArmorXPinningConfig,
) {
    private val refreshMutex = Mutex()
    @Volatile
    private var lastAttemptEpochSec: Long = Long.MIN_VALUE

    /**
     * Fetches and verifies a rotated [PinManifest] from the explicitly configured
     * [AppArmorXPinningConfig.remoteManifestUrl]. Never uses an implicit endpoint.
     */
    public suspend fun refreshManifest(): ManifestVerificationResult<PinManifest>? =
        refreshManifestIfNeeded(force = true)

    /**
     * Refreshes the manifest when [force] is true or when the active manifest is absent or within
     * [AppArmorXPinningConfig.autoRefreshBeforeExpirySec] of expiration (throttled by cooldown).
     */
    public suspend fun refreshManifestIfNeeded(
        force: Boolean = false,
        nowEpochSec: Long = config.clockEpochSec(),
    ): ManifestVerificationResult<PinManifest>? {
        val url = config.remoteManifestUrl.trim()
        if (url.isEmpty()) return null
        return refreshMutex.withLock {
            val now = config.clockEpochSec()
            val active = store.currentManifest()
            if (!force) {
                val margin = config.autoRefreshBeforeExpirySec
                val needsRefresh = active == null || (margin > 0L && now + margin >= active.expiresAtEpochSec)
                if (!needsRefresh) return@withLock null
                if (lastAttemptEpochSec != Long.MIN_VALUE && now - lastAttemptEpochSec < config.autoRefreshCooldownSec) {
                    return@withLock null
                }
            }
            lastAttemptEpochSec = nowEpochSec
            val response = try {
                client.get(url)
            } catch (_: Exception) {
                return@withLock null
            }
            if (!response.status.isSuccess()) return@withLock null
            val bytes = response.readRawBytes()
            val result = store.applySignedManifest(bytes, config.clockEpochSec())
            config.onManifestUpdated(result)
            result
        }
    }
}

/**
 * Ktor Client plugin managing the verified [PinManifestStore], cold-start persistence restore, and
 * transparent background refresh when [AppArmorXPinningConfig.remoteManifestUrl] is configured.
 */
public val AppArmorXPinning: io.ktor.client.plugins.api.ClientPlugin<AppArmorXPinningConfig> =
    createClientPlugin("AppArmorXPinning", ::AppArmorXPinningConfig) {
        val cfg = pluginConfig
        val store = cfg.externalStore ?: PinManifestStore(
            publicKeyDerBase64 = cfg.ed25519PublicKey,
            initialMinimumSequence = cfg.minimumSequence,
            initialManifest = cfg.initialManifest,
            verifier = cfg.verifier,
            allowSinglePin = cfg.allowSinglePin,
            persistence = cfg.manifestCachePersistence,
            initialNowEpochSec = cfg.clockEpochSec(),
        )
        cfg.bundledSignedManifestBytes?.let { bundled ->
            val res = store.applySignedManifest(bundled, cfg.clockEpochSec())
            cfg.onManifestUpdated(res)
        }

        val refreshMutex = Mutex()
        var lastAutoRefreshAttemptSec = Long.MIN_VALUE

        on(Send) { request ->
            val url = cfg.remoteManifestUrl.trim()
            val margin = cfg.autoRefreshBeforeExpirySec
            val targetUrl = request.url.buildString()
            if (url.isNotEmpty() && margin > 0L && targetUrl != url && !refreshMutex.isLocked) {
                val now = cfg.clockEpochSec()
                val active = store.currentManifest()
                val nearExpiry = active == null || now + margin >= active.expiresAtEpochSec
                val cooldownElapsed = lastAutoRefreshAttemptSec == Long.MIN_VALUE ||
                    now - lastAutoRefreshAttemptSec >= cfg.autoRefreshCooldownSec
                if (nearExpiry && cooldownElapsed) {
                    client.launch {
                        if (!refreshMutex.tryLock()) return@launch
                        try {
                            lastAutoRefreshAttemptSec = cfg.clockEpochSec()
                            val response = client.get(url)
                            if (response.status.isSuccess()) {
                                val bytes = response.readRawBytes()
                                val updated = store.applySignedManifest(bytes, cfg.clockEpochSec())
                                cfg.onManifestUpdated(updated)
                            }
                        } catch (_: Exception) {
                            // Keep current active manifest; failClosed engine enforces pin freshness.
                        } finally {
                            refreshMutex.unlock()
                        }
                    }
                }
            }
            proceed(request)
        }
    }
