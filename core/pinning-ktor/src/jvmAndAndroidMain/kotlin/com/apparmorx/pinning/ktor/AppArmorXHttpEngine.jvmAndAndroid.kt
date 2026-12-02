package com.apparmorx.pinning.ktor

import com.apparmorx.pinning.AppArmorXClientKeyManager
import com.apparmorx.pinning.AppArmorXPinningTrustManager
import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestStore
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.okhttp.OkHttp
import java.security.KeyStore
import java.security.SecureRandom
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext

public actual fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L

public actual object AppArmorXHttpEngine {
    public actual fun create(
        store: PinManifestStore,
        failureMode: PinFailureMode,
        clockEpochSec: () -> Long,
        onEvaluation: (PinEvaluationResult) -> Unit,
        clientIdentityAlias: String?,
    ): HttpClientEngine {
        val delegate = AppArmorXPinningTrustManager.defaultPlatformTrustManager()
        return createWithDelegate(
            delegate = delegate,
            store = store,
            failureMode = failureMode,
            clockEpochSec = clockEpochSec,
            onEvaluation = onEvaluation,
            clientIdentityAlias = clientIdentityAlias,
        )
    }

    public fun createWithDelegate(
        delegate: javax.net.ssl.X509TrustManager,
        store: PinManifestStore,
        failureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED,
        clockEpochSec: () -> Long = { currentEpochSeconds() },
        onEvaluation: (PinEvaluationResult) -> Unit = {},
        clientIdentityAlias: String? = null,
        clientKeyStoreProvider: () -> KeyStore = { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } },
        clientKeyPassword: CharArray? = null,
    ): HttpClientEngine {
        val trustManager = AppArmorXPinningTrustManager(
            delegate = delegate,
            manifestProvider = { store.currentManifest() },
            failureMode = failureMode,
            clockEpochSec = clockEpochSec,
            onEvaluation = onEvaluation,
        )
        val keyManagers: Array<KeyManager>? = clientIdentityAlias
            ?.takeIf { it.isNotBlank() }
            ?.let { alias ->
                arrayOf(
                    AppArmorXClientKeyManager(
                        alias = alias,
                        keyStoreProvider = clientKeyStoreProvider,
                        keyPassword = clientKeyPassword,
                    ),
                )
            }
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(keyManagers, arrayOf(trustManager), SecureRandom())
        }
        return OkHttp.create {
            config {
                sslSocketFactory(sslContext.socketFactory, trustManager)
            }
        }
    }
}
