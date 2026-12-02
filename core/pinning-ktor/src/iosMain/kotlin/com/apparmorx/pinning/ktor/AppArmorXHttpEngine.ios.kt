package com.apparmorx.pinning.ktor

import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestStore
import io.ktor.client.engine.HttpClientEngine
import platform.Foundation.NSDate
import platform.Foundation.timeIntervalSince1970

public actual fun currentEpochSeconds(): Long = NSDate().timeIntervalSince1970.toLong()

internal expect fun createAppArmorXDarwinEngine(
    store: PinManifestStore,
    failureMode: PinFailureMode,
    clockEpochSec: () -> Long,
    onEvaluation: (PinEvaluationResult) -> Unit,
    clientIdentityAlias: String?,
): HttpClientEngine

public actual object AppArmorXHttpEngine {
    public actual fun create(
        store: PinManifestStore,
        failureMode: PinFailureMode,
        clockEpochSec: () -> Long,
        onEvaluation: (PinEvaluationResult) -> Unit,
        clientIdentityAlias: String?,
    ): HttpClientEngine = createAppArmorXDarwinEngine(
        store = store,
        failureMode = failureMode,
        clockEpochSec = clockEpochSec,
        onEvaluation = onEvaluation,
        clientIdentityAlias = clientIdentityAlias,
    )
}
