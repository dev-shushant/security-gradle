package com.apparmorx.pinning.ktor

import com.apparmorx.pinning.DarwinPinningEvaluator
import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestStore
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.darwin.Darwin

internal actual fun createAppArmorXDarwinEngine(
    store: PinManifestStore,
    failureMode: PinFailureMode,
    clockEpochSec: () -> Long,
    onEvaluation: (PinEvaluationResult) -> Unit,
    clientIdentityAlias: String?,
): HttpClientEngine = Darwin.create {
    handleChallenge { _, _, challenge, completionHandler ->
        val decision = DarwinPinningEvaluator.evaluateChallenge(
            challenge = challenge,
            manifest = store.currentManifest(),
            failureMode = failureMode,
            nowEpochSec = clockEpochSec(),
            clientIdentityLabel = clientIdentityAlias,
        )
        decision.evaluation?.let(onEvaluation)
        completionHandler(decision.disposition, decision.credential)
    }
}
