package com.apparmorx.attest.ktor

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.AttestationNonceGenerator
import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResilienceMode
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.RequestBinding
import com.apparmorx.attest.currentEpochSeconds
import io.ktor.client.plugins.api.Send
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.http.content.OutgoingContent

/**
 * Thrown when [AppArmorXAttestationPlugin] is configured with [AttestationResilienceMode.FAIL_CLOSED_ON_HIGH_RISK]
 * and an attested route either fails attestation or hits high-risk unavailability.
 */
public class AttestationRequiredException(
    public val result: AttestationResult,
    message: String,
) : Exception(message)

public class AppArmorXAttestationConfig {
    public var provider: AttestationProvider? = null
    public var resilienceMode: AttestationResilienceMode = AttestationResilienceMode.BEST_EFFORT_WITH_UNAVAILABLE
    public var isHighRiskDevice: () -> Boolean = { false }
    public var routeMatcher: (HttpRequestBuilder) -> Boolean = { true }
    public var clockEpochSec: () -> Long = { currentEpochSeconds() }
    public var nonceSupplier: () -> String = { AttestationNonceGenerator.randomUuidV4() }
    public var onAttestation: (AttestationResult) -> Unit = {}
}

/**
 * Ktor 3.x Client plugin computing the canonical AppArmorX SHA-256 request binding and injecting
 * standardized `X-AppArmorX-*` headers on matched routes.
 */
public val AppArmorXAttestation: io.ktor.client.plugins.api.ClientPlugin<AppArmorXAttestationConfig> =
    createClientPlugin("AppArmorXAttestation", ::AppArmorXAttestationConfig) {
        val cfg = pluginConfig
        on(Send) { request ->
            if (!cfg.routeMatcher(request)) return@on proceed(request)
            val provider = cfg.provider ?: return@on proceed(request)

            val bodyBytes = when (val content = request.body) {
                is OutgoingContent.ByteArrayContent -> content.bytes()
                is String -> content.encodeToByteArray()
                is ByteArray -> content
                else -> ByteArray(0)
            }
            val builtUrl = request.url.build()
            val encodedPath = builtUrl.encodedPath
            val encodedQuery = builtUrl.encodedQuery
            val canonicalPathWithQuery = if (encodedQuery.isEmpty()) encodedPath else "$encodedPath?$encodedQuery"
            val binding = RequestBinding.compute(
                method = request.method.value,
                canonicalPathWithQuery = canonicalPathWithQuery,
                epochSeconds = cfg.clockEpochSec(),
                nonceUuid = cfg.nonceSupplier(),
                bodyBytes = bodyBytes,
            )

            val result = provider.attestRequest(binding)
            cfg.onAttestation(result)

            when (result) {
                is AttestationResult.Success -> {
                    for ((k, v) in result.toHeaders()) {
                        request.headers[k] = v
                    }
                }

                is AttestationResult.Unavailable -> {
                    if (cfg.resilienceMode == AttestationResilienceMode.FAIL_CLOSED_ON_HIGH_RISK &&
                        cfg.isHighRiskDevice()
                    ) {
                        throw AttestationRequiredException(
                            result = result,
                            message = "Attestation unavailable (${result.reason}) on high-risk device",
                        )
                    }
                    request.headers[AttestationHeaders.PLATFORM] = result.platform
                    request.headers[AttestationHeaders.TIMESTAMP] = binding.epochSeconds.toString()
                    request.headers[AttestationHeaders.NONCE] = binding.nonceUuid
                    request.headers[AttestationHeaders.REQUEST_HASH] = binding.requestHashBase64Url
                    request.headers["X-AppArmorX-Attest-Unavailable"] = result.reason
                }

                is AttestationResult.Failure -> {
                    if (cfg.resilienceMode == AttestationResilienceMode.FAIL_CLOSED_ON_HIGH_RISK) {
                        throw AttestationRequiredException(
                            result = result,
                            message = "Attestation failed: ${result.reason}",
                        )
                    }
                }
            }
            proceed(request)
        }
    }
