package com.apparmorx.telemetry

import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.SecurityPosture
import com.apparmorx.core.model.Status

/**
 * Formats AppArmorX [SecurityEvent] and [SecurityPosture] records into valid OpenTelemetry
 * OTLP/HTTP JSON (`ExportLogsServiceRequest`) payloads for SIEM / OTEL Collector ingestion.
 */
public object OtlpLogExporter {
    public fun toOtlpLogsJson(
        event: SecurityEvent,
        serviceName: String = "apparmorx-sdk",
    ): String {
        val timeUnixNano = (event.timestampSeconds * 1_000_000_000L).toString()
        val severityNumber = when {
            event.detectedChecks.isNotEmpty() || event.protectionState == ProtectionState.RESTRICTED.name -> 17 // ERROR
            !event.unavailableChecks.isNullOrEmpty() -> 13 // WARN
            else -> 9 // INFO
        }
        val severityText = when (severityNumber) {
            17 -> "ERROR"
            13 -> "WARN"
            else -> "INFO"
        }
        val bodyText = if (event.detectedChecks.isEmpty()) {
            "AppArmorX posture=${event.protectionState ?: "CLEAR"} seq=${event.policySequence}"
        } else {
            "AppArmorX detected=${event.detectedChecks.joinToString(",")} state=${event.protectionState ?: "RESTRICTED"}"
        }

        return buildString {
            append("{\"resourceLogs\":[{\"resource\":{\"attributes\":[")
            append(stringAttr("service.name", serviceName))
            append(",").append(stringAttr("apparmorx.application_id", event.applicationId))
            event.appVersionName?.let { append(",").append(stringAttr("service.version", it)) }
            append(",").append(stringAttr("device.abi", event.abi))
            append(",").append(intAttr("os.version_code", event.osVersion.toLong()))
            append("]},\"scopeLogs\":[{\"scope\":{\"name\":\"com.apparmorx.telemetry\",\"version\":\"2.0.0\"},\"logRecords\":[{")
            append("\"timeUnixNano\":\"$timeUnixNano\",")
            append("\"observedTimeUnixNano\":\"$timeUnixNano\",")
            append("\"severityNumber\":$severityNumber,")
            append("\"severityText\":\"$severityText\",")
            append("\"body\":{\"stringValue\":\"${jsonEscape(bodyText)}\"},")
            append("\"attributes\":[")
            val attrs = mutableListOf<String>()
            attrs += stringAttr("apparmorx.event_id", event.eventId)
            attrs += stringAttr("apparmorx.event_type", event.eventType)
            attrs += intAttr("apparmorx.policy_sequence", event.policySequence)
            attrs += stringAttr("apparmorx.detected_checks", event.detectedChecks.joinToString(","))
            event.protectionState?.let { attrs += stringAttr("apparmorx.protection_state", it) }
            event.enforcementAction?.let { attrs += stringAttr("apparmorx.enforcement_action", it) }
            event.unavailableChecks?.let { attrs += stringAttr("apparmorx.unavailable_checks", it.joinToString(",")) }
            event.advisoryFindings?.let { attrs += stringAttr("apparmorx.advisory_findings", it.joinToString(",")) }
            event.debuggableBuild?.let { attrs += boolAttr("apparmorx.debuggable_build", it) }
            append(attrs.joinToString(","))
            append("]}]}]}]}")
        }
    }

    private fun stringAttr(key: String, value: String): String =
        "{\"key\":\"${jsonEscape(key)}\",\"value\":{\"stringValue\":\"${jsonEscape(value)}\"}}"

    private fun intAttr(key: String, value: Long): String =
        "{\"key\":\"${jsonEscape(key)}\",\"value\":{\"intValue\":\"$value\"}}"

    private fun boolAttr(key: String, value: Boolean): String =
        "{\"key\":\"${jsonEscape(key)}\",\"value\":{\"boolValue\":$value}}"
}

/**
 * [TelemetrySink] translating both [SecurityPosture] snapshots and [SecurityEvent] incidents into
 * OpenTelemetry OTLP/HTTP JSON payloads and queueing/dispatching via [TelemetryDispatcher].
 * Disabled unless the caller supplies an explicit HTTPS [endpoint].
 */
public class OtlpTelemetrySink(
    private val endpoint: String,
    private val dispatcher: TelemetryDispatcher,
    private val applicationId: String,
    private val serviceName: String = "apparmorx-sdk",
    private val hmacKey: String = "",
    private val headers: Map<String, String> = emptyMap(),
    private val osVersion: Int = 0,
    private val abi: String = "unknown",
    private val eventIdFactory: () -> String = { nextDefaultEventId() },
) : TelemetrySink {
    override fun onPosture(posture: SecurityPosture) {
        if (endpoint.isBlank()) return
        val detected = posture.evidence
            .filter { it.status == Status.DETECTED && !it.isAdvisory }
            .map { it.checkId }
        val unavailable = posture.evidence
            .filter { it.status == Status.UNAVAILABLE }
            .map { it.checkId }
        val event = SecurityEvent(
            eventId = eventIdFactory(),
            timestampSeconds = posture.generatedAtEpochMs / 1000L,
            applicationId = applicationId,
            policySequence = posture.policySequence,
            detectedChecks = detected,
            unavailableChecks = unavailable,
            osVersion = osVersion,
            abi = abi,
            eventType = if (detected.isNotEmpty()) "incident" else "posture",
            protectionState = posture.state.name,
        )
        onEvent(event)
    }

    override fun onEvent(event: SecurityEvent) {
        val trimmed = endpoint.trim()
        if (trimmed.isEmpty()) return
        val otlpBody = OtlpLogExporter.toOtlpLogsJson(event, serviceName = serviceName)
        dispatcher.dispatchOrQueue(
            endpoint = trimmed,
            jsonBody = otlpBody,
            hmacKey = hmacKey,
            headers = headers,
        )
    }

    private companion object {
        private val counterLock = TelemetryLock()
        private var counter: Long = 1L

        private fun nextDefaultEventId(): String = counterLock.withLock { "evt-${counter++}" }
    }
}
