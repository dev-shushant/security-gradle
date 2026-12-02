package com.apparmorx.telemetry

import com.apparmorx.core.model.ADVISORY_CHECKS
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.SecurityPosture
import com.apparmorx.core.model.SecuritySnapshot
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.TelemetryDetail
import com.apparmorx.core.model.resolveEnforcementAction

public const val TELEMETRY_HEADER_PREFIX: String = "telemetryHeader."
public const val TELEMETRY_SCHEMA_VERSION: Int = 2

private val HEADER_NAME: Regex = Regex("[A-Za-z0-9-]{1,64}")
private val HEADER_VALUE: Regex = Regex("[A-Za-z0-9._~+/=: -]{1,512}")
private val RESERVED_HEADERS: Set<String> = setOf(
    "host",
    "content-type",
    "content-length",
    "user-agent",
    "connection",
    "transfer-encoding",
)

/** Shared rule: custom telemetry headers may never forge AppArmorX or transport headers. */
public fun validateTelemetryHeader(name: String, value: String?) {
    require(HEADER_NAME.matches(name)) { "Invalid telemetry header name" }
    val lower = name.lowercase()
    require(lower !in RESERVED_HEADERS && !lower.startsWith("x-apparmorx-")) { "Reserved telemetry header" }
    require(value != null && HEADER_VALUE.matches(value)) { "Invalid telemetry header value" }
}

public fun jsonEscape(value: String): String = buildString(value.length + 2) {
    for (c in value) when {
        c == '"' -> append("\\\"")
        c == '\\' -> append("\\\\")
        c == '\n' -> append("\\n")
        c == '\r' -> append("\\r")
        c == '\t' -> append("\\t")
        c < ' ' -> {
            val hex = c.code.toString(16).padStart(4, '0')
            append("\\u").append(hex)
        }
        else -> append(c)
    }
}

/** Privacy-preserving security report (schema v2). Optional fields are omitted unless detail allows them. */
public data class SecurityEvent(
    val eventId: String,
    val timestampSeconds: Long,
    val applicationId: String,
    val policySequence: Long,
    val detectedChecks: List<String>,
    val osVersion: Int,
    val abi: String,
    val eventType: String = "incident",
    val protectionState: String? = null,
    val enforcementAction: String? = null,
    val unavailableChecks: List<String>? = null,
    val advisoryFindings: List<String>? = null,
    val appVersionName: String? = null,
    val appVersionCode: Long? = null,
    val debuggableBuild: Boolean? = null,
    val manufacturer: String? = null,
    val model: String? = null,
    val securityPatch: String? = null,
    val installer: String? = null,
    val checks: Map<String, String>? = null,
) {
    private fun listJson(values: List<String>): String =
        values.joinToString(",", "[", "]") { "\"${jsonEscape(it)}\"" }

    public fun toJson(): String = buildString {
        append("{")
        append("\"schemaVersion\":$TELEMETRY_SCHEMA_VERSION,")
        append("\"eventType\":\"${jsonEscape(eventType)}\",")
        append("\"eventId\":\"${jsonEscape(eventId)}\",")
        append("\"timestampSeconds\":$timestampSeconds,")
        append("\"applicationId\":\"${jsonEscape(applicationId)}\",")
        append("\"policySequence\":$policySequence,")
        append("\"detectedChecks\":${listJson(detectedChecks)},")
        append("\"osVersion\":$osVersion,")
        append("\"abi\":\"${jsonEscape(abi)}\"")
        protectionState?.let { append(",\"protectionState\":\"${jsonEscape(it)}\"") }
        enforcementAction?.let { append(",\"enforcementAction\":\"${jsonEscape(it)}\"") }
        unavailableChecks?.let { append(",\"unavailableChecks\":${listJson(it)}") }
        advisoryFindings?.let { append(",\"advisoryFindings\":${listJson(it)}") }
        appVersionName?.let { append(",\"appVersionName\":\"${jsonEscape(it)}\"") }
        appVersionCode?.let { append(",\"appVersionCode\":$it") }
        debuggableBuild?.let { append(",\"debuggableBuild\":$it") }
        manufacturer?.let { append(",\"manufacturer\":\"${jsonEscape(it)}\"") }
        model?.let { append(",\"model\":\"${jsonEscape(it)}\"") }
        securityPatch?.let { append(",\"securityPatch\":\"${jsonEscape(it)}\"") }
        installer?.let { append(",\"installer\":\"${jsonEscape(it)}\"") }
        checks?.let {
            val entries = it.entries.joinToString(",") { e -> "\"${jsonEscape(e.key)}\":\"${jsonEscape(e.value)}\"" }
            append(",\"checks\":{$entries}")
        }
        append("}")
    }
}

/** Optional OpenTelemetry / custom SIEM sink interface for [SecurityPosture] and [SecurityEvent]. */
public interface TelemetrySink {
    public fun onPosture(posture: SecurityPosture) {}
    public fun onEvent(event: SecurityEvent)
}

public object TelemetryEvents {
    public data class Environment(
        val applicationId: String,
        val appVersionName: String,
        val appVersionCode: Long,
        val debuggable: Boolean,
        val osVersion: Int,
        val abi: String,
        val manufacturer: String,
        val model: String,
        val securityPatch: String,
        val installer: String,
    )

    public fun incidentChecks(snapshot: SecuritySnapshot): List<String> =
        snapshot.evidence
            .filter { it.status == Status.DETECTED && !it.isAdvisory && it.checkId !in ADVISORY_CHECKS }
            .map { it.checkId }

    public fun build(
        eventId: String,
        nowMillis: Long,
        snapshot: SecuritySnapshot,
        state: ProtectionState,
        env: Environment,
        detail: TelemetryDetail,
    ): SecurityEvent {
        val base = SecurityEvent(
            eventId = eventId,
            timestampSeconds = nowMillis / 1000,
            applicationId = env.applicationId,
            policySequence = snapshot.policySequence,
            detectedChecks = incidentChecks(snapshot),
            osVersion = env.osVersion,
            abi = env.abi,
        )
        if (detail == TelemetryDetail.MINIMAL) return base
        val standard = base.copy(
            protectionState = state.name,
            enforcementAction = resolveEnforcementAction(state, snapshot.enforcement).name,
            unavailableChecks = snapshot.evidence.filter { it.status == Status.UNAVAILABLE }.map { it.checkId },
            advisoryFindings = snapshot.evidence
                .filter { it.status == Status.DETECTED && (it.isAdvisory || it.checkId in ADVISORY_CHECKS) }
                .map { it.checkId },
            appVersionName = env.appVersionName,
            appVersionCode = env.appVersionCode,
            debuggableBuild = env.debuggable,
        )
        if (detail == TelemetryDetail.STANDARD) return standard
        return standard.copy(
            manufacturer = env.manufacturer,
            model = env.model,
            securityPatch = env.securityPatch,
            installer = env.installer,
            checks = snapshot.evidence.associate { it.checkId to it.status.name },
        )
    }
}
