package com.apparmorx.core.model

/**
 * Three-state probe verdict.
 *
 * [CLEAR] means the probe ran cleanly and found no matching indicator; it does not prove device trust.
 * [UNAVAILABLE] means the probe could not execute or determine a result and must never be coerced to [CLEAR].
 */
public enum class Status {
    CLEAR,
    DETECTED,
    UNAVAILABLE,
}

/**
 * Aggregated guard state. [READY] means required checks completed without threat detections, never
 * proof against all attacks.
 */
public enum class ProtectionState {
    CHECKING,
    READY,
    INDETERMINATE,
    RESTRICTED,
}

/** Execution layer that produced an [EvidenceItem]. */
public enum class ProbeEngine {
    KOTLIN,
    NATIVE_SYSCALL,
    FRAMEWORK,
    HARDWARE,
}

/** Privacy-preserving check result containing stable check IDs, never PII or memory contents. */
public data class EvidenceItem(
    val checkId: String,
    val engine: ProbeEngine = ProbeEngine.KOTLIN,
    val status: Status,
    val reasonCode: String? = null,
    val isAdvisory: Boolean = false,
    val timestampEpochMs: Long = 0L,
)

/** Immutable cross-platform posture emitted to host apps and telemetry/OTel sinks. */
public data class SecurityPosture(
    val state: ProtectionState,
    val evidence: List<EvidenceItem>,
    val policySequence: Long,
    val generatedAtEpochMs: Long,
)

/**
 * Response taken when a guarded lifecycle call observes a non-READY [ProtectionState].
 * Ordered from least to most disruptive.
 */
public enum class EnforcementAction {
    OBSERVE,
    WARN,
    BLOCK_SCREEN,
    TERMINATE,
    MIRAGE,
}

/**
 * Controls how much structured metadata an incident telemetry report carries.
 * Never includes user data, advertising/device identifiers, location, memory, or stack traces.
 */
public enum class TelemetryDetail {
    MINIMAL,
    STANDARD,
    EXTENDED,
}

/**
 * Host-configured response policy embedded from reviewed configuration — never hardcoded or silently escalated.
 */
public data class EnforcementPolicy(
    val restrictedAction: EnforcementAction,
    val enforceIndeterminate: Boolean,
    val failClosedOnStartup: Boolean = false,
    val secureScreen: Boolean = false,
    val filterTouches: Boolean = false,
    val telemetryUrl: String = "",
    val firewallClipboard: Boolean = false,
    val firewallIdentifiers: Boolean = false,
    val firewallLocation: Boolean = false,
    val firewallNetworkSecurity: Boolean = false,
    val telemetryHmacKey: String = "",
    val telemetryDetail: TelemetryDetail = TelemetryDetail.STANDARD,
    val telemetryHeaders: Map<String, String> = emptyMap(),
    val antiPtraceHardening: Boolean = false,
    /**
     * Opt-in exception to the default prohibition on automatic process termination.
     * Never enabled in profile defaults; forced false on debuggable builds at both build time and runtime.
     *
     * Documented limit: evidence is evaluated periodically and on guarded lifecycle events, not continuously,
     * so enabling this cannot prevent an in-flight action — only further activity in the same process.
     */
    val killOnConfirmedHooking: Boolean = false,
) {
    public companion object {
        public val DEFAULT: EnforcementPolicy = EnforcementPolicy(
            restrictedAction = EnforcementAction.OBSERVE,
            enforceIndeterminate = false,
            failClosedOnStartup = false,
            secureScreen = false,
            filterTouches = false,
            telemetryUrl = "",
            firewallClipboard = false,
            firewallIdentifiers = false,
            firewallLocation = false,
            firewallNetworkSecurity = false,
            telemetryHmacKey = "",
            telemetryDetail = TelemetryDetail.STANDARD,
            telemetryHeaders = emptyMap(),
            antiPtraceHardening = false,
            killOnConfirmedHooking = false,
        )
    }
}

/** Point-in-time evidence snapshot used by pure protection decision functions. */
public data class SecuritySnapshot(
    val checkedAtMillis: Long,
    val policySequence: Long,
    val evidence: List<EvidenceItem>,
    val enforcement: EnforcementPolicy = EnforcementPolicy.DEFAULT,
) {
    public val secureScreen: Boolean get() = enforcement.secureScreen
    public val filterTouches: Boolean get() = enforcement.filterTouches
    public val telemetryUrl: String get() = enforcement.telemetryUrl
    public val telemetryHmacKey: String get() = enforcement.telemetryHmacKey
}
