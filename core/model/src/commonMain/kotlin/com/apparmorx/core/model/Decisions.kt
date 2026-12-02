package com.apparmorx.core.model

import kotlin.coroutines.cancellation.CancellationException

/**
 * Configuration posture findings that are reported but never move [ProtectionState] to [ProtectionState.RESTRICTED].
 */
public val ADVISORY_CHECKS: Set<String> = setOf("network-cleartext-permitted")

/**
 * Hooking/code-injection-specific check IDs eligible for opt-in [EnforcementPolicy.killOnConfirmedHooking].
 * Deliberately excludes root, jailbreak, and signer mismatches.
 */
public val HOOKING_CHECKS: Set<String> = setOf(
    "native-frida-port",
    "native-tool-thread",
    "hook-classes",
    "hook-library",
    "native-hook-trampoline",
    "native-stealth-injection",
    "ios-dyld-injection",
)

public const val DEFAULT_STALE_WINDOW_MS: Long = 120_000L

/** Outcome of checking one filesystem path, keeping genuinely absent distinct from permission denied. */
public enum class PathCheck {
    Present,
    Absent,
    Denied,
}

/**
 * Path check that never turns permission-denied ([PathCheck.Denied]) into [Status.CLEAR].
 */
public fun rootPathStatus(paths: List<String>, check: (String) -> PathCheck): Status {
    var sawDenied = false
    for (path in paths) {
        when (check(path)) {
            PathCheck.Present -> return Status.DETECTED
            PathCheck.Denied -> sawDenied = true
            PathCheck.Absent -> {}
        }
    }
    return if (sawDenied) Status.UNAVAILABLE else Status.CLEAR
}

/**
 * Pure protection posture decision across platforms.
 */
public fun decideProtection(
    snapshot: SecuritySnapshot,
    nowMillis: Long,
    required: Set<String>,
    staleWindowMs: Long = DEFAULT_STALE_WINDOW_MS,
): ProtectionState {
    if (snapshot.checkedAtMillis == 0L) return ProtectionState.CHECKING
    if (snapshot.evidence.any { it.status == Status.DETECTED && !it.isAdvisory && it.checkId !in ADVISORY_CHECKS }) {
        return ProtectionState.RESTRICTED
    }
    if (nowMillis < snapshot.checkedAtMillis || nowMillis - snapshot.checkedAtMillis > staleWindowMs) {
        return ProtectionState.INDETERMINATE
    }
    if (required.any { check -> snapshot.evidence.none { it.checkId == check && it.status == Status.CLEAR } }) {
        return ProtectionState.INDETERMINATE
    }
    return ProtectionState.READY
}

/**
 * Pure decision for opt-in `killOnConfirmedHooking`.
 */
public fun shouldKillOnConfirmedHooking(
    evidence: List<EvidenceItem>,
    policy: EnforcementPolicy,
    debuggable: Boolean,
): Boolean {
    if (!policy.killOnConfirmedHooking || debuggable) return false
    return evidence.any { it.checkId in HOOKING_CHECKS && it.status == Status.DETECTED }
}

/**
 * Resolves the enforcement action for a [ProtectionState] under [EnforcementPolicy].
 */
public fun resolveEnforcementAction(
    state: ProtectionState,
    policy: EnforcementPolicy,
): EnforcementAction = when {
    state == ProtectionState.RESTRICTED -> policy.restrictedAction
    state == ProtectionState.INDETERMINATE && policy.enforceIndeterminate -> policy.restrictedAction
    state == ProtectionState.CHECKING && policy.failClosedOnStartup -> policy.restrictedAction
    else -> EnforcementAction.OBSERVE
}

public inline fun probe(
    id: String,
    engine: ProbeEngine = ProbeEngine.KOTLIN,
    timestampEpochMs: Long = 0L,
    block: () -> Boolean,
): EvidenceItem = try {
    EvidenceItem(
        checkId = id,
        engine = engine,
        status = if (block()) Status.DETECTED else Status.CLEAR,
        timestampEpochMs = timestampEpochMs,
    )
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (_: Exception) {
    EvidenceItem(
        checkId = id,
        engine = engine,
        status = Status.UNAVAILABLE,
        timestampEpochMs = timestampEpochMs,
    )
}

public fun matchesIndicator(line: String, markers: List<String>): Boolean =
    markers.any { line.contains(it, ignoreCase = true) }

public fun signerStatus(actual: Set<String>, trusted: Set<String>): Status = when {
    actual.isEmpty() || trusted.isEmpty() -> Status.UNAVAILABLE
    actual.all { it in trusted } -> Status.CLEAR
    else -> Status.DETECTED
}

public fun isVirtualSpacePath(filesDirPath: String, packageName: String): Boolean {
    if (!filesDirPath.contains(packageName)) return true
    val suspiciousContainers = listOf(
        "com.lbe.parallel",
        "com.excelliance.dualsandbox",
        "com.lody.virtual",
        "io.va.exposed",
        "com.qihoo.magic",
    )
    return suspiciousContainers.any { filesDirPath.contains(it) }
}

public fun isEmulatorFingerprint(
    fingerprint: String,
    model: String,
    brand: String,
    device: String,
    product: String,
    hardware: String,
): Boolean {
    return fingerprint.startsWith("generic") ||
        fingerprint.startsWith("unknown") ||
        model.contains("google_sdk") ||
        model.contains("Emulator") ||
        model.contains("Android SDK built for x86") ||
        (brand.startsWith("generic") && device.startsWith("generic")) ||
        product.contains("sdk_gphone") ||
        product.contains("sdk_google") ||
        product.contains("vbox86p") ||
        product.contains("emulator") ||
        hardware.contains("goldfish") ||
        hardware.contains("ranchu")
}
