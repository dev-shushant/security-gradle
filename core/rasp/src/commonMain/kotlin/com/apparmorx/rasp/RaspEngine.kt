package com.apparmorx.rasp

import com.apparmorx.core.model.DEFAULT_STALE_WINDOW_MS
import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProbeEngine
import com.apparmorx.core.model.SecurityPosture
import com.apparmorx.core.model.SecuritySnapshot
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.decideProtection
import kotlin.coroutines.cancellation.CancellationException

/**
 * Service Provider Interface (SPI) for modular RASP probe groups across Android, iOS, JVM,
 * Flutter, and React Native hosts.
 */
public interface PostureDetector {
    public val id: String
    public fun detect(): List<EvidenceItem>
}

/**
 * Standalone RASP scan configuration for KMP/CMP, Native iOS, Flutter, React Native, or
 * non-AGP Android integrations.
 */
public data class RaspConfig(
    val expectedApplicationId: String? = null,
    val expectedBundleId: String? = null,
    val expectedAppleTeamId: String? = null,
    val trustedSignerSha256Hex: Set<String> = emptySet(),
    val expectedPayloadDigests: Map<String, String> = emptyMap(),
    val requireEmbeddedPolicyAsset: Boolean = false,
    val markers: List<String> = DEFAULT_HOOK_MARKERS,
    val rootPaths: List<String> = DEFAULT_ROOT_PATHS,
    val hookFrameworkClasses: List<String> = DEFAULT_HOOK_CLASSES,
    val iosJailbreakPaths: List<String> = DEFAULT_IOS_JAILBREAK_PATHS,
    val iosHookMarkers: List<String> = DEFAULT_IOS_HOOK_MARKERS,
    val enforcement: EnforcementPolicy = EnforcementPolicy.DEFAULT,
    val requiredChecks: Set<String> = DEFAULT_REQUIRED_CHECKS,
    val maxMapsBytes: Int = 1_048_576,
    val staleWindowMs: Long = DEFAULT_STALE_WINDOW_MS,
) {
    public companion object {
        public val DEFAULT_ROOT_PATHS: List<String> = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/adb/magisk",
        )

        public val DEFAULT_HOOK_MARKERS: List<String> = listOf(
            "frida",
            "xposed",
            "lsposed",
            "substrate",
        )

        public val DEFAULT_HOOK_CLASSES: List<String> = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XC_MethodHook",
            "me.weishu.epic.art.Epic",
            "top.canyie.pine.Pine",
            "com.saurik.substrate.MS\$MethodHook",
        )

        public val DEFAULT_IOS_JAILBREAK_PATHS: List<String> = listOf(
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/usr/sbin/sshd",
            "/usr/bin/sshd",
            "/private/var/lib/apt",
            "/private/var/jb",
            "/var/jb",
        )

        public val DEFAULT_IOS_HOOK_MARKERS: List<String> = listOf(
            "FridaGadget",
            "frida-agent",
            "MobileSubstrate",
            "Substrate",
            "ElleKit",
            "libhooker",
            "SSLKillSwitch",
            "CydiaSubstrate",
        )

        public val DEFAULT_REQUIRED_CHECKS: Set<String> = setOf("native-engine")
    }
}

public object NativeProbeIds {
    public const val ENGINE: String = "native-engine"

    public val ANDROID_CHECKS: List<String> = listOf(
        "native-tracer",
        "native-root-path",
        "native-root-mount",
        "native-hook-library",
        "native-tool-thread",
        "native-libc-origin",
        "native-selinux",
        "native-hook-trampoline",
        "native-hardware-device",
        "native-wchan",
        "native-frida-port",
        "native-memory-rwx",
        "native-stealth-injection",
        "native-relocation-integrity",
    )

    public val IOS_CHECKS: List<String> = listOf(
        "ios-native-debugger",
        "ios-mach-exception-ports",
        "ios-dyld-injection",
        "ios-jailbreak-fs",
        "ios-sandbox-integrity",
        "ios-macho-cryptid",
        "ios-signature",
        "ios-environment-simulator",
        "ios-screen-capture",
    )
}

/**
 * Multiplatform RASP coordinator combining [PostureDetector] modules into a deterministic
 * [SecuritySnapshot] and [SecurityPosture]. Never throws on detector failures; failed probes map to
 * [Status.UNAVAILABLE].
 */
public class RaspEngine(
    private val detectors: List<PostureDetector>,
    private val requiredChecks: Set<String> = RaspConfig.DEFAULT_REQUIRED_CHECKS,
    private val enforcement: EnforcementPolicy = EnforcementPolicy.DEFAULT,
    private val staleWindowMs: Long = DEFAULT_STALE_WINDOW_MS,
    private val clockMillis: () -> Long,
) {
    public fun scan(policySequence: Long = 0L): SecuritySnapshot {
        val evidence = mutableListOf<EvidenceItem>()
        for (detector in detectors) {
            try {
                evidence += detector.detect()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                evidence += EvidenceItem(
                    checkId = detector.id,
                    engine = ProbeEngine.KOTLIN,
                    status = Status.UNAVAILABLE,
                    reasonCode = "detector-exception",
                    timestampEpochMs = clockMillis(),
                )
            }
        }
        return SecuritySnapshot(
            checkedAtMillis = clockMillis(),
            policySequence = policySequence,
            evidence = evidence.toList(),
            enforcement = enforcement,
        )
    }

    public fun evaluatePosture(
        snapshot: SecuritySnapshot = scan(),
        nowMillis: Long = clockMillis(),
    ): SecurityPosture = SecurityPosture(
        state = decideProtection(
            snapshot = snapshot,
            nowMillis = nowMillis,
            required = requiredChecks,
            staleWindowMs = staleWindowMs,
        ),
        evidence = snapshot.evidence,
        policySequence = snapshot.policySequence,
        generatedAtEpochMs = nowMillis,
    )
}
