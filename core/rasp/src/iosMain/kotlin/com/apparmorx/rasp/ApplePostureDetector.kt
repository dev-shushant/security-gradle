@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package com.apparmorx.rasp

import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.PathCheck
import com.apparmorx.core.model.ProbeEngine
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.rootPathStatus
import com.apparmorx.core.model.shouldKillOnConfirmedHooking
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_dyld_image_count
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_has_code_signature
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_has_foreign_exception_ports
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_is_simulator
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_is_traced_sysctl
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_lstat_direct
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_macho_cryptid
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_match_image_list
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_pt_deny_attach
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_sandbox_write_probe
import com.apparmorx.rasp.nativeinterop.apparmorx_ios_scan_dyld
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSBundle
import platform.Foundation.NSData
import platform.Foundation.NSDate
import platform.Foundation.NSISOLatin1StringEncoding
import platform.Foundation.NSString
import platform.Foundation.NSThread
import platform.Foundation.create
import platform.Foundation.dataWithContentsOfFile
import platform.Foundation.timeIntervalSince1970
import platform.UIKit.UIScreen
import platform.posix._exit
import kotlin.concurrent.AtomicReference
import kotlin.coroutines.cancellation.CancellationException

private const val STATUS_CLEAR = 0
private const val STATUS_DETECTED = 1

/**
 * Decoupled iOS / Apple Darwin RASP detector backed by ARM64 direct syscalls (`svc #0x80` on
 * physical devices), Mach exception port inspection, dyld loaded-image scanning, and Mach-O
 * encryption header checks.
 *
 * Unavailable probes (for example Simulator-host limitations or `EACCES` filesystem errors)
 * report [Status.UNAVAILABLE] and are never coerced to [Status.CLEAR].
 */
public class ApplePostureDetector(
    private val config: RaspConfig = RaspConfig(),
    private val dyldImagesOverride: List<String>? = null,
    private val clockMillis: () -> Long = { (NSDate().timeIntervalSince1970 * 1000.0).toLong() },
) : PostureDetector {
    override val id: String = "ios-rasp"

    override fun detect(): List<EvidenceItem> {
        val now = clockMillis()
        val isSimulator = apparmorx_ios_is_simulator() != 0
        val evidence = mutableListOf<EvidenceItem>()

        config.expectedBundleId?.let { expectedId ->
            val actualId = NSBundle.mainBundle.bundleIdentifier
            val status = when {
                actualId.isNullOrBlank() -> Status.UNAVAILABLE
                actualId == expectedId -> Status.CLEAR
                else -> Status.DETECTED
            }
            evidence += EvidenceItem(
                checkId = "ios-bundle-id",
                engine = ProbeEngine.FRAMEWORK,
                status = status,
                reasonCode = if (actualId.isNullOrBlank()) "missing-bundle-id" else null,
                timestampEpochMs = now,
            )
        }

        evidence += EvidenceItem(
            checkId = "ios-native-debugger",
            engine = ProbeEngine.NATIVE_SYSCALL,
            status = mapNativeStatus(apparmorx_ios_is_traced_sysctl()),
            timestampEpochMs = now,
        )

        evidence += if (isSimulator) {
            EvidenceItem(
                checkId = "ios-mach-exception-ports",
                engine = ProbeEngine.NATIVE_SYSCALL,
                status = Status.UNAVAILABLE,
                reasonCode = "simulator-host",
                timestampEpochMs = now,
            )
        } else {
            EvidenceItem(
                checkId = "ios-mach-exception-ports",
                engine = ProbeEngine.NATIVE_SYSCALL,
                status = mapNativeStatus(apparmorx_ios_has_foreign_exception_ports()),
                timestampEpochMs = now,
            )
        }

        val markersNl = config.iosHookMarkers.joinToString("\n")
        val dyldStatus = if (dyldImagesOverride != null) {
            mapNativeStatus(apparmorx_ios_match_image_list(dyldImagesOverride.joinToString("\n"), markersNl))
        } else {
            mapNativeStatus(apparmorx_ios_scan_dyld(markersNl))
        }
        evidence += EvidenceItem(
            checkId = "ios-dyld-injection",
            engine = ProbeEngine.NATIVE_SYSCALL,
            status = dyldStatus,
            timestampEpochMs = now,
        )

        evidence += if (isSimulator) {
            EvidenceItem(
                checkId = "ios-jailbreak-fs",
                engine = ProbeEngine.NATIVE_SYSCALL,
                status = Status.UNAVAILABLE,
                reasonCode = "simulator-host",
                timestampEpochMs = now,
            )
        } else {
            EvidenceItem(
                checkId = "ios-jailbreak-fs",
                engine = ProbeEngine.NATIVE_SYSCALL,
                status = checkPathStatus(config.iosJailbreakPaths),
                timestampEpochMs = now,
            )
        }

        val sandboxStatus = mapNativeStatus(apparmorx_ios_sandbox_write_probe("/private/apparmorx_sb_probe"))
        evidence += EvidenceItem(
            checkId = "ios-sandbox-integrity",
            engine = ProbeEngine.NATIVE_SYSCALL,
            status = sandboxStatus,
            reasonCode = if (isSimulator) "simulator-host" else null,
            timestampEpochMs = now,
        )

        val cryptStatus = mapNativeStatus(apparmorx_ios_macho_cryptid())
        evidence += EvidenceItem(
            checkId = "ios-macho-cryptid",
            engine = ProbeEngine.NATIVE_SYSCALL,
            status = cryptStatus,
            reasonCode = if (isSimulator) "simulator-host" else null,
            timestampEpochMs = now,
        )

        evidence += detectCodeSignature(isSimulator, now)

        evidence += EvidenceItem(
            checkId = "ios-environment-simulator",
            engine = ProbeEngine.FRAMEWORK,
            status = if (isSimulator) Status.DETECTED else Status.CLEAR,
            reasonCode = if (isSimulator) "simulator-runtime" else null,
            timestampEpochMs = now,
        )

        evidence += detectScreenCapture(now)

        return evidence
    }

    private fun detectCodeSignature(isSimulator: Boolean, now: Long): EvidenceItem {
        if (isSimulator) {
            return EvidenceItem(
                checkId = "ios-signature",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.UNAVAILABLE,
                reasonCode = "simulator-host",
                timestampEpochMs = now,
            )
        }
        val machOStatus = mapNativeStatus(apparmorx_ios_has_code_signature())
        if (machOStatus != Status.CLEAR) {
            return EvidenceItem(
                checkId = "ios-signature",
                engine = ProbeEngine.FRAMEWORK,
                status = machOStatus,
                reasonCode = if (machOStatus == Status.DETECTED) "missing-code-signature" else null,
                timestampEpochMs = now,
            )
        }
        val expectedTeam = config.expectedAppleTeamId?.trim()?.takeIf { it.isNotEmpty() }
            ?: return EvidenceItem(
                checkId = "ios-signature",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.CLEAR,
                timestampEpochMs = now,
            )
        val provisionPath = NSBundle.mainBundle.pathForResource("embedded", ofType = "mobileprovision")
            ?: return EvidenceItem(
                checkId = "ios-signature",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.UNAVAILABLE,
                reasonCode = "missing-embedded-provision",
                timestampEpochMs = now,
            )
        val data = NSData.dataWithContentsOfFile(provisionPath)
            ?: return EvidenceItem(
                checkId = "ios-signature",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.UNAVAILABLE,
                reasonCode = "unreadable-embedded-provision",
                timestampEpochMs = now,
            )
        @Suppress("CAST_NEVER_SUCCEEDS")
        val text = NSString.create(data = data, encoding = NSISOLatin1StringEncoding) as? String
            ?: return EvidenceItem(
                checkId = "ios-signature",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.UNAVAILABLE,
                reasonCode = "invalid-provision-encoding",
                timestampEpochMs = now,
            )
        val teams = parseMobileProvisionTeamIds(text)
        val status = when {
            teams.isEmpty() -> Status.UNAVAILABLE
            expectedTeam in teams -> Status.CLEAR
            else -> Status.DETECTED
        }
        return EvidenceItem(
            checkId = "ios-signature",
            engine = ProbeEngine.FRAMEWORK,
            status = status,
            reasonCode = if (status == Status.DETECTED) "team-id-mismatch" else null,
            timestampEpochMs = now,
        )
    }

    private fun detectScreenCapture(now: Long): EvidenceItem {
        return try {
            if (!NSThread.isMainThread) {
                EvidenceItem(
                    checkId = "ios-screen-capture",
                    engine = ProbeEngine.FRAMEWORK,
                    status = Status.UNAVAILABLE,
                    reasonCode = "non-main-thread",
                    timestampEpochMs = now,
                )
            } else {
                val captured = UIScreen.mainScreen.isCaptured()
                EvidenceItem(
                    checkId = "ios-screen-capture",
                    engine = ProbeEngine.FRAMEWORK,
                    status = if (captured) Status.DETECTED else Status.CLEAR,
                    timestampEpochMs = now,
                )
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            EvidenceItem(
                checkId = "ios-screen-capture",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.UNAVAILABLE,
                timestampEpochMs = now,
            )
        }
    }

    public companion object {
        public fun dyldImageCount(): Int = apparmorx_ios_dyld_image_count()

        public fun isSimulator(): Boolean = apparmorx_ios_is_simulator() != 0

        /**
         * Parses XML `<key>TeamIdentifier</key><array><string>...</string></array>` values out of
         * a CMS-wrapped Apple `.mobileprovision` payload.
         */
        internal fun parseMobileProvisionTeamIds(plistContainer: String): Set<String> {
            val keyIdx = plistContainer.indexOf("<key>TeamIdentifier</key>")
            if (keyIdx < 0) return emptySet()
            val arrayStart = plistContainer.indexOf("<array>", keyIdx)
            val arrayEnd = plistContainer.indexOf("</array>", keyIdx)
            if (arrayStart < 0 || arrayEnd <= arrayStart) return emptySet()
            val section = plistContainer.substring(arrayStart, arrayEnd)
            val regex = Regex("<string>\\s*([A-Za-z0-9]+)\\s*</string>")
            return regex.findAll(section).mapNotNull { it.groupValues.getOrNull(1) }.toSet()
        }

        /**
         * Explicitly opt-in anti-attach hardening (`PT_DENY_ATTACH`). Never invoked automatically,
         * and always a no-op returning `false` on Simulator or debuggable builds.
         */
        public fun applyOptInPtraceHardening(
            policy: EnforcementPolicy,
            debuggable: Boolean,
        ): Boolean {
            if (debuggable || !policy.antiPtraceHardening || isSimulator()) return false
            return apparmorx_ios_pt_deny_attach() != 0
        }

        internal fun checkPathStatus(paths: List<String>): Status =
            rootPathStatus(paths) { path ->
                when (apparmorx_ios_lstat_direct(path)) {
                    STATUS_DETECTED -> PathCheck.Present
                    STATUS_CLEAR -> PathCheck.Absent
                    else -> PathCheck.Denied
                }
            }

        internal fun mapNativeStatus(code: Int): Status = when (code) {
            STATUS_CLEAR -> Status.CLEAR
            STATUS_DETECTED -> Status.DETECTED
            else -> Status.UNAVAILABLE
        }
    }
}

/**
 * Evaluates opt-in [EnforcementPolicy.killOnConfirmedHooking] for Apple RASP evidence.
 *
 * Guarded by both `!debuggable` and `policy.killOnConfirmedHooking == true`, and acts strictly
 * on [com.apparmorx.core.model.HOOKING_CHECKS] detections (never jailbreak, simulator, or
 * `UNAVAILABLE` probes).
 *
 * Documented limit: evidence is checked periodically and on guarded lifecycle events, not
 * continuously, so it cannot stop an in-flight call — only further activity in the process.
 */
public object AppleHookEnforcer {
    private val lastTerminationAttemptMs = AtomicReference(0L)

    public fun evaluateAndTerminateIfConfirmed(
        evidence: List<EvidenceItem>,
        policy: EnforcementPolicy,
        debuggable: Boolean,
        nowMillis: Long = (NSDate().timeIntervalSince1970 * 1000.0).toLong(),
    ): Boolean {
        if (!shouldKillOnConfirmedHooking(evidence, policy, debuggable)) {
            return false
        }
        lastTerminationAttemptMs.value = nowMillis
        _exit(1)
        @Suppress("UNREACHABLE_CODE")
        return true
    }
}
