package com.apparmorx.rasp

import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProbeEngine
import com.apparmorx.core.model.Status

/**
 * Decoupled JNI bridge to `libapparmorx.so` for KMP, CMP, Flutter, and React Native Android apps.
 * Native unavailability is never converted into [Status.CLEAR].
 */
public object NativeRaspBridge {
    private val loaded: Boolean = try {
        System.loadLibrary("apparmorx")
        true
    } catch (_: LinkageError) {
        false
    } catch (_: SecurityException) {
        false
    }

    public fun scan(timestampEpochMs: Long = System.currentTimeMillis()): List<EvidenceItem> {
        if (!loaded) {
            return listOf(
                EvidenceItem(
                    checkId = NativeProbeIds.ENGINE,
                    engine = ProbeEngine.NATIVE_SYSCALL,
                    status = Status.UNAVAILABLE,
                    reasonCode = "native-library-not-loaded",
                    timestampEpochMs = timestampEpochMs,
                ),
            )
        }
        return try {
            val result = scanNative()
            val checks = NativeProbeIds.ANDROID_CHECKS
            if (result.size != checks.size || result.any { it !in 0..2 }) {
                return listOf(
                    EvidenceItem(
                        checkId = NativeProbeIds.ENGINE,
                        engine = ProbeEngine.NATIVE_SYSCALL,
                        status = Status.UNAVAILABLE,
                        reasonCode = "native-result-contract-mismatch",
                        timestampEpochMs = timestampEpochMs,
                    ),
                )
            }
            val engineOk = EvidenceItem(
                checkId = NativeProbeIds.ENGINE,
                engine = ProbeEngine.NATIVE_SYSCALL,
                status = Status.CLEAR,
                timestampEpochMs = timestampEpochMs,
            )
            listOf(engineOk) + checks.mapIndexed { index, id ->
                EvidenceItem(
                    checkId = id,
                    engine = ProbeEngine.NATIVE_SYSCALL,
                    status = Status.entries[result[index]],
                    timestampEpochMs = timestampEpochMs,
                )
            }
        } catch (_: LinkageError) {
            listOf(
                EvidenceItem(
                    checkId = NativeProbeIds.ENGINE,
                    engine = ProbeEngine.NATIVE_SYSCALL,
                    status = Status.UNAVAILABLE,
                    reasonCode = "native-linkage-error",
                    timestampEpochMs = timestampEpochMs,
                ),
            )
        }
    }

    /**
     * Best-effort opt-in ptrace self-protection against post-launch attach.
     * Never call on debuggable builds.
     */
    public fun hardenAgainstPtraceAttach(): Boolean {
        if (!loaded) return false
        return try {
            hardenPtraceNative()
        } catch (_: LinkageError) {
            false
        }
    }

    @JvmStatic
    private external fun scanNative(): IntArray

    @JvmStatic
    private external fun hardenPtraceNative(): Boolean
}
