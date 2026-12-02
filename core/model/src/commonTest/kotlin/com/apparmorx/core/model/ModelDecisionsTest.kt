package com.apparmorx.core.model

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ModelDecisionsTest {
    private val required = setOf("policy", "signing-certificate", "native-engine")
    private val clean = required.map { EvidenceItem(checkId = it, status = Status.CLEAR) }

    @Test
    fun pendingIsChecking() {
        assertEquals(
            ProtectionState.CHECKING,
            decideProtection(SecuritySnapshot(0L, 0L, emptyList()), 100L, required),
        )
    }

    @Test
    fun missingMandatoryEvidenceIsIndeterminate() {
        assertEquals(
            ProtectionState.INDETERMINATE,
            decideProtection(SecuritySnapshot(1L, 0L, emptyList()), 100L, required),
        )
    }

    @Test
    fun unavailableMandatoryEvidenceIsIndeterminate() {
        val items = clean.map { if (it.checkId == "native-engine") it.copy(status = Status.UNAVAILABLE) else it }
        assertEquals(
            ProtectionState.INDETERMINATE,
            decideProtection(SecuritySnapshot(1L, 0L, items), 100L, required),
        )
    }

    @Test
    fun detectedEvidenceRestricts() {
        assertEquals(
            ProtectionState.RESTRICTED,
            decideProtection(
                SecuritySnapshot(1L, 0L, clean + EvidenceItem(checkId = "native-tracer", status = Status.DETECTED)),
                100L,
                required,
            ),
        )
    }

    @Test
    fun freshCompleteEvidenceIsReady() {
        assertEquals(
            ProtectionState.READY,
            decideProtection(SecuritySnapshot(1L, 0L, clean), 100L, required),
        )
    }

    @Test
    fun staleEvidenceIsIndeterminate() {
        assertEquals(
            ProtectionState.INDETERMINATE,
            decideProtection(SecuritySnapshot(1L, 0L, clean), 120_002L, required),
        )
    }

    @Test
    fun clockReversalIsIndeterminate() {
        assertEquals(
            ProtectionState.INDETERMINATE,
            decideProtection(SecuritySnapshot(1000L, 0L, clean), 1L, required),
        )
    }

    @Test
    fun advisoryPostureFindingsNeverRestrict() {
        val snapshot = SecuritySnapshot(
            1L,
            0L,
            clean + EvidenceItem(checkId = "network-cleartext-permitted", status = Status.DETECTED),
        )
        assertEquals(ProtectionState.READY, decideProtection(snapshot, 100L, required))

        val customAdvisory = SecuritySnapshot(
            1L,
            0L,
            clean + EvidenceItem(checkId = "custom-config-note", status = Status.DETECTED, isAdvisory = true),
        )
        assertEquals(ProtectionState.READY, decideProtection(customAdvisory, 100L, required))
    }

    @Test
    fun advisoryDoesNotMaskRealThreat() {
        val snapshot = SecuritySnapshot(
            1L,
            0L,
            clean +
                EvidenceItem(checkId = "network-cleartext-permitted", status = Status.DETECTED) +
                EvidenceItem(checkId = "native-hook-library", status = Status.DETECTED),
        )
        assertEquals(ProtectionState.RESTRICTED, decideProtection(snapshot, 100L, required))
    }

    @Test
    fun advisoryChecksAreExactConfigurationSet() {
        assertEquals(setOf("network-cleartext-permitted"), ADVISORY_CHECKS)
    }

    @Test
    fun rootPathStatusNeverTurnsDeniedIntoClear() {
        assertEquals(Status.CLEAR, rootPathStatus(listOf("/a", "/b")) { PathCheck.Absent })
        assertEquals(
            Status.DETECTED,
            rootPathStatus(listOf("/a", "/b")) { if (it == "/a") PathCheck.Denied else PathCheck.Present },
        )
        assertEquals(Status.UNAVAILABLE, rootPathStatus(listOf("/system/xbin/su")) { PathCheck.Denied })
        assertEquals(
            Status.UNAVAILABLE,
            rootPathStatus(listOf("/a", "/b", "/c")) { if (it == "/b") PathCheck.Denied else PathCheck.Absent },
        )
        assertEquals(Status.CLEAR, rootPathStatus(emptyList()) { PathCheck.Absent })
    }

    @Test
    fun killDecisionEnforcesStrictOptInAndNonDebuggableBoundaries() {
        val enabled = EnforcementPolicy(EnforcementAction.BLOCK_SCREEN, false, killOnConfirmedHooking = true)
        val disabled = EnforcementPolicy(EnforcementAction.BLOCK_SCREEN, false, killOnConfirmedHooking = false)
        fun detected(id: String) = listOf(EvidenceItem(checkId = id, status = Status.DETECTED))

        assertFalse(shouldKillOnConfirmedHooking(detected("native-frida-port"), disabled, debuggable = false))
        assertFalse(shouldKillOnConfirmedHooking(detected("native-frida-port"), enabled, debuggable = true))
        assertFalse(
            shouldKillOnConfirmedHooking(
                listOf(
                    EvidenceItem(checkId = "root-path", status = Status.DETECTED),
                    EvidenceItem(checkId = "signing-certificate", status = Status.DETECTED),
                ),
                enabled,
                debuggable = false,
            ),
        )
        assertFalse(
            shouldKillOnConfirmedHooking(
                listOf(EvidenceItem(checkId = "native-frida-port", status = Status.UNAVAILABLE)),
                enabled,
                debuggable = false,
            ),
        )
        for (check in HOOKING_CHECKS) {
            assertTrue(shouldKillOnConfirmedHooking(detected(check), enabled, debuggable = false))
        }
    }

    @Test
    fun enforcementResolutionRespectsIndeterminateAndFailClosedDefaults() {
        val aggressive = EnforcementPolicy(EnforcementAction.TERMINATE, enforceIndeterminate = false)
        assertEquals(EnforcementAction.OBSERVE, resolveEnforcementAction(ProtectionState.INDETERMINATE, aggressive))
        assertEquals(EnforcementAction.OBSERVE, resolveEnforcementAction(ProtectionState.CHECKING, aggressive))
        assertEquals(EnforcementAction.TERMINATE, resolveEnforcementAction(ProtectionState.RESTRICTED, aggressive))

        val optedIn = EnforcementPolicy(EnforcementAction.BLOCK_SCREEN, enforceIndeterminate = true, failClosedOnStartup = true)
        assertEquals(EnforcementAction.BLOCK_SCREEN, resolveEnforcementAction(ProtectionState.INDETERMINATE, optedIn))
        assertEquals(EnforcementAction.BLOCK_SCREEN, resolveEnforcementAction(ProtectionState.CHECKING, optedIn))
        assertEquals(EnforcementAction.OBSERVE, resolveEnforcementAction(ProtectionState.READY, optedIn))

        for (state in ProtectionState.entries) {
            assertEquals(EnforcementAction.OBSERVE, resolveEnforcementAction(state, EnforcementPolicy.DEFAULT))
        }
    }

    @Test
    fun probeReportsUnavailableOnFailureAndPropagatesCancellation() {
        assertEquals(Status.UNAVAILABLE, probe("maps") { error("io") }.status)
        assertFailsWith<CancellationException> {
            probe("maps") { throw CancellationException("cancelled") }
        }
    }

    @Test
    fun indicatorSignerVirtualSpaceAndEmulatorHelpersMatchBaseline() {
        assertTrue(matchesIndicator("7f000 /data/local/tmp/LIBFRIDA-GADGET.so", listOf("libfrida-gadget")))
        assertFalse(matchesIndicator("7f000 /system/lib64/libc.so", listOf("libfrida-gadget")))

        assertEquals(Status.DETECTED, signerStatus(setOf("trusted", "attacker"), setOf("trusted")))
        assertEquals(Status.CLEAR, signerStatus(setOf("trusted"), setOf("trusted")))
        assertEquals(Status.UNAVAILABLE, signerStatus(emptySet(), setOf("trusted")))
        assertEquals(Status.UNAVAILABLE, signerStatus(setOf("trusted"), emptySet()))

        assertFalse(isVirtualSpacePath("/data/user/0/com.apparmorx.sample/files", "com.apparmorx.sample"))
        assertTrue(isVirtualSpacePath("/data/data/com.lbe.parallel/virtual/data/user/0/com.apparmorx.sample/files", "com.apparmorx.sample"))

        assertFalse(isEmulatorFingerprint("google/cheetah_beta/cheetah:15", "Pixel 7 Pro", "google", "cheetah", "cheetah_beta", "cheetah"))
        assertTrue(isEmulatorFingerprint("generic/sdk/generic:10", "sdk_gphone64_arm64", "google", "generic", "sdk_gphone64_arm64", "ranchu"))
    }
}
