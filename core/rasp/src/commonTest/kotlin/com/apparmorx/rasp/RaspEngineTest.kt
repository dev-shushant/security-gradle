package com.apparmorx.rasp

import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.HOOKING_CHECKS
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.decideProtection
import com.apparmorx.core.model.shouldKillOnConfirmedHooking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RaspEngineTest {
    @Test
    fun aggregateDetectorsProduceReadyPostureOnlyWhenAllRequiredAreClear() {
        val engine = RaspEngine(
            detectors = listOf(
                object : PostureDetector {
                    override val id: String = "native-engine"
                    override fun detect(): List<EvidenceItem> = listOf(
                        EvidenceItem(checkId = "native-engine", status = Status.CLEAR),
                        EvidenceItem(checkId = "root-path", status = Status.CLEAR),
                    )
                },
                object : PostureDetector {
                    override val id: String = "signing-certificate"
                    override fun detect(): List<EvidenceItem> = listOf(
                        EvidenceItem(checkId = "signing-certificate", status = Status.CLEAR),
                    )
                },
            ),
            requiredChecks = setOf("native-engine", "signing-certificate"),
            clockMillis = { 10_000L },
        )

        val snapshot = engine.scan()
        assertEquals(ProtectionState.READY, decideProtection(snapshot, 10_500L, setOf("native-engine", "signing-certificate")))
        assertEquals(ProtectionState.READY, engine.evaluatePosture(snapshot, nowMillis = 10_500L).state)
    }

    @Test
    fun unavailableRequiredProbeProducesIndeterminateNeverClear() {
        val engine = RaspEngine(
            detectors = listOf(
                object : PostureDetector {
                    override val id: String = "native-engine"
                    override fun detect(): List<EvidenceItem> = listOf(
                        EvidenceItem(checkId = "native-engine", status = Status.UNAVAILABLE),
                        EvidenceItem(checkId = "root-path", status = Status.CLEAR),
                    )
                },
            ),
            requiredChecks = setOf("native-engine"),
            clockMillis = { 10_000L },
        )

        val snapshot = engine.scan()
        assertEquals(ProtectionState.INDETERMINATE, decideProtection(snapshot, 10_500L, setOf("native-engine")))
        assertEquals(ProtectionState.INDETERMINATE, engine.evaluatePosture(snapshot, nowMillis = 10_500L).state)
    }

    @Test
    fun throwingDetectorBecomesUnavailableEvidenceNeverCrashingHost() {
        val engine = RaspEngine(
            detectors = listOf(
                object : PostureDetector {
                    override val id: String = "broken-probe"
                    override fun detect(): List<EvidenceItem> {
                        error("SELinux denied")
                    }
                },
            ),
            requiredChecks = setOf("broken-probe"),
            clockMillis = { 10_000L },
        )

        val snapshot = engine.scan()
        assertTrue(snapshot.evidence.any { it.checkId == "broken-probe" && it.status == Status.UNAVAILABLE })
        assertEquals(ProtectionState.INDETERMINATE, engine.evaluatePosture(snapshot, nowMillis = 10_500L).state)
    }

    @Test
    fun detectedHookingRespectsOptInKillFlagAndDebuggableGuard() {
        val hookingEvidence = listOf(
            EvidenceItem(checkId = "native-frida-port", status = Status.DETECTED),
        )
        assertTrue("native-frida-port" in HOOKING_CHECKS)
        assertFalse(shouldKillOnConfirmedHooking(hookingEvidence, EnforcementPolicy.DEFAULT, debuggable = false))
        val optIn = EnforcementPolicy.DEFAULT.copy(killOnConfirmedHooking = true)
        assertTrue(shouldKillOnConfirmedHooking(hookingEvidence, optIn, debuggable = false))
        assertFalse(shouldKillOnConfirmedHooking(hookingEvidence, optIn, debuggable = true))
        assertFalse(
            shouldKillOnConfirmedHooking(
                listOf(EvidenceItem(checkId = "root-path", status = Status.DETECTED)),
                optIn,
                debuggable = false,
            ),
        )
    }
}
