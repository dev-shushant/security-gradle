package com.apparmorx.sdk.testing

import com.apparmorx.core.model.ProtectionState
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SdkTestingTest {
    @Test
    fun harnessDetectsSimulatedThreatDeterministically() = runTest {
        val detector = FakePostureDetector()
        val sdk = AppArmorXTestHarness.create(detector = detector)
        assertEquals(ProtectionState.READY, sdk.scan().state)
        AppArmorXTestHarness.simulateThreat(detector)
        assertTrue(AppArmorXTestHarness.verifyRestricted(sdk))
    }
}
